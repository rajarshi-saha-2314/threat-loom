# Architecture

> Updated each phase. Sections marked *(planned)* are not built yet.

## Local development stack (Phase 0)

```mermaid
flowchart LR
    dev[Developer] -->|:8000| api[FastAPI api<br/>/api/health]
    dev -->|:8501| ui[Streamlit ui]
    dev -->|:5000| mlflow[MLflow server]
    ui -->|HTTP| api
    api --> db[(Postgres 16 + pgvector<br/>db: threatloom)]
    mlflow --> mldb[(same Postgres<br/>db: mlflow)]
    mlflow --> art[(artifact volume)]
```

- All ports are bound to `127.0.0.1` only. Nothing in local dev listens on the LAN.
- MLflow keeps its metadata in a separate `mlflow` database on the same Postgres container,
  so there is one database server to run, back up and restore. Its artifacts go to a
  local volume in dev and to S3 in prod.

### API routing under `/api`

Every route, the OpenAPI schema and the Swagger docs are mounted under `/api` **inside the
app** (`APIRouter(prefix="/api")`). In production, Caddy forwards
`https://threatloom.duckdns.org/api/*` to the API **without stripping the prefix**. The same
URLs (`/api/health`, `/api/docs`) therefore work locally and behind the proxy, with no
proxy-specific configuration.

Why not `root_path`: FastAPI deprecated `FastAPI(root_path=...)`. A server-level
`--root-path` assumes the proxy strips the prefix, and then the docs break when the API is
hit directly on `:8000`.

## Agent graph *(planned, Phase 4 and Phase 7)*

## Data flow

### Ingestion (Phase 1)

```mermaid
flowchart LR
    tar[flaws.cloud .tar<br/>local .json / .json.gz] --> files[iter_log_files]
    s3[(S3 CloudTrail bucket)] -->|ObjectCreated| lambda[lambda_handler<br/>skips digests]
    lambda --> parse
    files --> parse[parse_log_bytes<br/>gzip + Records]
    parse --> norm[normalize_record<br/>flatten, identity_key,<br/>strip NUL, reject invalid]
    norm --> sink{EventSink}
    sink -->|Postgres sink| repo[EventRepository.add_many<br/>ON CONFLICT DO NOTHING]
    repo --> events[(events)]
```

- **One code path.** The local CLI (`python -m threatloom.ingestion.cloudtrail_loader`) and
  the Lambda both call `parse_log_bytes` and `normalize_many`, so a record is normalised
  identically however it arrives. Only the source of the bytes and the sink differ.
- **Idempotent.** `events.event_id` (CloudTrail's `eventID`, or a SHA-256 of the record if
  missing) is unique, and inserts use `ON CONFLICT DO NOTHING`. Re-running a load or a
  retried Lambda invocation never duplicates rows.
- **`identity_key`.** One stable "who" per event: the user ARN for IAM users and root,
  the *role* ARN for assumed-role sessions (not the per-session ARN), and `service:<name>`,
  `account:<id>` or `anonymous` otherwise. Per-identity features (Phase 2) and IAM usage
  analysis (Phase 6) group on it. See `ingestion/normalizer.py` for the full rules.
- **What is stored.** Flat columns for every field the detection, timeline and IAM agents
  query, plus `request_parameters` and `resources` as JSONB for explanations and resource
  scoping. `responseElements` and the full raw record are not copied; the raw files stay
  in S3 / `data/raw`.
- **Sinks.** Today: the Postgres sink (`DATABASE_URL`). Planned for the deployed Lambda
  (Phase 4): an HTTPS sink that POSTs batches to an authenticated API ingest endpoint, so
  the database never needs to be reachable from outside the EC2 instance.

### `events` table

| Column group | Columns |
|---|---|
| Key | `id` (bigint identity PK), `event_id` (unique) |
| What / when / where | `event_time` (timestamptz), `event_source`, `event_name`, `event_type`, `aws_region`, `source_ip`, `user_agent`, `read_only`, `recipient_account_id` |
| Outcome | `error_code`, `error_message` |
| Who | `identity_type`, `identity_key`, `principal_id`, `identity_arn`, `account_id`, `access_key_id`, `user_name`, `session_issuer_arn`, `invoked_by`, `mfa_authenticated` |
| Detail | `request_parameters` (jsonb), `resources` (jsonb) |
| Lineage | `source_object`, `ingested_at` |

Indexes: `(identity_key, event_time)` for per-identity windows and timelines, `(event_time)`
for time-range scans, and `(event_source, event_name)` for IAM action usage.

Schema changes are made only through Alembic migrations
(`src/threatloom/db/migrations/versions/`). An integration test fails if `models.py` and
the migrations drift apart.

### Features and labels (Phase 2)

```mermaid
flowchart LR
    DB[(events)] -->|export, streamed| P[events.parquet]
    P --> INJ[labels.inject_attacks<br/>7 MITRE scenarios]
    P --> F[features.build_features<br/>1-hour identity windows]
    INJ --> F
    F --> L[label_features]
    INJ --> L
    L --> S[time split 70/15/15]
    S --> D[dataset.parquet]
```

* **Unit of detection:** one identity (`identity_key`) during one hour. A finding points
  at a specific principal and time range, which is what an analyst and the IAM agent need.
* **Features** describe behaviour inside the window and compare it with the identity's
  own past windows (first-seen actions, regions, IPs, user agents). History is only ever
  read backwards, so there is no leakage from the future.
* **Labels** come from attack injection because the public logs are unlabelled
  (see `data/labels/README.md`).
* **Rule baseline** (`ml/baseline_rules.py`): a weighted set of classic SIEM-style rules
  (sensitive API, new-region burst, error spike, enumeration burst, new IP and agent).
  The ML models must beat it to be worth deploying.

### Models and registry (Phase 3)

```mermaid
flowchart LR
    D[dataset.parquet] --> U[train_unsupervised<br/>Isolation Forest]
    D --> S[train_supervised<br/>XGBoost]
    U -->|params, metrics, model| M[(MLflow<br/>tracking + registry)]
    S -->|params, metrics, model| M
    M -->|"alias production<br/>(only if val PR-AUC improves)"| E[evaluate.py<br/>and detection agent]
```

* Both models are kept: XGBoost ranks known attack patterns precisely, while Isolation
  Forest flags novel behaviour it was never taught (see EVALUATION.md).
* Model selection uses only the validation period; the test period is for reporting.
* The sklearn model is stored with **skops** rather than pickle, so loading a tampered
  artifact cannot execute code. XGBoost uses its native JSON/UBJ format.

## Deployment *(planned, Phase 10)*

## How it would scale *(planned)*
