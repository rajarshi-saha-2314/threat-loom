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

## API (Phase 4)

All routes live under `/api` (OpenAPI at `/api/docs`).

| Route | Role | Purpose |
|---|---|---|
| `POST /auth/login` | none | OAuth2 password flow → JWT (60 min) |
| `GET /auth/me`, `POST /auth/register` | any / admin | who am I; create users (no self-registration) |
| `GET /findings`, `/findings/summary`, `/findings/{id}` | viewer | queue (most severe first), counts, detail with audit history |
| `PATCH /findings/{id}` | analyst | triage: acknowledged / dismissed / resolved (+ note), audited |
| `POST /findings/{id}/explain` | analyst | detection agent writes a plain-English explanation (cached) |
| `GET /events`, `/identities/{arn}/timeline`, `/identities/{arn}/score` | viewer | the detection agent's tools, exposed directly |
| `POST /identities/{arn}/investigate` | analyst | agent summary of an identity's risk over a period |
| `GET /models`, `POST /detections/run`, `POST /detections/reload` | viewer / admin | production model versions and thresholds; run detection (≤ 31 days) |
| `GET /vulnerabilities`, `/vulnerabilities/{id}`, `/scans/targets` | viewer | exposure agent output, ranked by risk, with every score input |
| `POST /scans/{name}` | analyst | scan one *configured* target now (never a free path or image) |
| `POST /findings/{id}/remediation` | analyst | draft a GitHub issue for a vulnerability finding → pending approval |
| `GET /approvals`, `/approvals/{id}` | viewer | the approval queue, with the exact payload that would run |
| `POST /approvals/{id}/approve`, `/reject` | admin | approve (executes once) or reject; audited |
| `GET /access/policies`, `PUT /access/policies` | viewer / admin | identity policies (validated before storing) |
| `POST /access/recommendations` | analyst | least-privilege policy from CloudTrail usage (N days, flagged hours excluded) |
| `GET /access/recommendations`, `/{id}` | viewer | summary, recommended documents, pattern-by-pattern diff, approval status |
| `POST /access/recommendations/{id}/approval` | analyst | queue for an admin decision (never applied to AWS) |
| `POST /ingest` | service key | raw CloudTrail records from the S3-triggered Lambda |
| `GET /health`, `/health/ready` | none | liveness; readiness (DB) |

Every request re-loads the user from the database, so role changes and deactivation take
effect immediately (no waiting for the token to expire).

## Detection agent (Phase 4)

```mermaid
flowchart LR
    EB[EventBridge nightly<br/>or POST /detections/run] --> J[jobs/detect.py]
    J -->|full history of active identities| EV[(events)]
    J --> F[features.py<br/>1-hour identity windows]
    F --> S[scoring.py]
    REG[(MLflow registry<br/>@production + thresholds)] --> S
    S -->|scores + SHAP| W[(identity_windows)]
    S -->|"alert = XGBoost OR IsolationForest"| FI[(findings)]
    FI --> API[/findings API/]
    API -->|explain| DA[DetectionAgent]
    DA -->|tools: get_timeline, score_identity| EV
    DA -->|evidence only| LLM[ChatModel<br/>fake or Bedrock Claude Haiku 5.5<br/>+ Postgres cache]
```

* **Numbers come from code, words from the LLM.** The agent gathers the evidence (scores,
  fired rules, top SHAP features, hour summaries) with its tools and asks the LLM only to
  explain it, so a hallucination cannot change a score or a severity.
* **Severity policy** (`agents/detection/scoring.py`): critical = both detectors and a
  high-impact API; high = both, or XGBoost alone; medium = Isolation Forest alone with 2+ rule
  points; low = Isolation Forest alone.
* **LLM provider** is `fake` (offline, deterministic) unless `LLM_PROVIDER=bedrock`. Bedrock
  chat uses Claude Haiku 5.5 through the Anthropic SDK's Bedrock client (AWS credential
  chain, no API keys); embeddings use Titan Text Embeddings V2. Every chat answer is cached in
  `llm_cache` by a hash of model + prompts, so repeated questions cost nothing.

## Exposure agent (Phase 5)

```mermaid
flowchart LR
    T[SCAN_TARGETS<br/>repos and images] --> SC[scanners.py<br/>pip-audit on uv.lock / requirements<br/>Trivy for images]
    SC --> EN[enrichment.py]
    EN <-->|7-day / 1-day TTL| C[(enrichment_cache)]
    EN -.-> OSV[OSV.dev<br/>aliases, vectors] & NVD[NVD 2.0<br/>CVSS] & EPSS[FIRST EPSS] & KEV[CISA KEV]
    T --> R[reachability.py<br/>AST import scan<br/>.py + .ipynb]
    EN --> P[prioritizer.py<br/>risk 0-100, P1-P4]
    R --> P
    P --> V[(vulnerabilities)]
    P -->|"P1-P3 with a fix, or KEV"| F[(findings)]
    F -->|analyst: request remediation| AG[guardrails/approval.py]
    AG -->|admin approves| GH[integrations/github_issues.py]
    AG --> AU[(audit_log)]
```

**Risk formula** (`agents/exposure/prioritizer.py`):

```
risk = 40 × CVSS/10            how bad if exploited        (missing CVSS → 5.0, flagged)
     + 25 × EPSS percentile    how likely to be exploited in the next 30 days
     + 20 × KEV                known exploited in the wild (CISA)
     + 15 × reachability       imported 1.0 | unknown 0.5 | test_only 0.3 | not_imported 0
P1: risk ≥ 70, or in KEV and reachable  ·  P2: ≥ 50  ·  P3: ≥ 30  ·  P4: rest
```

Severity alone is what drowns teams in CVEs, so CVSS gets less than half the weight;
exploitation evidence (EPSS + KEV = 45) decides most of the order, and reachability separates
code the app really runs from packages it merely installs. Ties break on EPSS, then CVSS,
then id. Every input and each term's contribution are stored in `risk_factors`, so any rank
can be explained. "Not imported" lowers a vulnerability, it never hides it: a transitive
dependency can still be reached through another library.

* **Deduplication.** pip-audit can report one CVE under several advisory ids (PYSEC, GHSA);
  OSV aliases fold them into one row keyed by CVE.
* **CVSS source order.** NVD → the scanner's own score (Trivy) → an OSV vector scored locally
  with the `cvss` library. The source is stored.
* **Cost of a scan.** NVD's public limit is 5 requests / 30 s, so first-time enrichment of
  *n* new CVEs takes about 6·*n* s; afterwards everything comes from `enrichment_cache`.
* **Remediation is a request, not an action.** The agent drafts the exact issue; it is
  created only when an admin approves it (see [SECURITY.md](SECURITY.md)).

## Access agent (Phase 6)

```mermaid
flowchart LR
    P[(iam_policies)] --> PP[policy_parser.py<br/>Allow/Deny, NotAction,<br/>NotResource, Condition]
    CAT[catalog.py<br/>23,752 actions] --> PP
    EV[(events)] --> UA[usage_analyzer.py<br/>event → IAM action<br/>authorised calls only]
    FI[(findings: anomaly hours)] -.->|excluded| UA
    PP --> G[policy_generator.py]
    UA --> G
    G --> R[(policy_recommendations<br/>documents + diff)]
    R -->|analyst requests| AG[approval gate]
    AG -->|admin approves| ACC[accepted + manual apply commands<br/>no AWS call]
```

* **Granted** = every catalogued action an Allow statement matches (wildcards and `NotAction`
  expanded over AWS's own service map), minus unconditional all-resource Denies.
  **Kept** = granted actions with at least one authorised call in the window.
  **Reduction** = 1 − kept / granted.
* **The new policy never reaches further than the old one.** Kept actions are written
  explicitly (no wildcards) under the same Resource / NotResource / Condition as the
  statement(s) that granted them; an action granted by several scoped statements keeps all
  of them (narrowing to one could break real access). Deny statements are copied unchanged.
  Output is split into documents under IAM's 6,144-character managed-policy limit.
* **CloudTrail is not IAM.** `usage_analyzer.py` maps event names to actions (S3
  `ListObjects` → `s3:ListBucket`, API Gateway by HTTP verb, Lambda/CloudFront API-version
  suffixes, renamed service prefixes) and reports anything unmappable. Only successful calls
  (and EC2 dry runs) count: other errors can happen before authorisation.
* **Not learning from attackers.** Hours the detection agent flagged for the identity (not
  dismissed) are excluded by default, and the actions seen only there are listed.
* **No evidence ≠ no use.** With no conclusive events in the window the agent refuses to
  recommend, instead of proposing to remove everything (it may be a logging gap).

## Agent graph *(planned, Phase 7)*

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
- **Transports.** Locally: the Postgres sink (`DATABASE_URL`). Deployed: the Lambda POSTs raw
  records in batches of 1,000 to `POST /api/ingest` with the `X-Ingest-Key` service key
  (from Secrets Manager), and the API normalises them with the same code. The database is
  never reachable from outside the EC2 instance.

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
