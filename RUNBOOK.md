# Runbook

> How to operate ThreatLoom. Updated each phase.

## Development environment

Development happens on Linux: **WSL2 Ubuntu 24.04** on the Windows laptop, with the repo
at `~/threat-loom` (the WSL filesystem, *not* `/mnt/c`). VS Code opens it via the WSL
extension, and Docker Desktop's WSL integration provides `docker`. CI runs on `ubuntu-24.04`.

Why: on this Windows machine, Smart App Control blocks unsigned compiled Python
extensions (SQLAlchemy, mypy's `librt`). Running WSL against a repo on `/mnt/c` works but
costs about 11–19 ms per file access (measured), versus about 0.001 ms on the WSL filesystem.

## Local stack

| Task | Command |
|---|---|
| First-time setup | `cp .env.example .env` (edit passwords), then `make dev` |
| Start | `make up` (Docker Desktop must be running) |
| Apply DB migrations | `make migrate` |
| Load CloudTrail logs | `make ingest` (default `LOGS=data/raw/flaws_cloudtrail_logs.tar`). Idempotent: re-running inserts nothing new. Prints JSON stats to stdout (logs go to stderr). |
| Build ML dataset | `make dataset`: exports `events` to `data/processed/events.parquet` (first run only; `--refresh` to redo), injects labelled attacks, builds 1-hour identity windows and a time-based train/val/test split (`dataset.parquet`). |
| Train models | `make up` (MLflow at http://localhost:5000), then `make train`: Isolation Forest and XGBoost, each registered; the `production` alias moves only if validation PR-AUC improves. About 30 s. |
| Evaluate | `make eval`: scores rules + production models on the test period and rewrites the metrics block in `EVALUATION.md` (`--skip-loso` skips the leave-one-scenario-out refits). About 15 s. |
| Run the API on the host | `make api` → http://localhost:8000/api/docs ("Authorize" button: email + password) |
| Create the first admin | `make create-admin EMAIL=you@example.com` (password prompted, or `THREATLOOM_PASSWORD`); further users via `POST /api/auth/register` |
| Raise findings | `make detect SINCE=2020-04-08 UNTIL=2020-10-08` (default: yesterday). Idempotent; analyst status changes survive re-runs. The flaws.cloud test period needs ~2.3 GB RAM because it loads each active identity's full history; daily runs on a normal account are far smaller |
| Pick up a newly promoted model | `POST /api/detections/reload` (admin) or restart the API |
| Turn on Bedrock | `LLM_PROVIDER=bedrock` (needs AWS credentials with `bedrock:InvokeModel` and model access in the Bedrock console). Every answer is cached in `llm_cache`; `SELECT count(*), sum(hits) FROM llm_cache;` shows calls saved |
| Scan dependencies (exposure agent) | Set `SCAN_TARGETS` in `.env` (JSON: name → `path` or `image`, optional `github_repo`), then `make scan` (all) or `make scan TARGETS="deal-drift"`. First run enriches every new CVE from NVD at ~6 s each; re-runs hit `enrichment_cache`. `NVD_API_KEY` makes it 10× faster |
| Ranked vulnerabilities | `GET /api/vulnerabilities?target=deal-drift&priority=P1`, or `SELECT priority, risk_score, vuln_id, package FROM vulnerabilities ORDER BY risk_score DESC;` |
| Open a GitHub issue for a finding | analyst: `POST /api/findings/{id}/remediation` → admin: `GET /api/approvals?status=pending`, then `POST /api/approvals/{id}/approve`. Without `GITHUB_TOKEN` the result is a dry run |
| Least-privilege review | `make access-review IDENTITY=arn:aws:iam::811596193553:user/Level6 POLICIES="data/knowledge/iam_policies/flaws_Level6_MySecurityAudit.json data/knowledge/iam_policies/flaws_Level6_list_apigateways.json" DAYS=90 UNTIL=2020-10-08`. Prints the summary (stdout) and the diff (stderr); `--out DIR` (direct module call) writes `policy-N.json` + `diff.txt`. Via the API: `PUT /api/access/policies`, then `POST /api/access/recommendations` |
| Refresh the IAM action catalog | `.venv/bin/python scripts/update_iam_catalog.py` (downloads AWS's policy-generator service map; commit the new `iam_actions.json.gz`) |
| Count logs without a DB | `.venv/bin/python -m threatloom.ingestion.cloudtrail_loader <path> --dry-run` |
| Stop (keep data) | `make down` |
| Logs | `make logs` |
| Wipe local data | `docker compose down -v` (**deletes** the Postgres and MLflow volumes) |
| Run all checks | `make test` |

## Common failures

| Symptom | Cause / fix |
|---|---|
| `Cannot connect to the Docker daemon` | Docker Desktop is not running, or WSL integration is off (Settings → Resources → WSL integration → Ubuntu). |
| `POSTGRES_PASSWORD must be set` | `.env` is missing. Copy it from `.env.example`. |
| `mlflow` database missing after changing init SQL | Init scripts only run on an empty volume. Run `docker compose down -v` (wipes data). |
| Shell scripts fail in containers with `\r: command not found` | CRLF line endings. `.gitattributes` forces LF; re-checkout the file. |
| `docker pull` fails with `EOF` or `tls: protocol version not supported` | Transient network/mirror failure to ghcr.io or mirror.gcr.io. Retry; it usually succeeds on the second attempt. |
| Scan fails with `no uv.lock or requirements*.txt found` | The target has no pinned dependency file. Add a lockfile, or scan its container image instead. |
| Scan very slow the first time | NVD public rate limit (5 requests / 30 s). Set `NVD_API_KEY`, or wait: results are cached for 7 days. |
| Recommendation refused: "no conclusive CloudTrail activity" | The identity has no successful or denied calls in the window (wrong `until`, or logs missing). Check `SELECT max(event_time) FROM events WHERE identity_key = '...'`. |
| An action the identity needs is missing from a recommendation | It was only used during flagged hours (`summary.used_only_while_flagged`); dismiss the false-positive finding or re-run with `exclude_anomalies=false`. |
| Everything is very slow under WSL | The repo is on `/mnt/c`. Clone it into the WSL filesystem (`~/threat-loom`). |

## Production *(planned, Phase 10)*

Start/stop on EC2, restore the DB from S3, rotate secrets.
