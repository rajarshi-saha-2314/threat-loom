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
| Everything is very slow under WSL | The repo is on `/mnt/c`. Clone it into the WSL filesystem (`~/threat-loom`). |

## Production *(planned, Phase 10)*

Start/stop on EC2, restore the DB from S3, rotate secrets.
