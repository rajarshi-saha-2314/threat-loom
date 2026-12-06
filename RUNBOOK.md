# Runbook

> How to operate ThreatLoom. Updated each phase.

## Local stack

| Task | Command |
|---|---|
| First-time setup | `cp .env.example .env` (edit passwords), then `make dev` |
| Start | `make up` (Docker Desktop must be running) |
| Stop (keep data) | `make down` |
| Logs | `make logs` |
| Wipe local data | `docker compose down -v` (**deletes** the Postgres and MLflow volumes) |
| Run all checks | `make test` |

## Common failures

| Symptom | Cause / fix |
|---|---|
| `failed to connect to the docker API at npipe://...` | Docker Desktop is not running. Start it and retry. |
| `POSTGRES_PASSWORD must be set` | `.env` is missing. Copy it from `.env.example`. |
| `mlflow` database missing after changing init SQL | Init scripts only run on an empty volume. Run `docker compose down -v` (wipes data). |
| Shell scripts fail in containers with `\r: command not found` | CRLF line endings. `.gitattributes` forces LF; re-checkout the file. |
| `An Application Control policy has blocked this file` (Windows) | Windows Smart App Control blocks unsigned executables and DLLs. Workarounds already in place: `.venv` is created with the stdlib `venv` module (`make venv`), tools run as `python -m <tool>`, and pre-commit hooks use `python -m` entries. It still blocks mypy's compiled `librt` and Chocolatey's `make` shim; see the next two rows. |
| `make: Permission denied` (Windows) | The Chocolatey shim is blocked. Call the real binary instead: `/c/ProgramData/chocolatey/lib/make/tools/install/bin/make.exe`, or put that folder first on `PATH`. |
| `mypy` fails with `DLL load failed while importing internal` (Windows) | mypy 2.x needs the compiled `librt` package, which Smart App Control blocks. `scripts/typecheck.sh` (used by `make typecheck` and the pre-commit hook) detects this and runs mypy in a Linux container instead. Docker Desktop must be running. Wipe its cache with `docker volume rm threatloom-typecheck-venv threatloom-uv-cache`. |
| `docker pull` fails with `EOF` or `tls: protocol version not supported` | Transient network/mirror failure to ghcr.io or mirror.gcr.io. Retry; it usually succeeds on the second attempt. |

## Production *(planned, Phase 10)*

Start/stop on EC2, restore the DB from S3, rotate secrets.
