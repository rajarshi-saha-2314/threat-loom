# Security

> Threat model of ThreatLoom itself plus deployment hardening. Updated each phase.

## Controls in place (Phase 0)

| Control | Where |
|---|---|
| Secrets never committed: `.env`, keys, Terraform state and data are gitignored | `.gitignore` |
| Secret scanning before every commit | `detect-secrets` hook + `.secrets.baseline` in `.pre-commit-config.yaml` |
| Static security lint (bandit rules) | ruff `S` rules in `pyproject.toml` |
| Config secrets typed as `SecretStr` so they are never logged | `src/threatloom/config.py` |
| Local services bind to `127.0.0.1` only | `docker-compose.yml` |
| Compose refuses to start without a DB password (no default password) | `docker-compose.yml` (`${POSTGRES_PASSWORD:?}`) |
| CI runs with a read-only `GITHUB_TOKEN` | `.github/workflows/ci.yml` (`permissions: contents: read`) |
| Secret-scan false positives are allowlisted per line (`pragma: allowlist secret`) or by a narrow line regex (Alembic revision IDs), never by excluding whole files | `.secrets.baseline`, `tests/` |

## Controls in place (Phase 1: ingestion)

CloudTrail logs are **untrusted input**: request parameters, user agents and even
`eventName` can be attacker-controlled (the flaws.cloud data is real attack traffic).

| Risk | Control | Where / test |
|---|---|---|
| Malicious archive member paths (`../../`) writing outside the data dir | Tar members are read into memory and never extracted to disk | `cloudtrail_loader._iter_tar`; `test_iter_log_files_reads_tar_members_without_extracting` |
| NUL bytes making Postgres reject a batch (a load-failure denial of service) | Stripped from every string and JSON key/value | `normalizer._strip_nul`; `test_nul_characters_are_stripped_everywhere`, `test_round_trip_preserves_types` |
| Malformed records aborting a whole file | Rejected per record with a reason code and counted | `InvalidRecordError`; `test_invalid_records_are_rejected_with_reason` |
| SQL injection via log content | Only parameterised SQLAlchemy Core inserts and queries; no string-built SQL | `db/repositories/events.py` |
| Replayed or retried deliveries creating duplicate evidence | Unique `event_id` + `ON CONFLICT DO NOTHING` | `test_add_many_is_idempotent` |
| Database credentials in config files | Alembic reads `DATABASE_URL` through settings (`SecretStr`); there is no `alembic.ini` holding a URL | `db/migrations/env.py` |

## Controls in place (Phases 2–3: ML pipeline)

| Risk | Control | Where / test |
|---|---|---|
| Model artifacts executing code on load (pickle deserialisation) | Isolation Forest saved with **skops**; only `sklearn.tree._tree.Tree` is trusted, explicitly, because our own pipeline produced the file. XGBoost uses its native format | `train_unsupervised.SKOPS_TRUSTED_TYPES` |
| A worse or tampered model silently replacing production | Registry alias `production` moves only when validation PR-AUC strictly improves; every decision is tagged on the version | `ml/registry.py`; `test_should_promote` |
| Data leakage inflating metrics | Chronological split; first-seen features read history backwards only; thresholds chosen on validation, never test | `ml/dataset.py`, `ml/features.py`; `test_first_seen_features_only_look_backwards` |
| Raw logs, datasets or model binaries leaking via git | `data/raw`, `data/processed`, `mlruns/`, `mlflow.db`, model files gitignored; notebook plot images excluded from secret scanning by a narrow `"image/png"` line regex | `.gitignore`, `.secrets.baseline` |
| MLflow UI exposed | MLflow binds to `127.0.0.1` with a host allow-list; it is never published through Caddy | `docker-compose.yml` |

## Threat model *(planned, Phase 7 and Phase 11)*

Planned topics: prompt injection (direct and indirect, via retrieved chunks), secret and
ARN leakage in LLM output, an over-privileged agent, JWT theft, approval bypass, and
supply-chain risk in dependencies and images.

## Deployment hardening *(planned, Phase 10)*
