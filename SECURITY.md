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

## Threat model *(planned, Phase 7 and Phase 11)*

Planned topics: prompt injection (direct and indirect, via retrieved chunks), secret and
ARN leakage in LLM output, an over-privileged agent, JWT theft, approval bypass, and
supply-chain risk in dependencies and images.

## Deployment hardening *(planned, Phase 10)*
