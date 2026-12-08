# ThreatLoom

**Multi-agent AI security copilot for AWS.** ThreatLoom detects cloud threats in CloudTrail
logs, prioritises vulnerabilities, and recommends least-privilege IAM policies. A human
approves every remediation.

> Status: **Phase 6 of 11.** CloudTrail ingestion, ML detection (Isolation Forest + XGBoost
> with an MLflow registry), a JWT-secured API, and three agents are working: detection,
> exposure (CVSS + EPSS + KEV + reachability ranking, approval-gated GitHub issues) and access
> (least-privilege IAM policies from CloudTrail usage).
> See [EVALUATION.md](EVALUATION.md) for which claims are implemented and where they are tested.

## The problem

Cloud security teams deal with three problems every day:

1. **Alert fatigue.** Thousands of CloudTrail events, very few real threats.
2. **CVE overload.** More than 100 new CVEs a day, and no way to patch them all.
3. **IAM permission creep.** Roles collect permissions nobody uses, widening the blast radius.

ThreatLoom uses a supervisor and three specialised agents (detection, exposure, access) to
surface the few things that matter and draft fixes for a human to approve.

## Quick start (local)

Prerequisites: [uv](https://docs.astral.sh/uv/), Docker Desktop, GNU make, and Git Bash on Windows.

```bash
cp .env.example .env          # then edit the passwords
make dev                      # install deps + pre-commit hooks
make test                     # lint-free, typed, tested
make up                       # db (pgvector), mlflow, api, ui
curl http://localhost:8000/api/health
```

| Service | URL |
|---|---|
| API docs (OpenAPI) | http://localhost:8000/api/docs |
| UI | http://localhost:8501 |
| MLflow | http://localhost:5000 |

Run `make help` to list all targets.

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md): agent graph, data flow, deployment
- [EVALUATION.md](EVALUATION.md): resume checklist, model metrics, RAG and injection evals
- [SECURITY.md](SECURITY.md): threat model and hardening
- [RUNBOOK.md](RUNBOOK.md): operating the stack

## License

MIT
