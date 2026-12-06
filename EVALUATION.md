# Evaluation

This file has two jobs: (1) map every resume claim to the code and tests that prove it,
and (2) record **measured** metrics. A row is marked ✅ only when the claim is implemented,
tested and demonstrable. Numbers are copied from real runs, never estimated.

## Resume checklist

> **ThreatLoom: Multi-Agent AI Security Copilot for AWS**
> Built an AI-for-Cyber platform that detects cloud threats, prioritizes vulnerabilities, and enforces IAM least privilege.

| # | Claim | Status | Evidence (file / test) |
|---|---|---|---|
| R1 | LangGraph multi-agent system: supervisor with detection, exposure and access agents | ⬜ | |
| R2 | Over AWS CloudTrail logs | ⬜ | |
| R3 | Unsupervised anomaly model (Isolation Forest) | ⬜ | |
| R4 | Supervised anomaly model (XGBoost) | ⬜ | |
| R5 | Engineered per-identity features | ⬜ | |
| R6 | Evaluated via precision@k and PR-AUC | ⬜ | |
| R7 | MLOps pipeline with MLflow model registry | ⬜ | |
| R8 | Drift monitoring | ⬜ | |
| R9 | Automated vulnerability management: CVSS, EPSS, CISA KEV, code reachability | ⬜ | |
| R10 | Least-privilege IAM policies from actual CloudTrail usage | ⬜ | |
| R11 | RAG chatbot (Bedrock embeddings, pgvector hybrid search) over MITRE ATT&CK and runbooks | ⬜ | |
| R12 | Evaluated with RAGAS | ⬜ | |
| R13 | Hardened against prompt injection | ⬜ | |
| R14 | Human-in-the-loop approval | ⬜ | |
| R15 | JWT-secured RESTful APIs via FastAPI and SQLAlchemy | ⬜ | FastAPI app + `/api/health` exist (`src/threatloom/api/main.py`, `tests/unit/test_health.py`); JWT and SQLAlchemy not yet |
| R16 | Deployed on AWS (EC2, Lambda, S3, EventBridge, Secrets Manager) via Terraform and Docker | ⬜ | |
| R17 | GitHub Actions CI/CD via OIDC | ⬜ | `ci.yml` exists (lint, types, tests); OIDC deploy not yet |
| R18 | pytest unit/integration tests | ⬜ | `tests/unit/` started; coverage reported in CI |
| R19 | Automated security scans (Trivy, pip-audit) in CI | ⬜ | |
| R20 | Pandas, NumPy, PostgreSQL, pgvector, Docker, Terraform, GitHub Actions | ⬜ | |

## Anomaly detection metrics *(Phase 3)*

## RAG evaluation (RAGAS) *(Phase 8)*

## Prompt-injection red-team *(Phase 8)*

## IAM least-privilege reduction *(Phase 6)*
