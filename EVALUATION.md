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
| R2 | Over AWS CloudTrail logs | 🟡 | flaws.cloud dataset loaded: 1,939,207 records → **1,225,784 unique events** (713,423 byte-identical duplicates removed by `eventID`), 336 identities, 2017-02-12 → 2020-10-07 (see [Ingestion](#ingestion-flawscloud)). Code: `src/threatloom/ingestion/`, `db/models.py`; tests `tests/unit/test_normalizer.py`, `test_cloudtrail_loader.py`, `test_lambda_handler.py`, `tests/integration/test_events_ingestion.py`. **Pending:** this account's own trail (needs CloudTrail enabled, Phase 10). |
| R3 | Unsupervised anomaly model (Isolation Forest) | ⬜ | |
| R4 | Supervised anomaly model (XGBoost) | ⬜ | |
| R5 | Engineered per-identity features | ✅ | 18 features per 1-hour identity window: volume, diversity, error/AccessDenied ratios, write and off-hours ratios, MITRE-mapped sensitive APIs, and *first-seen* behaviour (new actions, regions, IPs, user agents vs. the identity's own history, computed backwards only). `src/threatloom/ml/features.py`, `tests/unit/test_features.py`, `notebooks/02_feature_engineering.ipynb`. Dataset: 55,924 windows, 1,066 labelled attacks by injection ([data/labels/README.md](data/labels/README.md)). |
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

## Ingestion (flaws.cloud)

Measured on 2026-12-08 with `make ingest` (`data/raw/flaws_cloudtrail_logs.tar`, 20 gzip chunks, 240 MB):

| Metric | Value |
|---|---|
| Records read | 1,939,207 (matches the publisher's count) |
| Rejected (invalid) | 0 |
| Unique events stored | 1,225,784 |
| Duplicates skipped | 713,423, all byte-identical copies of the same `eventID` (verified on a chunk: 49,994 of 50,006 IDs appear exactly twice) |
| Identities (`identity_key`) | 336; `backup` and `Level6` IAM users (the CTF's leaked keys) account for 91% of events |
| Error rate | 70.8% of calls failed (permission probing by CTF players) |
| Load time / peak memory | 19 min 57 s / 1.3 GB on a laptop (WSL2) |

Finding: the published dataset counts each duplicated event twice, so a naive count
overstates activity by 58%. The unique `event_id` constraint makes this harmless.

## Anomaly detection metrics *(Phase 3)*

## RAG evaluation (RAGAS) *(Phase 8)*

## Prompt-injection red-team *(Phase 8)*

## IAM least-privilege reduction *(Phase 6)*
