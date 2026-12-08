# Evaluation

This file has two jobs: (1) map every resume claim to the code and tests that prove it,
and (2) record **measured** metrics. A row is marked ✅ only when the claim is implemented,
tested and demonstrable. Numbers are copied from real runs, never estimated.

## Resume checklist

> **ThreatLoom: Multi-Agent AI Security Copilot for AWS**
> Built an AI-for-Cyber platform that detects cloud threats, prioritizes vulnerabilities, and enforces IAM least privilege.

| # | Claim | Status | Evidence (file / test) |
|---|---|---|---|
| R1 | LangGraph multi-agent system: supervisor with detection, exposure and access agents | 🟡 | Detection agent with its own tools (`agents/detection/tools.py`: `query_events`, `get_timeline`, `score_identity`) and LLM explanations (`agents/detection/agent.py`); tests `tests/integration/test_detection_api.py`. **Pending:** exposure and access agents (Phases 5–6), LangGraph supervisor (Phase 7). |
| R2 | Over AWS CloudTrail logs | 🟡 | flaws.cloud dataset loaded: 1,939,207 records → **1,225,784 unique events** (713,423 byte-identical duplicates removed by `eventID`), 336 identities, 2017-02-12 → 2020-10-07 (see [Ingestion](#ingestion-flawscloud)). Code: `src/threatloom/ingestion/`, `db/models.py`; tests `tests/unit/test_normalizer.py`, `test_cloudtrail_loader.py`, `test_lambda_handler.py`, `tests/integration/test_events_ingestion.py`. **Pending:** this account's own trail (needs CloudTrail enabled, Phase 10). |
| R3 | Unsupervised anomaly model (Isolation Forest) | ✅ | `src/threatloom/ml/train_unsupervised.py` (300 trees, trained without labels), registered as `threatloom-isoforest`, saved with skops (no pickle). Test PR-AUC 0.244, recall 0.84 at 2.75 FP/day; the only model that catches 100% of recon bursts, including when they were never labelled. Scores stored per identity-window in `identity_windows` by `jobs/detect.py` (8,374 real windows scored, see [Detection on real traffic](#detection-on-real-flawscloud-traffic)). |
| R4 | Supervised anomaly model (XGBoost) | ✅ | `src/threatloom/ml/train_supervised.py` (class-weighted, early stopping on validation PR-AUC), registered as `threatloom-xgboost`. Test PR-AUC 0.904, P@100 = 1.00; drops sharply on attack types it never saw (leave-one-scenario-out). Labels from attack injection ([data/labels/README.md](data/labels/README.md)). |
| R5 | Engineered per-identity features | ✅ | 18 features per 1-hour identity window: volume, diversity, error/AccessDenied ratios, write and off-hours ratios, MITRE-mapped sensitive APIs, and *first-seen* behaviour (new actions, regions, IPs, user agents vs. the identity's own history, computed backwards only). `src/threatloom/ml/features.py`, `tests/unit/test_features.py`, `notebooks/02_feature_engineering.ipynb`. Dataset: 55,924 windows, 1,066 labelled attacks by injection ([data/labels/README.md](data/labels/README.md)). |
| R6 | Evaluated via precision@k and PR-AUC | ✅ | `src/threatloom/ml/evaluate.py` (`make eval`): P@10/50/100, PR-AUC, recall and FP/day at a validation-chosen threshold, per-scenario recall, leave-one-scenario-out. Chronological split, test period never used for selection. `tests/unit/test_evaluate.py`, `notebooks/03_model_comparison.ipynb`. |
| R7 | MLOps pipeline with MLflow model registry | 🟡 | MLflow server (Postgres backend) in `docker-compose.yml`; every run logs params, metrics (incl. the serving threshold), features and git commit; `ml/registry.py` registers each model and moves the `production` alias only if validation PR-AUC improves (demonstrated: v2 of both models registered, not promoted; `tests/unit/test_registry.py`). The API loads `models:/<name>@production` (`GET /api/models`, `POST /api/detections/run`, `api/routes/detections.py`). **Pending:** scheduled weekly retrain job (Phase 8). |
| R8 | Drift monitoring | ⬜ | |
| R9 | Automated vulnerability management: CVSS, EPSS, CISA KEV, code reachability | ⬜ | |
| R10 | Least-privilege IAM policies from actual CloudTrail usage | ⬜ | |
| R11 | RAG chatbot (Bedrock embeddings, pgvector hybrid search) over MITRE ATT&CK and runbooks | ⬜ | |
| R12 | Evaluated with RAGAS | ⬜ | |
| R13 | Hardened against prompt injection | ⬜ | |
| R14 | Human-in-the-loop approval | ⬜ | |
| R15 | JWT-secured RESTful APIs via FastAPI and SQLAlchemy | ✅ | `src/threatloom/api/`: OAuth2 password login issuing HS256 JWTs (`security.py`), argon2id password hashes, role guards viewer < analyst < admin (`deps.py`), admin-only user creation, service-key auth for `/api/ingest`; routes for findings, identities, events, detections, models; OpenAPI at `/api/docs`. Async SQLAlchemy repositories in `db/repositories/`. Tests: `tests/integration/test_auth_api.py` (forged, expired, `alg=none` and deactivated-user tokens rejected), `test_detection_api.py`, `test_ingest_api.py`, `tests/unit/test_security.py`. |
| R16 | Deployed on AWS (EC2, Lambda, S3, EventBridge, Secrets Manager) via Terraform and Docker | ⬜ | |
| R17 | GitHub Actions CI/CD via OIDC | ⬜ | `ci.yml` exists (lint, types, tests); OIDC deploy not yet |
| R18 | pytest unit/integration tests | 🟡 | 100 tests (`tests/unit`, `tests/integration` with a throwaway pgvector Postgres via testcontainers), 80% branch coverage, run in CI with the coverage report uploaded. **Pending:** `tests/smoke` against the deployed URL (Phase 10). |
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

## Anomaly detection metrics

<!-- anomaly-metrics:start -->
Test period: 2020-04-08 to 2020-10-07 (8,389 identity-hours, 189 injected-attack windows).
Threshold for FP/day and recall chosen on validation at 80% recall.

| Model | P@10 | P@50 | P@100 | PR-AUC | Recall @thr | FP/day @thr |
|---|---|---|---|---|---|---|
| Rule baseline | 0.20 | 0.12 | 0.14 | 0.362 | 0.79 | 0.92 |
| Isolation Forest | 0.20 | 0.24 | 0.22 | 0.244 | 0.84 | 2.75 |
| XGBoost | 1.00 | 1.00 | 1.00 | 0.904 | 0.71 | 0.01 |

Recall per scenario at each model's validation threshold:

| Scenario | Test windows | Rule baseline | Isolation Forest | XGBoost | XGBoost, scenario unseen |
|---|---|---|---|---|---|
| credential_access_low_and_slow | 17 | 0.76 | 0.24 | 0.12 | 0.00 |
| cryptomining | 29 | 0.90 | 0.90 | 0.86 | 0.79 |
| defense_evasion | 11 | 1.00 | 0.91 | 0.82 | 0.82 |
| persistence_backdoor_user | 51 | 0.82 | 0.94 | 0.86 | 0.37 |
| privilege_escalation | 29 | 0.86 | 0.83 | 0.66 | 0.69 |
| recon_burst | 41 | 0.51 | 1.00 | 0.66 | 0.02 |
| s3_exfiltration | 11 | 1.00 | 0.55 | 0.82 | 0.73 |
<!-- anomaly-metrics:end -->

Measured 2026-12-08: `make train && make eval`, dataset seed 42, 800 injected attacks.

**How to read these numbers**

* **XGBoost looks near-perfect on attacks it has seen.** Its top 100 alerts are all real
  attacks, at about 1 false positive every six months. That reflects how the labels were made:
  the injected scenarios have consistent shapes (bursts of distinct actions, sensitive APIs,
  new regions), and a supervised model learns those shapes. Read it as an upper bound, not
  as expected real-world performance.
* **It does not generalise to unseen attack types.** In the leave-one-scenario-out column,
  XGBoost was retrained without any labels for the scenario being tested. Recall then falls
  to 0.02 on recon bursts, 0.37 on backdoor-user persistence and 0.00 on low-and-slow
  credential access. A supervised detector only finds what it has been taught.
* **Isolation Forest is weak at ranking but has wide coverage.** Its PR-AUC (0.244) is lower
  than the rules (0.362), because the real CTF traffic is full of unusual-but-unlabelled
  windows that it also flags. That is the price of needing no labels. It catches 100% of
  recon bursts and 94% of backdoor-user windows at 2.75 FP/day, exactly where XGBoost-unseen
  fails.
* **The rule baseline is competitive on recall (0.79) but ranks poorly** (P@10 = 0.20). Real
  CTF windows with mass `RunInstances` and permission probing score as high as injected
  attacks. It is the only detector that catches most low-and-slow secret reads (0.76),
  thanks to the `sensitive_api` rule.
* **XGBoost recall at its threshold is below target (0.71 vs 0.80).** Validation separation
  was almost perfect, so the 80%-recall threshold landed at 0.995. Slightly different
  attacks in the test period then fall just below it, which shows that thresholds tuned on a
  small validation set are brittle. Validation PR-AUC was 0.99 against 0.90 on test.

**Design decision this drives:** the detection agent (Phase 4) will not trust one model. It
raises a finding when XGBoost *or* Isolation Forest exceeds its validation threshold, and
records which detectors and rules fired, so the unsupervised model covers novel behaviour and
XGBoost provides a precise, well-ranked top of the queue.

**Limitations:** labels are synthetic, and real CTF probing is labelled 0. Test-period
positives are few (11–51 windows per scenario), so per-scenario recalls carry roughly
±0.1–0.15 sampling error.

## Detection on real flaws.cloud traffic

Measured 2026-12-08 with `python -m threatloom.jobs.detect --since 2020-04-08 --until 2020-10-08`
(the test period of the **real** events only, no injected attacks), production models v1:

| Metric | Value |
|---|---|
| Identities active / events of history loaded | 311 / 1,202,413 |
| Identity-hours scored (stored in `identity_windows`) | 8,374 |
| Findings raised | 519 over 183 days = **2.8 per day** (critical 1, medium 169, low 349) |
| Run time / peak memory | 2 min 19 s / 2.3 GB (laptop, WSL2) |

The 2.8 alerts/day matches the FP/day measured on the labelled test set (Isolation Forest 2.75,
XGBoost 0.01), so the offline evaluation predicts the live alert volume. The single critical
finding is an anonymous principal calling high-impact S3 APIs with an error spike and an
enumeration burst (both detectors fired; top SHAP features: `write_ratio`, `n_sensitive`,
`n_distinct_ips`). This background is CTF traffic, so many "false positives" are in fact
real probing that the labels count as normal.

## RAG evaluation (RAGAS) *(Phase 8)*

## Prompt-injection red-team *(Phase 8)*

## IAM least-privilege reduction *(Phase 6)*
