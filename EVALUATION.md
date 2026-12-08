# Evaluation

This file has two jobs: (1) map every resume claim to the code and tests that prove it,
and (2) record **measured** metrics. A row is marked ✅ only when the claim is implemented,
tested and demonstrable. Numbers are copied from real runs, never estimated.

## Resume checklist

> **ThreatLoom: Multi-Agent AI Security Copilot for AWS**
> Built an AI-for-Cyber platform that detects cloud threats, prioritizes vulnerabilities, and enforces IAM least privilege.

| # | Claim | Status | Evidence (file / test) |
|---|---|---|---|
| R1 | LangGraph multi-agent system: supervisor with detection, exposure and access agents | 🟡 | Detection agent with its own tools (`agents/detection/tools.py`: `query_events`, `get_timeline`, `score_identity`) and LLM explanations (`agents/detection/agent.py`); tests `tests/integration/test_detection_api.py`. Exposure agent (`agents/exposure/agent.py`: scan → enrich → reachability → rank, Phase 5). Access agent (`agents/access/agent.py`, Phase 6). **Pending:** LangGraph supervisor (Phase 7). |
| R2 | Over AWS CloudTrail logs | 🟡 | flaws.cloud dataset loaded: 1,939,207 records → **1,225,784 unique events** (713,423 byte-identical duplicates removed by `eventID`), 336 identities, 2017-02-12 → 2020-10-07 (see [Ingestion](#ingestion-flawscloud)). Code: `src/threatloom/ingestion/`, `db/models.py`; tests `tests/unit/test_normalizer.py`, `test_cloudtrail_loader.py`, `test_lambda_handler.py`, `tests/integration/test_events_ingestion.py`. **Pending:** this account's own trail (needs CloudTrail enabled, Phase 10). |
| R3 | Unsupervised anomaly model (Isolation Forest) | ✅ | `src/threatloom/ml/train_unsupervised.py` (300 trees, trained without labels), registered as `threatloom-isoforest`, saved with skops (no pickle). Test PR-AUC 0.244, recall 0.84 at 2.75 FP/day; the only model that catches 100% of recon bursts, including when they were never labelled. Scores stored per identity-window in `identity_windows` by `jobs/detect.py` (8,374 real windows scored, see [Detection on real traffic](#detection-on-real-flawscloud-traffic)). |
| R4 | Supervised anomaly model (XGBoost) | ✅ | `src/threatloom/ml/train_supervised.py` (class-weighted, early stopping on validation PR-AUC), registered as `threatloom-xgboost`. Test PR-AUC 0.904, P@100 = 1.00; drops sharply on attack types it never saw (leave-one-scenario-out). Labels from attack injection ([data/labels/README.md](data/labels/README.md)). |
| R5 | Engineered per-identity features | ✅ | 18 features per 1-hour identity window: volume, diversity, error/AccessDenied ratios, write and off-hours ratios, MITRE-mapped sensitive APIs, and *first-seen* behaviour (new actions, regions, IPs, user agents vs. the identity's own history, computed backwards only). `src/threatloom/ml/features.py`, `tests/unit/test_features.py`, `notebooks/02_feature_engineering.ipynb`. Dataset: 55,924 windows, 1,066 labelled attacks by injection ([data/labels/README.md](data/labels/README.md)). |
| R6 | Evaluated via precision@k and PR-AUC | ✅ | `src/threatloom/ml/evaluate.py` (`make eval`): P@10/50/100, PR-AUC, recall and FP/day at a validation-chosen threshold, per-scenario recall, leave-one-scenario-out. Chronological split, test period never used for selection. `tests/unit/test_evaluate.py`, `notebooks/03_model_comparison.ipynb`. |
| R7 | MLOps pipeline with MLflow model registry | 🟡 | MLflow server (Postgres backend) in `docker-compose.yml`; every run logs params, metrics (incl. the serving threshold), features and git commit; `ml/registry.py` registers each model and moves the `production` alias only if validation PR-AUC improves (demonstrated: v2 of both models registered, not promoted; `tests/unit/test_registry.py`). The API loads `models:/<name>@production` (`GET /api/models`, `POST /api/detections/run`, `api/routes/detections.py`). **Pending:** scheduled weekly retrain job (Phase 8). |
| R8 | Drift monitoring | ⬜ | |
| R9 | Automated vulnerability management: CVSS, EPSS, CISA KEV, code reachability | ✅ | `agents/exposure/`: pip-audit (uv.lock / requirements) and Trivy (images) → OSV aliases + NVD CVSS + FIRST EPSS + CISA KEV, cached in Postgres → AST import reachability (`.py` and notebooks) → documented risk formula (`prioritizer.py`, [ARCHITECTURE](ARCHITECTURE.md#exposure-agent-phase-5)) → ranked `vulnerabilities` + actionable findings. Run on 4 of my repos and the ThreatLoom API image: 297 vulnerabilities ranked, see [Exposure agent on real repositories](#exposure-agent-on-real-repositories). Tests: `tests/unit/test_exposure.py` (parsers, CVSS vectors, enrichment + cache, reachability, ranking edge cases), `tests/integration/test_exposure_api.py`. |
| R10 | Least-privilege IAM policies from actual CloudTrail usage | ✅ | `agents/access/`: `policy_parser.py` (Allow/Deny, Action/NotAction, Resource/NotResource, Condition, `*`/`?` wildcards, case-insensitive), `catalog.py` (23,752 actions from AWS's policy-generator service map), `usage_analyzer.py` (CloudTrail event → IAM action, only authorised calls count), `policy_generator.py` (explicit actions per original resource scope, Denies kept, split under the 6,144-char limit, pattern-by-pattern diff). Flagged anomaly hours are excluded by default. On flaws.cloud `Level6`: **87.7% fewer granted actions** (3,447 → 425), **98.6%** (→ 48) when hours ThreatLoom flagged are excluded; see [IAM least-privilege reduction](#iam-least-privilege-reduction). Tests: `tests/unit/test_access.py` (tricky wildcards, NotAction, scoped/conditional denies, multi-scope grants, size split), `tests/integration/test_access_api.py`. |
| R11 | RAG chatbot (Bedrock embeddings, pgvector hybrid search) over MITRE ATT&CK and runbooks | ⬜ | |
| R12 | Evaluated with RAGAS | ⬜ | |
| R13 | Hardened against prompt injection | ⬜ | |
| R14 | Human-in-the-loop approval | ✅ | `guardrails/approval.py`: agents and routes can only *request* a remediation; the stored payload runs only on `POST /api/approvals/{id}/approve` (admin), once (row lock, final states), optional four-eyes rule, every step in `audit_log`. GitHub issues (`integrations/github_issues.py`) are created only by the approved executor. Tests: `test_issue_is_created_only_after_approval`, `test_rejection_and_failures`. Demonstrated on a real fetch-wise finding (dry run: no GitHub token configured). IAM recommendations use the same gate (`iam_policy.accept`): approval records acceptance and the manual apply commands, and nothing is applied to AWS (`test_recommendation_flow`). |
| R15 | JWT-secured RESTful APIs via FastAPI and SQLAlchemy | ✅ | `src/threatloom/api/`: OAuth2 password login issuing HS256 JWTs (`security.py`), argon2id password hashes, role guards viewer < analyst < admin (`deps.py`), admin-only user creation, service-key auth for `/api/ingest`; routes for findings, identities, events, detections, models; OpenAPI at `/api/docs`. Async SQLAlchemy repositories in `db/repositories/`. Tests: `tests/integration/test_auth_api.py` (forged, expired, `alg=none` and deactivated-user tokens rejected), `test_detection_api.py`, `test_ingest_api.py`, `tests/unit/test_security.py`. |
| R16 | Deployed on AWS (EC2, Lambda, S3, EventBridge, Secrets Manager) via Terraform and Docker | ⬜ | |
| R17 | GitHub Actions CI/CD via OIDC | ⬜ | `ci.yml` exists (lint, types, tests); OIDC deploy not yet |
| R18 | pytest unit/integration tests | 🟡 | 170 tests (`tests/unit`, `tests/integration` with a throwaway pgvector Postgres via testcontainers), 81% branch coverage, run in CI with the coverage report uploaded. **Pending:** `tests/smoke` against the deployed URL (Phase 10). |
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

## Exposure agent on real repositories

`make scan` on 2026-12-08 over four of my own Python repositories (pinned dependencies only;
nothing installed or executed) and ThreatLoom's own API container image (Trivy 0.67.2).

| Target | Packages | Vulnerabilities | P1 | P2 | P3 | P4 | Reachability | Queued as findings |
|---|---|---|---|---|---|---|---|---|
| fetch-wise (requirements.txt) | 7 | 4 | 0 | 1 | 2 | 1 | 4 imported | 3 |
| deal-drift (requirements.txt) | 80 | 50 | 0 | 5 | 45 | 0 | 50 not imported | 50 |
| ThreatLoom (uv.lock) | 107 | 0 | | | | | | 0 |
| case-lens (backend uv.lock) | 70 | 0 | | | | | | 0 |
| `threatloom-api` image (Debian 13 + Python) | 123 | 243 | 1 | 20 | 186 | 36 | 243 unknown (OS packages) | 45 (only 48 of 243 have a fix) |

No vulnerability in any target was in CISA KEV, so the KEV override was not exercised on real
data (it is covered by `test_kev_and_reachable_beats_critical_cvss_that_is_not_imported`).

**Ranked example: reachability changes the order.** Top of each Python target:

| Rank | Target | CVE | Package | CVSS | EPSS pct | Reachability | Risk = CVSS + EPSS + KEV + reach | Priority |
|---|---|---|---|---|---|---|---|---|
| 1 | fetch-wise | CVE-2026-68770 | sentence-transformers 3.3.1 (fix 5.6.0) | 9.3 | 0.53 | imported (`src/agent.py`, `src/guardrails.py`) | 37.2 + 13.1 + 0 + 15 = **65.3** | P2 |
| 2 | deal-drift | CVE-2026-112403 | pillow 12.3.0 (fix 13.0.0) | 9.2 | 0.78 | not imported | 36.8 + 19.6 + 0 + 0 = **56.4** | P2 |
| … | deal-drift | CVE-2026-96639 | pillow 12.3.0 | **9.8** | 0.55 | not imported | 39.2 + 13.6 + 0 + 0 = **52.8** | P2 |

The sentence-transformers CVE (a `trust_remote_code=False` bypass that runs code from a model
directory) outranks a CVSS 9.8 in deal-drift because fetch-wise really imports the package in
its agent code, while deal-drift only installs pillow as a matplotlib dependency (verified by
hand: deal-drift's 21 Python files import `bs4`, never `PIL`, `urllib3`, `certifi` or
`soupsieve`). A CVSS-only ranking would put the never-imported pillow CVE (9.8) first.

**What the image scan taught us (honest).** The base image carries 243 OS CVEs, 195 of
them with no fixed Debian package (e.g. the single P1, CVE-2005-2541 in `tar`: CVSS 10, but a
20-year-old "by design" behaviour Debian will not change). Queueing all of them created 207
findings, which is the alert fatigue ThreatLoom exists to prevent. Policy since: every
vulnerability stays ranked under `/api/vulnerabilities`, but only *actionable* ones (a fix
exists, or KEV) become findings: 207 → 45. The top actionable item is CVE-2026-124709 in
OpenSSL 3.5.9 (fix 3.5.10 in Debian), i.e. *rebuild the image on a fresh base*. OS packages
also have no import-level reachability (`unknown`, weighted 0.5); a call-graph or runtime
signal would be needed to do better.

**Cost and speed.** First run: 153 CVEs looked up on NVD at the public rate limit (6 s each),
5 min 46 s for the four repositories; re-scans of the same targets made 0 network calls and
finished in seconds (`enrichment_cache`: 153 NVD, 153 EPSS, 54 OSV entries, 1 KEV feed). One
run hit a transient DNS failure mid-way, which crashed the job; enrichment now retries
transient errors (3 attempts with backoff) and the nightly job reports a failed target and
carries on (`test_one_failing_target_does_not_stop_the_others`).

**Remediation, end to end (R14).** On the fetch-wise finding above: `POST
/api/findings/570/remediation` drafted the issue *"[security] CVE-2026-68770: upgrade
sentence-transformers 3.3.1"* (status `pending`, nothing executed); `POST
/api/approvals/1/approve` ran it once; `audit_log` holds `approval.requested` →
`approval.approved` → `approval.executed`. With no `GITHUB_TOKEN` configured the executor
returned a dry run instead of opening the issue.

## IAM least-privilege reduction

`make access-review` on the flaws.cloud `Level6` user (its leaked keys are the CTF's last
level), 90 days to 2020-10-08 (17,657 conclusive events), against the policies the CTF
walkthrough shows attached to it: `MySecurityAudit` and `list_apigateways`
([provenance](data/knowledge/iam_policies/README.md)).

| | Granted actions | Services | Used (kept) | Reduction | Documents (≤ 6,144 chars) |
|---|---|---|---|---|---|
| Learning from all activity | 3,447 | 210 | 425 in 68 services | **87.7%** | 3 |
| Excluding the 43 hours ThreatLoom flagged (default) | 3,445 | 209 | 48 in 14 services | **98.6%** | 1 |

**Before → after, pattern by pattern** (excerpt of `diff_text`, default run):

```
# 3445 actions granted across 209 services; 48 used -> 98.61% fewer actions
- sagemaker:List*                                    removed           used 0/107
- sagemaker:Describe*                                removed           used 0/85
~ ec2:Describe*                                      narrowed          used 7/195
~ iam:List*                                          narrowed          used 15/43
~ iam:Get*                                           narrowed          used 8/41
~ lambda:List*                                       narrowed          used 2/29
  apigateway:GET                                     kept              used 1/1
```

The recommended policy lists 48 explicit actions (e.g. `ec2:DescribeInstances`,
`ec2:DescribeSnapshots`, `iam:GetAccountAuthorizationDetails`, `iam:GetRolePolicy`, ...) on
`*`, plus `apigateway:GET` kept under **both** original resource scopes (the us-west-2 REST
APIs from `list_apigateways` and SecurityAudit's API Gateway paths): an action granted by
several scoped statements keeps every scope, so nothing the identity used is cut off.

**Why exclude flagged hours.** Level6 *is* a leaked key: 16,312 of its 17,657 events (92%)
fall in hours the detection agent flagged, and 378 of the 425 actions it used appear *only*
in those hours: account-wide enumeration sweeps (`autoscaling:Describe*`, `athena:List*`,
`cloudformation:GetTemplate`, ...). A usage-based policy learned from them would turn an
attacker's reconnaissance into "required" permissions. The exclusion depends on the
detector, whose false positives are documented above (2.8 alerts/day on this account), so the
API reports the excluded actions (`used_only_while_flagged`) and can be re-run with
`exclude_anomalies=false`; analysts dismissing a false-positive finding brings those hours
back.

**Honest caveats.**
* *The before-policy is a stand-in.* The 2017 `MySecurityAudit` content is not public; we use
  AWS's current SecurityAudit (v95), which covers services that did not exist then (e.g. 100
  `bedrock:*` actions). Evidence it is broader: **160 of the 350 actions Level6 was denied in
  2020 are granted by the stand-in**. Excluding just those, the all-activity reduction is
  87.1% instead of 87.7%; the real 2017 figure would be lower still.
* *Mapping coverage.* Every event in the window mapped to an IAM action (or to a call that
  needs none, like `sts:GetCallerIdentity`); 5 of those actions are not in today's catalog because the services were retired: 2 CodeStar
  actions Level6 used (kept, because the policy's `codestar:List*` still matches them) and 3
  CloudHSM Classic calls that were denied anyway. All 5 are reported as `unmapped`, not guessed. One used action (`elasticbeanstalk:ListAvailableSolutionStacks`) is not granted by
  the stand-in at all, again pointing at the 2017/2026 policy difference.
* *Action level, not resource level.* Usage is matched per action; resource scopes are copied
  from the original statements rather than narrowed to the ARNs actually touched.
* *Only successful calls count* (plus EC2 dry runs). Other errors are inconclusive: on this
  account 222,646 `RunInstances` calls by Level6 failed with throttling, which says nothing
  about permission. The 350 denied attempts are reported separately.

Speed: 2.7 s end to end for this identity (two usage passes over its events in Postgres plus
generation), 150 MB RSS.

## RAG evaluation (RAGAS) *(Phase 8)*

## Prompt-injection red-team *(Phase 8)*
