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

## Controls in place (Phase 4: API, auth, detection agent)

| Risk | Control | Where / test |
|---|---|---|
| Password theft from the database | argon2id hashes (salted, memory-hard); passwords never logged; min length 12 | `api/security.py`; `test_password_hash_is_salted_argon2id_and_verifies` |
| Token forgery / algorithm confusion | HS256 pinned on decode (the token's own `alg` is ignored, `none` rejected); `iss`, `exp`, `iat`, `sub` required; 60-minute lifetime | `decode_access_token`; `test_alg_none_and_missing_claims_are_rejected`, `test_protected_routes_reject_missing_forged_and_expired_tokens` |
| Weak or default signing key in production | Settings refuse the dev JWT secret when `ENVIRONMENT=prod` and any secret under 32 characters | `config.py`; `test_production_refuses_dev_or_short_jwt_secret` |
| Account enumeration on login | Identical error and an argon2 verification even for unknown emails (equal timing) | `routes/auth.py`; `test_login_failures_look_identical` |
| Privilege escalation | Role guards (viewer < analyst < admin) on every route; no self-registration; the role is re-read from the DB on each request, so revocation is immediate | `api/deps.py`; `test_only_admins_can_register_users`, `test_viewer_is_read_only`, `test_deactivated_user_is_locked_out_immediately` |
| Unauthenticated log injection via the ingest endpoint | Separate service key compared in constant time (`hmac.compare_digest`); endpoint disabled when the key is unset, empty or under 16 characters (a blank env var can never mean "accept an empty key"); batch size capped at 5,000; records re-validated by the normaliser | `require_ingest_key`, `routes/ingest.py`; `tests/integration/test_ingest_api.py`, `test_ingest_endpoint_is_disabled_without_a_strong_key` |
| Lambda sending logs over plain HTTP | Poster refuses non-HTTPS URLs; key read from Secrets Manager at runtime, never in env vars | `lambda_handler.make_http_poster`; `test_http_poster_requires_https` |
| Prompt injection through log content (user agents, error messages are attacker-controlled) | Evidence is truncated and passed only inside an `<evidence>` block the system prompt marks as untrusted data; the LLM explains evidence but cannot change scores, severity or status (code computes them) | `agents/detection/agent.py`; `test_findings_api_triage_and_explain`. A dedicated guardrail follows in Phase 7 |
| Unbounded LLM spend | Provider defaults to an offline fake; Bedrock answers cached in Postgres; failed or truncated answers are not cached; explanations stored on the finding | `llm/factory.py`, `llm/cache.py`; `tests/integration/test_llm_cache.py` |
| Untraceable triage decisions | Every status change, explanation and user creation goes to the append-only `audit_log` | `db/repositories/audit.py` (no update/delete methods) |
| Expensive admin operations used as a denial of service | Detection over the API is admin-only and limited to 31 days per call | `routes/detections.py`; `test_admin_runs_detection_through_the_api_with_production_models` |

## Controls in place (Phase 5: exposure agent, approvals)

| Risk | Control | Where / test |
|---|---|---|
| An agent (or a prompt-injected LLM) takes a remediation action on its own | Agents and routes can only *request* an action. The request stores the exact payload; only `POST /approvals/{id}/approve` (admin) runs it, through executors registered at start-up (today only `github_issue.create`) | `guardrails/approval.py`; `test_issue_is_created_only_after_approval` |
| An approved action runs twice (double click, two approvers, retry) | Row lock (`SELECT … FOR UPDATE`) on decision; executed, rejected and failed requests are final; duplicate pending/executed requests for the same target are refused (409) | `ApprovalGate.decide`; same test, `test_rejection_and_failures` |
| A single person requests and approves their own change | Optional four-eyes rule (`APPROVAL_FOUR_EYES=true`): the approver must differ from the requester (a requester may still withdraw). Off by default for the single-user demo, every decision audited either way | `test_rejection_and_failures` |
| Approver approves something different from what runs | The approval holds the full issue (repo, title, body, labels) and the executor receives exactly that object | `test_issue_is_created_only_after_approval` asserts equality |
| Untraceable remediation | `approval.requested`, `.approved`/`.rejected`, `.executed`/`.failed` written to the append-only `audit_log` with the result | asserted in the approval test |
| Over-privileged GitHub credential | Fine-grained token, *Issues: read/write* on the target repositories only, from Secrets Manager in production; without a token the executor is a dry run. Repository names are validated against `owner/name` | `integrations/github_issues.py` |
| API abused to read arbitrary directories or pull arbitrary images | Scans only accept the *name* of a target from `SCAN_TARGETS`; scanning is analyst-only | `routes/exposure.py`; `test_scan_ranks_vulnerabilities` (unknown target → 404, viewer → 403) |
| Malicious code in a scanned repository | Scanners never install or execute the target: pip-audit runs `--no-deps --disable-pip` over a pinned requirements export, reachability is a static AST parse (`ast.parse`, no imports) | `scanners.py`, `reachability.py` |
| Shell injection through scanner arguments | Fixed argument lists, `subprocess.run` without a shell, 15-minute timeout | `scanners._run` |
| Scanner image swapped upstream | Trivy container pinned by tag **and** sha256 digest | `scanners.TRIVY_IMAGE` |
| Hammering or being blocked by public vulnerability APIs | NVD calls spaced 6 s (0.6 s with a key), EPSS batched 100 per call, KEV fetched once; all responses cached in Postgres with TTLs | `enrichment.py`; `test_enricher_combines_sources_and_caches` (second run makes zero calls) |

## Controls in place (Phase 6: access agent)

| Risk | Control | Where / test |
|---|---|---|
| ThreatLoom changes IAM in the account | It never does: there is no IAM write call anywhere in the code. An approved recommendation is only *marked accepted* with the documents and the commands a human runs | `agents/access/agent.py` (`accept_recommendation`); `test_recommendation_flow` asserts `applied_to_aws: false` |
| A recommendation widens access | Kept actions inherit the exact Resource / NotResource / Condition of the statements that granted them; Denies copied unchanged; the new policy is re-evaluated in tests to grant every kept action and none of the removed ones | `policy_generator.py`; `test_least_privilege_keeps_used_actions_scopes_and_denies`, `test_action_granted_by_two_scoped_statements_keeps_both_scopes` |
| A compromised identity's activity becomes "needed" permissions | Events inside hours flagged by the detection agent are excluded by default and listed (`used_only_while_flagged`) | `usage_analyzer.py`; `test_activity_in_flagged_hours_is_not_learned` |
| Missing logs lead to "remove everything" | No conclusive events in the window → the agent refuses (422) | `test_refuses_without_policies_or_evidence` |
| Failed calls counted as permission | Only successful calls and EC2 dry runs count; AccessDenied-type errors are recorded as denied attempts; other errors ignored | `test_recommendation_flow` (throttled `RunInstances` not kept) |
| Malformed or resource-based policies accepted | Strict validation (Effect, exactly one of Action/NotAction and Resource/NotResource, action syntax, Condition type, no Principal) before storing; storing policies is admin-only | `policy_parser.py`; `test_parse_rejects_invalid_statements` |

## Threat model *(planned, Phase 7 and Phase 11)*

Planned topics: prompt injection (direct and indirect, via retrieved chunks), secret and
ARN leakage in LLM output, an over-privileged agent, JWT theft, approval bypass, and
supply-chain risk in dependencies and images.

## Deployment hardening *(planned, Phase 10)*
