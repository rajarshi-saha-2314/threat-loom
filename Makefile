# ThreatLoom task runner. Runs on Linux: WSL Ubuntu for local dev, ubuntu-24.04 in CI.
# Tools run as `python -m <tool>` from the project venv so versions always come from uv.lock.
# Targets are added phase by phase (train, eval, deploy, backup come later).

SHELL := bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

PY := .venv/bin/python
COMPOSE := docker compose

.PHONY: detect api create-admin help
help: ## List targets
	@grep -hE '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

# ---------------------------------------------------------------- setup
.PHONY: dev
dev: ## Install all deps (locked) and the git pre-commit hooks
	uv sync --locked --all-groups
	$(PY) -m pre_commit install

# ---------------------------------------------------------------- quality
.PHONY: format
format: ## Auto-format and auto-fix lint issues
	$(PY) -m ruff format .
	$(PY) -m ruff check --fix .

.PHONY: lint
lint: ## Ruff lint + format check
	$(PY) -m ruff check .
	$(PY) -m ruff format --check .

.PHONY: typecheck
typecheck: ## mypy (strict) on src/threatloom
	$(PY) -m mypy

.PHONY: unit
unit: ## Unit tests only (fast, no Docker)
	$(PY) -m pytest tests/unit

.PHONY: integration
integration: ## Integration tests (throwaway Postgres via testcontainers; needs Docker)
	$(PY) -m pytest tests/integration

.PHONY: cov
cov: ## Unit + integration tests with coverage report (what CI runs)
	$(PY) -m pytest tests/unit tests/integration --cov --cov-report=term-missing --cov-report=xml

.PHONY: test
test: lint typecheck cov ## Full gate: lint + types + all tests with coverage

.PHONY: secrets-scan
secrets-scan: ## Scan the repo against the detect-secrets baseline
	git ls-files -z | xargs -0 $(PY) -m detect_secrets.pre_commit_hook --baseline .secrets.baseline

# ---------------------------------------------------------------- database
.PHONY: migrate
migrate: ## Apply Alembic migrations to DATABASE_URL (local compose DB by default)
	$(PY) -m alembic upgrade head

LOGS ?= data/raw/flaws_cloudtrail_logs.tar
.PHONY: ingest
ingest: ## Load CloudTrail logs into the DB (LOGS=<.tar | .json(.gz) | dir>)
	$(PY) -m threatloom.ingestion.cloudtrail_loader $(LOGS)

# ---------------------------------------------------------------- ML
.PHONY: dataset
dataset: ## Export events, inject labelled attacks, build the time-split feature table
	$(PY) -m threatloom.ml.dataset

.PHONY: train
train: ## Train Isolation Forest + XGBoost, log to MLflow, promote if better (needs mlflow up)
	$(PY) -m threatloom.ml.train_unsupervised
	$(PY) -m threatloom.ml.train_supervised

.PHONY: eval
eval: ## Score baseline vs production models on the test period; updates EVALUATION.md
	$(PY) -m threatloom.ml.evaluate

# ---------------------------------------------------------------- local stack
.PHONY: detect
detect: ## Score identity-hours with the production models and raise findings (SINCE/UNTIL = YYYY-MM-DD)
	$(PY) -m threatloom.jobs.detect $(if $(SINCE),--since $(SINCE)) $(if $(UNTIL),--until $(UNTIL))

.PHONY: scan
scan: ## Exposure agent: scan SCAN_TARGETS (TARGETS="a b" to pick some)
	$(PY) -m threatloom.jobs.nightly_scan $(TARGETS)

.PHONY: access-review
access-review: ## Access agent: least-privilege review (IDENTITY=arn POLICIES="a.json b.json" DAYS UNTIL)
	$(PY) -m threatloom.jobs.access_review $(IDENTITY) $(foreach f,$(POLICIES),--policy-file $(f)) --days $(or $(DAYS),90) $(if $(UNTIL),--until $(UNTIL))

.PHONY: api
api: ## Run the API on the host with auto-reload (http://localhost:8000/api/docs)
	$(PY) -m uvicorn threatloom.api.main:app --reload --port 8000

.PHONY: create-admin
create-admin: ## Create an admin user (EMAIL=...; prompts for the password)
	$(PY) -m threatloom.api.cli create-user $(EMAIL) --role admin

.PHONY: up
up: ## Build and start db, mlflow, api, ui (needs Docker and .env)
	$(COMPOSE) up -d --build

.PHONY: down
down: ## Stop the stack (keeps volumes)
	$(COMPOSE) down

.PHONY: logs
logs: ## Follow stack logs
	$(COMPOSE) logs -f --tail=100

.PHONY: ps
ps: ## Show stack status
	$(COMPOSE) ps
