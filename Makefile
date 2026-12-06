# ThreatLoom task runner. Recipes use bash (Git Bash on Windows, bash on Linux/CI).
# Tools run as `python -m <tool>` through the project venv rather than via the .exe
# wrappers uv generates, because Windows Smart App Control blocks those unsigned wrappers.
# Targets are added phase by phase (train, eval, deploy, backup come later).

SHELL := bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

ifeq ($(OS),Windows_NT)
  PY := .venv/Scripts/python.exe
else
  PY := .venv/bin/python
endif

COMPOSE := docker compose

.PHONY: help
help: ## List targets
	@grep -hE '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

# ---------------------------------------------------------------- setup
.PHONY: venv
venv: ## Create .venv (stdlib venv on Windows: its launcher passes Smart App Control)
ifeq ($(OS),Windows_NT)
	@test -x $(PY) || "$$(uv python find 3.12)" -m venv .venv
else
	@test -x $(PY) || uv venv --python 3.12
endif

.PHONY: dev
dev: venv ## Install all deps (locked) and the git pre-commit hooks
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
typecheck: ## mypy (strict) on src/threatloom (falls back to Docker on Windows)
	bash scripts/typecheck.sh

.PHONY: unit
unit: ## pytest with coverage
	$(PY) -m pytest --cov --cov-report=term-missing --cov-report=xml

.PHONY: test
test: lint typecheck unit ## Full gate: lint + types + tests (what CI runs)

.PHONY: secrets-scan
secrets-scan: ## Scan the repo against the detect-secrets baseline
	git ls-files -z | xargs -0 $(PY) -m detect_secrets.pre_commit_hook --baseline .secrets.baseline

# ---------------------------------------------------------------- local stack
.PHONY: up
up: ## Build and start db, mlflow, api, ui (needs Docker Desktop and .env)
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
