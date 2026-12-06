#!/usr/bin/env bash
# Run strict mypy on src/threatloom.
#
# Natively when mypy can load. On this Windows dev machine, Smart App Control blocks
# mypy's compiled `librt` dependency, so we fall back to a throwaway Linux container
# (same Python, same locked versions as CI). The container's venv and uv cache live in
# named Docker volumes, so only the first run is slow.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ "${OS:-}" == "Windows_NT" ]]; then PY=.venv/Scripts/python.exe; else PY=.venv/bin/python; fi
if "$PY" -c "import mypy.api" 2>/dev/null; then
  exec "$PY" -m mypy "$@"
fi

echo "typecheck: mypy cannot load natively (Windows Smart App Control); running it in Docker" >&2
export MSYS_NO_PATHCONV=1   # stop Git Bash rewriting container paths like /src
IMAGE=threatloom-typecheck:local
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  docker build -q -t "$IMAGE" - >/dev/null <<'EOF'
FROM python:3.12-slim
RUN pip install --no-cache-dir uv==0.12.24
EOF
fi

SRC="$(pwd -W 2>/dev/null || pwd)"
exec docker run --rm \
  -v "$SRC":/src:ro \
  -v threatloom-typecheck-venv:/venv \
  -v threatloom-uv-cache:/root/.cache/uv \
  -e UV_PROJECT_ENVIRONMENT=/venv -e UV_LINK_MODE=copy -e UV_PYTHON_DOWNLOADS=never \
  -e MYPY_CACHE_DIR=/venv/.mypy_cache \
  -w /src "$IMAGE" \
  sh -c 'uv sync --locked --no-install-project -q && /venv/bin/python -m mypy "$@"' sh "$@"
