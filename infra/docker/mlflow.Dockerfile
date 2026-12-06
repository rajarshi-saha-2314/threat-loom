# syntax=docker/dockerfile:1
# MLflow tracking server + model registry. The official image lacks a Postgres driver,
# so this small image pins MLflow and adds psycopg 3 (SQLAlchemy 2.1+ maps postgresql:// to
# psycopg 3, not psycopg2). Keep MLFLOW_VERSION equal to the mlflow client version in
# uv.lock once it is added (Phase 3).

FROM python:3.12-slim
ARG MLFLOW_VERSION=3.18.0
RUN pip install --no-cache-dir "mlflow==${MLFLOW_VERSION}" "psycopg[binary]==3.3.9" \
 && groupadd --system --gid 10001 mlflow \
 && useradd --system --uid 10001 --gid mlflow --no-create-home --shell /usr/sbin/nologin mlflow \
 && mkdir -p /mlflow/artifacts && chown mlflow:mlflow /mlflow/artifacts
USER mlflow
EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=3s --start-period=30s --retries=5 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:5000/health', timeout=2).status == 200 else 1)"]
# Backend store URI and allowed hosts come from the environment (see docker-compose.yml).
CMD ["sh", "-c", "exec mlflow server --host 0.0.0.0 --port 5000 --backend-store-uri \"$MLFLOW_BACKEND_STORE_URI\" --artifacts-destination \"${MLFLOW_ARTIFACTS_DESTINATION:-/mlflow/artifacts}\""]
