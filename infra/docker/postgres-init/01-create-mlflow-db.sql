-- Runs once, on first start of an empty Postgres volume (docker-entrypoint-initdb.d).
-- MLflow keeps its tracking/registry metadata in its own database on the same server,
-- so there is one Postgres to run, back up and restore. Owner = POSTGRES_USER.
CREATE DATABASE mlflow;
