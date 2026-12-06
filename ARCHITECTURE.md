# Architecture

> Updated each phase. Sections marked *(planned)* are not built yet.

## Local development stack (Phase 0)

```mermaid
flowchart LR
    dev[Developer] -->|:8000| api[FastAPI api<br/>/api/health]
    dev -->|:8501| ui[Streamlit ui]
    dev -->|:5000| mlflow[MLflow server]
    ui -->|HTTP| api
    api --> db[(Postgres 16 + pgvector<br/>db: threatloom)]
    mlflow --> mldb[(same Postgres<br/>db: mlflow)]
    mlflow --> art[(artifact volume)]
```

- All ports are bound to `127.0.0.1` only. Nothing in local dev listens on the LAN.
- MLflow keeps its metadata in a separate `mlflow` database on the same Postgres container,
  so there is one database server to run, back up and restore. Its artifacts go to a
  local volume in dev and to S3 in prod.

### API routing under `/api`

Every route, the OpenAPI schema and the Swagger docs are mounted under `/api` **inside the
app** (`APIRouter(prefix="/api")`). In production, Caddy forwards
`https://threatloom.duckdns.org/api/*` to the API **without stripping the prefix**. The same
URLs (`/api/health`, `/api/docs`) therefore work locally and behind the proxy, with no
proxy-specific configuration.

Why not `root_path`: FastAPI deprecated `FastAPI(root_path=...)`. A server-level
`--root-path` assumes the proxy strips the prefix, and then the docs break when the API is
hit directly on `:8000`.

## Agent graph *(planned, Phase 4 and Phase 7)*

## Data flow *(planned, Phase 1 onward)*

## Deployment *(planned, Phase 10)*

## How it would scale *(planned)*
