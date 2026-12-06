"""FastAPI application factory.

A factory (rather than a module-level app built at import time) lets tests build an app
with different settings, and keeps start-up side effects such as logging setup explicit.

Routing: every route, the OpenAPI schema and the docs live under `/api` *inside* the app.
Caddy forwards `/api/*` unchanged, so the same URLs work locally (http://localhost:8000/api/docs)
and in production (https://threatloom.duckdns.org/api/docs) with no prefix stripping.
(FastAPI deprecated `FastAPI(root_path=...)`, and a server-level root path would need the
proxy to strip the prefix, which breaks the docs when the API is hit directly.)
"""

from fastapi import APIRouter, FastAPI

from threatloom.api.routes import health
from threatloom.config import Settings, get_settings
from threatloom.logging import configure_logging


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)

    prefix = settings.api_prefix
    app = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        openapi_url=f"{prefix}/openapi.json",
        docs_url=f"{prefix}/docs",
        redoc_url=None,
    )

    api = APIRouter(prefix=prefix)
    api.include_router(health.router)
    app.include_router(api)
    return app


app = create_app()
