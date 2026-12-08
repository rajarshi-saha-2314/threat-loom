"""FastAPI application factory.

A factory (rather than a module-level app built at import time) lets tests build an app
with different settings, and keeps start-up side effects such as logging setup explicit.

Routing: every route, the OpenAPI schema and the docs live under `/api` *inside* the app.
Caddy forwards `/api/*` unchanged, so the same URLs work locally (http://localhost:8000/api/docs)
and in production (https://threatloom.duckdns.org/api/docs) with no prefix stripping.
(FastAPI deprecated `FastAPI(root_path=...)`, and a server-level root path would need the
proxy to strip the prefix, which breaks the docs when the API is hit directly.)
"""

from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager

from fastapi import APIRouter, FastAPI
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from threatloom.agents.detection.scoring import DetectionModels, load_detection_models
from threatloom.api.routes import auth, detections, findings, health, identities, ingest
from threatloom.config import Settings, get_settings
from threatloom.db.session import make_engine
from threatloom.llm.base import ChatModel
from threatloom.llm.factory import make_chat_model
from threatloom.logging import configure_logging


def create_app(
    settings: Settings | None = None,
    sessionmaker: async_sessionmaker[AsyncSession] | None = None,
    llm: ChatModel | None = None,
    detection_models_loader: Callable[[], DetectionModels] = load_detection_models,
) -> FastAPI:
    """Build the app. Tests pass their own sessionmaker (test DB) and a fake LLM."""
    settings = settings or get_settings()
    configure_logging(settings.log_level)
    owns_engine = sessionmaker is None
    if sessionmaker is None:
        engine = make_engine(settings.database_url.get_secret_value())
        sessionmaker = async_sessionmaker(engine, expire_on_commit=False)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        yield
        if owns_engine:
            await sessionmaker.kw["bind"].dispose()

    prefix = settings.api_prefix
    app = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        openapi_url=f"{prefix}/openapi.json",
        docs_url=f"{prefix}/docs",
        redoc_url=None,
        lifespan=lifespan,
        swagger_ui_parameters={"persistAuthorization": True},
    )
    app.state.settings = settings
    app.state.sessionmaker = sessionmaker
    app.state.llm = llm or make_chat_model(settings, sessionmaker)
    app.state.detection_models_loader = detection_models_loader  # MLflow, loaded lazily
    app.state.detection_models = None

    api = APIRouter(prefix=prefix)
    for module in (health, auth, findings, identities, detections, ingest):
        api.include_router(module.router)
    app.include_router(api)
    return app


app = create_app()
