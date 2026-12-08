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

from threatloom.agents.access.agent import AccessAgent, accept_recommendation
from threatloom.agents.detection.scoring import DetectionModels, load_detection_models
from threatloom.agents.exposure.agent import ExposureAgent
from threatloom.agents.exposure.enrichment import Enricher, PostgresCache
from threatloom.api.routes import (
    access,
    approvals,
    auth,
    detections,
    exposure,
    findings,
    health,
    identities,
    ingest,
)
from threatloom.config import Settings, get_settings
from threatloom.db.session import make_engine
from threatloom.guardrails.approval import ApprovalGate
from threatloom.integrations.github_issues import GitHubIssues
from threatloom.llm.base import ChatModel
from threatloom.llm.factory import make_chat_model
from threatloom.logging import configure_logging


def create_app(
    settings: Settings | None = None,
    sessionmaker: async_sessionmaker[AsyncSession] | None = None,
    llm: ChatModel | None = None,
    detection_models_loader: Callable[[], DetectionModels] = load_detection_models,
    exposure_agent: ExposureAgent | None = None,
    approval_gate: ApprovalGate | None = None,
    access_agent: AccessAgent | None = None,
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
    nvd_key = settings.nvd_api_key.get_secret_value() if settings.nvd_api_key else None
    app.state.exposure_agent = exposure_agent or ExposureAgent(
        Enricher(PostgresCache(sessionmaker), nvd_api_key=nvd_key), sessionmaker
    )
    app.state.access_agent = access_agent or AccessAgent()  # loads the action catalog
    github_token = settings.github_token.get_secret_value() if settings.github_token else None
    # The only actions that can ever run are the executors registered here, and only
    # through an approved request.
    app.state.approval_gate = approval_gate or ApprovalGate(
        executors={
            "github_issue.create": GitHubIssues(github_token).create_issue,
            "iam_policy.accept": accept_recommendation,  # records acceptance; never calls AWS
        },
        four_eyes=settings.approval_four_eyes,
    )

    api = APIRouter(prefix=prefix)
    for module in (
        health,
        auth,
        findings,
        identities,
        detections,
        exposure,
        access,
        approvals,
        ingest,
    ):
        api.include_router(module.router)
    app.include_router(api)
    return app


app = create_app()
