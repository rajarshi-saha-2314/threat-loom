"""Liveness endpoint used by Docker health checks, the deploy smoke test and uptime checks.

`/health` deliberately does not touch the database: liveness answers "is the process up?".
`/health/ready` also checks the database, for deploy smoke tests.
"""

from importlib.metadata import version
from typing import Literal

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import text

from threatloom.api.deps import SessionDep, SettingsDep

router = APIRouter(tags=["health"])


class HealthResponse(BaseModel):
    status: Literal["ok"]
    version: str


@router.get("/health", response_model=HealthResponse)
async def health() -> HealthResponse:
    return HealthResponse(status="ok", version=version("threatloom"))


class ReadyResponse(BaseModel):
    status: Literal["ready"]
    database: Literal["ok"]
    llm_provider: str


@router.get("/health/ready", response_model=ReadyResponse)
async def ready(session: SessionDep, settings: SettingsDep) -> ReadyResponse:
    try:
        await session.execute(text("SELECT 1"))
    except Exception as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "database unavailable") from exc
    return ReadyResponse(status="ready", database="ok", llm_provider=settings.llm_provider)
