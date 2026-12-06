"""Liveness endpoint used by Docker health checks, the deploy smoke test and uptime checks.

It deliberately does not touch the database: liveness answers "is the process up?".
A separate readiness check (DB reachable, model loaded) is added once those exist.
"""

from importlib.metadata import version
from typing import Literal

from fastapi import APIRouter
from pydantic import BaseModel

router = APIRouter(tags=["health"])


class HealthResponse(BaseModel):
    status: Literal["ok"]
    version: str


@router.get("/health", response_model=HealthResponse)
async def health() -> HealthResponse:
    return HealthResponse(status="ok", version=version("threatloom"))
