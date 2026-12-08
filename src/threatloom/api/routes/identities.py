"""Identity views backed by the detection agent's tools: events, timeline, scores, investigation."""

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Query
from pydantic import BaseModel

from threatloom.agents.detection.agent import DetectionAgent
from threatloom.agents.detection.tools import (
    EventView,
    IdentityScore,
    Timeline,
    get_timeline,
    query_events,
    score_identity,
)
from threatloom.api.deps import Analyst, LlmDep, SessionDep, SettingsDep, Viewer

router = APIRouter(tags=["identities"])


@router.get("/events", response_model=list[EventView])
async def search_events(
    _: Viewer,
    session: SessionDep,
    identity_key: str | None = None,
    action: Annotated[str | None, Query(examples=["iam:CreateUser"])] = None,
    start: datetime | None = None,
    end: datetime | None = None,
    errors_only: bool = False,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[EventView]:
    return await query_events(
        session,
        identity_key=identity_key,
        action=action,
        start=start,
        end=end,
        errors_only=errors_only,
        limit=limit,
    )


# identity keys are ARNs ("arn:aws:iam::123:user/alice"), hence the :path converter.
@router.get("/identities/{identity_key:path}/timeline", response_model=Timeline)
async def timeline(
    identity_key: str,
    _: Viewer,
    session: SessionDep,
    start: datetime | None = None,
    end: datetime | None = None,
) -> Timeline:
    return await get_timeline(session, identity_key, start, end)


@router.get("/identities/{identity_key:path}/score", response_model=IdentityScore)
async def score(
    identity_key: str,
    _: Viewer,
    session: SessionDep,
    start: datetime | None = None,
    end: datetime | None = None,
) -> IdentityScore:
    return await score_identity(session, identity_key, start, end)


class InvestigationOut(BaseModel):
    identity_key: str
    score: IdentityScore
    summary: str
    model: str
    cached: bool
    hours_analysed: int


@router.post("/identities/{identity_key:path}/investigate", response_model=InvestigationOut)
async def investigate(
    identity_key: str,
    _: Analyst,
    session: SessionDep,
    llm: LlmDep,
    settings: SettingsDep,
    start: datetime | None = None,
    end: datetime | None = None,
) -> InvestigationOut:
    result = await DetectionAgent(llm, settings.llm_max_tokens).investigate(
        session, identity_key, start, end
    )
    return InvestigationOut(
        identity_key=identity_key,
        score=result.score,
        summary=result.summary,
        model=result.model,
        cached=result.cached,
        hours_analysed=len(result.timeline.hours),
    )
