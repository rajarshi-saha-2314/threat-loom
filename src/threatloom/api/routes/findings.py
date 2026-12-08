"""Findings queue: list, inspect, triage (status changes) and explain with the detection agent."""

from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query, status
from pydantic import BaseModel, Field

from threatloom.agents.detection.agent import DetectionAgent
from threatloom.api.deps import Analyst, LlmDep, SessionDep, SettingsDep, Viewer
from threatloom.db.models import Finding
from threatloom.db.repositories.audit import AuditRepository
from threatloom.db.repositories.findings import FindingRepository

router = APIRouter(prefix="/findings", tags=["findings"])

Severity = Literal["low", "medium", "high", "critical"]
Status = Literal["open", "acknowledged", "dismissed", "resolved"]


class FindingOut(BaseModel):
    id: int
    kind: str
    title: str
    severity: str
    score: float
    status: str
    identity_key: str | None
    window_start: datetime | None
    window_end: datetime | None
    created_at: datetime
    updated_at: datetime


class FindingDetail(FindingOut):
    details: dict[str, Any]
    explanation: str | None
    history: list[dict[str, Any]]


class FindingPage(BaseModel):
    total: int
    items: list[FindingOut]


class StatusUpdate(BaseModel):
    status: Status
    note: str | None = Field(default=None, max_length=1000)


class Explanation(BaseModel):
    finding_id: int
    explanation: str
    cached: bool


def _out(f: Finding) -> FindingOut:
    return FindingOut.model_validate(f, from_attributes=True)


async def _get_or_404(repo: FindingRepository, finding_id: int) -> Finding:
    finding = await repo.get(finding_id)
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found")
    return finding


@router.get("", response_model=FindingPage)
async def list_findings(
    _: Viewer,
    session: SessionDep,
    status_: Annotated[Status | None, Query(alias="status")] = None,
    severity: Severity | None = None,
    kind: str | None = None,
    identity_key: str | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> FindingPage:
    items, total = await FindingRepository(session).list(
        status=status_,
        severity=severity,
        kind=kind,
        identity_key=identity_key,
        limit=limit,
        offset=offset,
    )
    return FindingPage(total=total, items=[_out(f) for f in items])


@router.get("/summary")
async def summary(_: Viewer, session: SessionDep) -> dict[str, dict[str, int]]:
    """Counts by status and severity (for dashboards)."""
    return await FindingRepository(session).counts()


@router.get("/{finding_id}", response_model=FindingDetail)
async def get_finding(finding_id: int, _: Viewer, session: SessionDep) -> FindingDetail:
    finding = await _get_or_404(FindingRepository(session), finding_id)
    history = await AuditRepository(session).for_target("finding", finding_id)
    return FindingDetail(
        **_out(finding).model_dump(),
        details=finding.details,
        explanation=finding.explanation,
        history=[
            {"at": h.at, "actor": h.actor, "action": h.action, "details": h.details}
            for h in history
        ],
    )


@router.patch("/{finding_id}", response_model=FindingOut)
async def update_status(
    finding_id: int, body: StatusUpdate, user: Analyst, session: SessionDep
) -> FindingOut:
    """Triage a finding. Every change is written to the audit log."""
    finding = await _get_or_404(FindingRepository(session), finding_id)
    previous = finding.status
    finding.status = body.status
    await AuditRepository(session).record(
        user.email,
        "finding.status_changed",
        "finding",
        finding_id,
        {"from": previous, "to": body.status, "note": body.note},
    )
    await session.commit()
    await session.refresh(finding)
    return _out(finding)


@router.post("/{finding_id}/explain", response_model=Explanation)
async def explain(
    finding_id: int, user: Analyst, session: SessionDep, llm: LlmDep, settings: SettingsDep
) -> Explanation:
    """Ask the detection agent for a plain-English explanation (stored on the finding)."""
    finding = await _get_or_404(FindingRepository(session), finding_id)
    if finding.explanation:
        return Explanation(finding_id=finding_id, explanation=finding.explanation, cached=True)
    if finding.kind != "anomaly":
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "Only anomalies can be explained"
        )
    text = await DetectionAgent(llm, settings.llm_max_tokens).explain_finding(session, finding)
    finding.explanation = text
    await AuditRepository(session).record(
        user.email, "finding.explained", "finding", finding_id, {"model": llm.model_id}
    )
    await session.commit()
    return Explanation(finding_id=finding_id, explanation=text, cached=False)
