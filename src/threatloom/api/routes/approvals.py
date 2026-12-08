"""Human-in-the-loop remediation (R14).

An analyst *requests* a remediation (today: a GitHub issue for a vulnerability finding). The
request stores the exact issue that will be opened; an admin reviews it and approves or
rejects it. Only approval executes the action, once, and every step is audited.
"""

from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from threatloom.agents.exposure.agent import issue_draft
from threatloom.api.deps import Admin, Analyst, SessionDep, SettingsDep, Viewer
from threatloom.db.models import Approval, User
from threatloom.db.repositories.findings import FindingRepository
from threatloom.db.repositories.vulnerabilities import VulnerabilityRepository
from threatloom.guardrails.approval import ApprovalError, ApprovalGate

router = APIRouter(tags=["approvals"])

ApprovalStatus = Literal["pending", "rejected", "executed", "failed"]


class ApprovalOut(BaseModel):
    id: int
    action: str
    target_type: str
    target_id: str
    payload: dict[str, Any]
    status: str
    requested_by: str
    requested_at: datetime
    decided_by: str | None
    decided_at: datetime | None
    decision_note: str | None
    result: dict[str, Any] | None


class Decision(BaseModel):
    note: str | None = Field(default=None, max_length=1000)


def _out(a: Approval) -> ApprovalOut:
    return ApprovalOut.model_validate(a, from_attributes=True)


def _gate(request: Request) -> ApprovalGate:
    gate: ApprovalGate = request.app.state.approval_gate
    return gate


@router.post(
    "/findings/{finding_id}/remediation",
    response_model=ApprovalOut,
    status_code=status.HTTP_201_CREATED,
)
async def request_remediation(
    finding_id: int, user: Analyst, session: SessionDep, settings: SettingsDep, request: Request
) -> ApprovalOut:
    """Draft a GitHub issue for a vulnerability finding and queue it for approval."""
    finding = await FindingRepository(session).get(finding_id)
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found")
    if finding.kind != "vulnerability":
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "Only vulnerability findings have remediations"
        )
    d = finding.details
    vuln = await VulnerabilityRepository(session).find(
        d["target"], d["package"], d["installed_version"], d["vuln_id"]
    )
    target = settings.scan_targets.get(d["target"])
    if vuln is None or target is None or not target.github_repo:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "No GitHub repository configured for this target"
        )
    try:
        approval = await _gate(request).request(
            session,
            action="github_issue.create",
            target_type="finding",
            target_id=finding_id,
            payload=issue_draft(vuln, target.github_repo),
            requested_by=user.email,
        )
    except ApprovalError as exc:
        raise HTTPException(exc.status_code, str(exc)) from None
    await session.commit()
    return _out(approval)


@router.get("/approvals", response_model=list[ApprovalOut])
async def list_approvals(
    _: Viewer,
    session: SessionDep,
    status_: Annotated[ApprovalStatus | None, Query(alias="status")] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[ApprovalOut]:
    stmt = select(Approval).order_by(Approval.id.desc()).limit(limit)
    if status_ is not None:
        stmt = stmt.where(Approval.status == status_)
    return [_out(a) for a in await session.scalars(stmt)]


@router.get("/approvals/{approval_id}", response_model=ApprovalOut)
async def get_approval(approval_id: int, _: Viewer, session: SessionDep) -> ApprovalOut:
    approval = await session.get(Approval, approval_id)
    if approval is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Approval not found")
    return _out(approval)


async def _decide(
    approval_id: int,
    approve: bool,
    user: User,
    body: Decision,
    session: AsyncSession,
    request: Request,
) -> ApprovalOut:
    try:
        approval = await _gate(request).decide(
            session, approval_id, approver=user.email, approve=approve, note=body.note
        )
    except ApprovalError as exc:
        raise HTTPException(exc.status_code, str(exc)) from None
    await session.commit()
    return _out(approval)


@router.post("/approvals/{approval_id}/approve", response_model=ApprovalOut)
async def approve(
    approval_id: int, user: Admin, session: SessionDep, request: Request, body: Decision
) -> ApprovalOut:
    """Approve and execute the stored payload (admin only)."""
    return await _decide(approval_id, True, user, body, session, request)


@router.post("/approvals/{approval_id}/reject", response_model=ApprovalOut)
async def reject(
    approval_id: int, user: Admin, session: SessionDep, request: Request, body: Decision
) -> ApprovalOut:
    return await _decide(approval_id, False, user, body, session, request)
