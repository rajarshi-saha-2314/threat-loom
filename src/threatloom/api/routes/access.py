"""Access agent API: identity policies, least-privilege recommendations and their approval."""

from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from threatloom.agents.access.agent import AccessAgent, AccessError, approval_payload
from threatloom.agents.access.policy_parser import PolicyError, parse_policy
from threatloom.api.deps import Admin, Analyst, SessionDep, Viewer
from threatloom.db.models import Approval, Policy, PolicyRecommendation
from threatloom.db.repositories.audit import AuditRepository
from threatloom.guardrails.approval import ApprovalError, ApprovalGate

router = APIRouter(prefix="/access", tags=["access"])


class PolicyIn(BaseModel):
    identity_key: str = Field(min_length=1, max_length=2048)
    name: str = Field(pattern=r"^[\w+=,.@-]{1,128}$")
    document: dict[str, Any]


class PolicyOut(PolicyIn):
    source: str
    updated_by: str
    updated_at: datetime


class RecommendationIn(BaseModel):
    identity_key: str = Field(min_length=1, max_length=2048)
    lookback_days: int = Field(default=90, ge=1, le=1500)
    until: datetime | None = None
    exclude_anomalies: bool = True  # ignore activity in hours flagged by the detection agent


class RecommendationOut(BaseModel):
    id: int
    identity_key: str
    lookback_days: int
    period_start: datetime
    period_end: datetime
    summary: dict[str, Any]
    created_by: str
    created_at: datetime
    approval_id: int | None
    approval_status: str | None = None


class RecommendationDetail(RecommendationOut):
    original: dict[str, Any]
    recommended: list[Any]
    by_service: dict[str, Any]
    changes: list[Any]
    diff_text: str


async def _approval_status(session: SessionDep, rec: PolicyRecommendation) -> str | None:
    if rec.approval_id is None:
        return None
    approval = await session.get(Approval, rec.approval_id)
    return approval.status if approval else None


async def _get(session: SessionDep, rec_id: int) -> PolicyRecommendation:
    rec = await session.get(PolicyRecommendation, rec_id)
    if rec is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Recommendation not found")
    return rec


@router.get("/policies", response_model=list[PolicyOut])
async def list_policies(
    _: Viewer, session: SessionDep, identity_key: Annotated[str, Query(max_length=2048)]
) -> list[PolicyOut]:
    rows = await session.scalars(
        select(Policy).where(Policy.identity_key == identity_key).order_by(Policy.name)
    )
    return [PolicyOut.model_validate(r, from_attributes=True) for r in rows]


@router.put("/policies", response_model=PolicyOut)
async def put_policy(body: PolicyIn, user: Admin, session: SessionDep) -> PolicyOut:
    """Store (or replace) a policy attached to an identity. Validated before storing."""
    try:
        parse_policy(body.document, body.name)
    except PolicyError as exc:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, f"Invalid policy: {exc}"
        ) from None
    stmt = insert(Policy).values(**body.model_dump(), source="upload", updated_by=user.email)
    stmt = stmt.on_conflict_do_update(
        index_elements=["identity_key", "name"],
        set_={"document": stmt.excluded.document, "source": "upload", "updated_by": user.email},
    )
    await session.execute(stmt)
    await AuditRepository(session).record(
        user.email, "access.policy_stored", "identity", body.identity_key, {"name": body.name}
    )
    await session.commit()
    row = await session.scalar(
        select(Policy).where(Policy.identity_key == body.identity_key, Policy.name == body.name)
    )
    return PolicyOut.model_validate(row, from_attributes=True)


@router.post(
    "/recommendations", response_model=RecommendationDetail, status_code=status.HTTP_201_CREATED
)
async def create_recommendation(
    body: RecommendationIn, user: Analyst, session: SessionDep, request: Request
) -> RecommendationDetail:
    agent: AccessAgent = request.app.state.access_agent
    try:
        rec = await agent.recommend(
            session, body.identity_key, lookback_days=body.lookback_days, until=body.until,
            exclude_anomalies=body.exclude_anomalies, requested_by=user.email,
        )  # fmt: skip
    except (AccessError, PolicyError) as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None
    await session.commit()
    return RecommendationDetail.model_validate(rec, from_attributes=True)


@router.get("/recommendations", response_model=list[RecommendationOut])
async def list_recommendations(
    _: Viewer,
    session: SessionDep,
    identity_key: str | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[RecommendationOut]:
    stmt = select(PolicyRecommendation).order_by(PolicyRecommendation.id.desc()).limit(limit)
    if identity_key:
        stmt = stmt.where(PolicyRecommendation.identity_key == identity_key)
    out = []
    for rec in await session.scalars(stmt):
        item = RecommendationOut.model_validate(rec, from_attributes=True)
        item.approval_status = await _approval_status(session, rec)
        out.append(item)
    return out


@router.get("/recommendations/{rec_id}", response_model=RecommendationDetail)
async def get_recommendation(rec_id: int, _: Viewer, session: SessionDep) -> RecommendationDetail:
    rec = await _get(session, rec_id)
    out = RecommendationDetail.model_validate(rec, from_attributes=True)
    out.approval_status = await _approval_status(session, rec)
    return out


@router.post("/recommendations/{rec_id}/approval", status_code=status.HTTP_201_CREATED)
async def request_approval(
    rec_id: int, user: Analyst, session: SessionDep, request: Request
) -> dict[str, Any]:
    """Queue the recommendation for an admin's decision. Nothing is applied to AWS."""
    rec = await _get(session, rec_id)
    if not rec.recommended:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Nothing to approve")
    gate: ApprovalGate = request.app.state.approval_gate
    try:
        approval = await gate.request(
            session, action="iam_policy.accept", target_type="policy_recommendation",
            target_id=rec.id, payload=approval_payload(rec), requested_by=user.email,
        )  # fmt: skip
    except ApprovalError as exc:
        raise HTTPException(exc.status_code, str(exc)) from None
    rec.approval_id = approval.id
    await session.commit()
    return {"approval_id": approval.id, "status": approval.status}
