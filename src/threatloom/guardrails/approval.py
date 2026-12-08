"""Approval gate (R14): no remediation runs without an explicit human approval.

Agents and API routes can only *request* an action. The request stores the exact payload
that will be executed, so the approver sees precisely what they approve. Approving runs the
registered executor once; the outcome (executed or failed) and every step are written to
the audit log. Executed and rejected requests are final: nothing can run twice.
"""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from threatloom.db.models import Approval
from threatloom.db.repositories.audit import AuditRepository
from threatloom.logging import get_logger

log = get_logger(__name__)

Executor = Callable[[dict[str, Any]], Awaitable[dict[str, Any]]]


class ApprovalError(Exception):
    def __init__(self, message: str, status_code: int = 409) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass
class ApprovalGate:
    executors: dict[str, Executor]
    four_eyes: bool = False

    async def request(
        self,
        session: AsyncSession,
        *,
        action: str,
        target_type: str,
        target_id: str | int,
        payload: dict[str, Any],
        requested_by: str,
    ) -> Approval:
        if action not in self.executors:
            raise ApprovalError(f"unknown action {action}", 422)
        existing = await session.scalar(
            select(Approval).where(
                Approval.action == action,
                Approval.target_type == target_type,
                Approval.target_id == str(target_id),
                Approval.status.in_(("pending", "executed")),
            )
        )
        if existing is not None:
            raise ApprovalError(f"already {existing.status} as approval {existing.id}")
        approval = Approval(
            action=action,
            target_type=target_type,
            target_id=str(target_id),
            payload=payload,
            status="pending",
            requested_by=requested_by,
        )
        session.add(approval)
        await session.flush()
        await AuditRepository(session).record(
            requested_by, "approval.requested", "approval", approval.id,
            {"action": action, "target": f"{target_type}:{target_id}"},
        )  # fmt: skip
        return approval

    async def decide(
        self,
        session: AsyncSession,
        approval_id: int,
        *,
        approver: str,
        approve: bool,
        note: str | None = None,
    ) -> Approval:
        # Row lock: two approvers clicking at once cannot both execute the action.
        approval = await session.scalar(
            select(Approval).where(Approval.id == approval_id).with_for_update()
        )
        if approval is None:
            raise ApprovalError("approval not found", 404)
        if approval.status != "pending":
            raise ApprovalError(f"approval is already {approval.status}")
        # Four-eyes guards execution only: a requester may still withdraw (reject) their own.
        if approve and self.four_eyes and approver == approval.requested_by:
            raise ApprovalError("four-eyes rule: you cannot approve your own request", 403)

        approval.decided_by, approval.decided_at = approver, datetime.now(UTC)
        approval.decision_note = note
        audit = AuditRepository(session)
        if not approve:
            approval.status = "rejected"
            await audit.record(
                approver, "approval.rejected", "approval", approval.id, {"note": note}
            )
            return approval

        await audit.record(approver, "approval.approved", "approval", approval.id, {"note": note})
        try:
            approval.result = await self.executors[approval.action](approval.payload)
            approval.status = "executed"
        except Exception as exc:  # the failure is recorded; the request cannot be retried
            log.warning(
                "approved action failed", extra={"approval": approval.id, "error": str(exc)}
            )
            approval.result = {"error": str(exc)}
            approval.status = "failed"
        await audit.record(
            "system:approval-gate", f"approval.{approval.status}", "approval", approval.id,
            {"action": approval.action, "result": approval.result},
        )  # fmt: skip
        return approval
