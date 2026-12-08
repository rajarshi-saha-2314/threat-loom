"""Append-only audit log. There is deliberately no update or delete method."""

from collections.abc import Sequence
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from threatloom.db.models import AuditLog


class AuditRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def record(
        self,
        actor: str,
        action: str,
        target_type: str,
        target_id: str | int,
        details: dict[str, Any] | None = None,
    ) -> AuditLog:
        entry = AuditLog(
            actor=actor,
            action=action,
            target_type=target_type,
            target_id=str(target_id),
            details=details or {},
        )
        self.session.add(entry)
        await self.session.flush()
        return entry

    async def for_target(self, target_type: str, target_id: str | int) -> Sequence[AuditLog]:
        result = await self.session.scalars(
            select(AuditLog)
            .where(AuditLog.target_type == target_type, AuditLog.target_id == str(target_id))
            .order_by(AuditLog.at, AuditLog.id)
        )
        return result.all()
