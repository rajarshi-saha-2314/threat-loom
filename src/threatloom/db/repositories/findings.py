"""Data access for `findings`."""

from collections.abc import Sequence
from typing import Any

from sqlalchemy import case, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from threatloom.db.models import SEVERITIES, Finding

# critical first, then high, ...
_SEVERITY_RANK = case(
    {s: i for i, s in enumerate(reversed(SEVERITIES))}, value=Finding.severity, else_=99
)


class FindingRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def add_many(self, rows: Sequence[dict[str, Any]]) -> int:
        """Insert new findings; ones with an existing `dedup_key` are left untouched, so an
        analyst's status changes survive re-running detection."""
        if not rows:
            return 0
        stmt = (
            insert(Finding)
            .on_conflict_do_nothing(index_elements=[Finding.dedup_key])
            .returning(Finding.id)
        )
        result = await self.session.execute(stmt, list(rows))
        return len(result.all())

    async def get(self, finding_id: int) -> Finding | None:
        return await self.session.get(Finding, finding_id)

    async def list(
        self,
        *,
        status: str | None = None,
        severity: str | None = None,
        kind: str | None = None,
        identity_key: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[Sequence[Finding], int]:
        """A page of findings, most severe and highest-scoring first, plus the total count."""
        stmt = select(Finding)
        for column, value in (
            (Finding.status, status),
            (Finding.severity, severity),
            (Finding.kind, kind),
            (Finding.identity_key, identity_key),
        ):
            if value is not None:
                stmt = stmt.where(column == value)
        total = await self.session.scalar(select(func.count()).select_from(stmt.subquery())) or 0
        page = await self.session.scalars(
            stmt.order_by(_SEVERITY_RANK, Finding.score.desc(), Finding.id)
            .limit(limit)
            .offset(offset)
        )
        return page.all(), total

    async def counts(self) -> dict[str, dict[str, int]]:
        rows = await self.session.execute(
            select(Finding.status, Finding.severity, func.count()).group_by(
                Finding.status, Finding.severity
            )
        )
        out: dict[str, dict[str, int]] = {}
        for status, severity, n in rows:
            out.setdefault(status, {})[severity] = n
        return out
