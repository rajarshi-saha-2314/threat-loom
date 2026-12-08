"""Data access for `vulnerabilities`."""

from collections.abc import Sequence
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from threatloom.db.models import Vulnerability


class VulnerabilityRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def upsert_many(self, rows: Sequence[dict[str, Any]]) -> None:
        """Insert new rows; for known ones refresh enrichment, score and last_seen."""
        if not rows:
            return
        stmt = insert(Vulnerability)
        keep = {"id", "target", "package", "installed_version", "vuln_id", "first_seen"}
        stmt = stmt.on_conflict_do_update(
            index_elements=["target", "package", "installed_version", "vuln_id"],
            set_={c: stmt.excluded[c] for c in rows[0] if c not in keep}
            | {"last_seen": func.now()},
        )
        await self.session.execute(stmt, list(rows))

    async def list(
        self, *, target: str | None = None, priority: str | None = None, limit: int = 100,
        offset: int = 0,
    ) -> tuple[Sequence[Vulnerability], int]:  # fmt: skip
        stmt = select(Vulnerability)
        if target is not None:
            stmt = stmt.where(Vulnerability.target == target)
        if priority is not None:
            stmt = stmt.where(Vulnerability.priority == priority)
        total = await self.session.scalar(select(func.count()).select_from(stmt.subquery())) or 0
        page = await self.session.scalars(
            stmt.order_by(
                Vulnerability.risk_score.desc(),
                Vulnerability.epss.desc().nulls_last(),
                Vulnerability.vuln_id,
            )
            .limit(limit)
            .offset(offset)
        )
        return page.all(), total

    async def get(self, vuln_pk: int) -> Vulnerability | None:
        return await self.session.get(Vulnerability, vuln_pk)

    async def find(
        self, target: str, package: str, version: str, vuln_id: str
    ) -> Vulnerability | None:
        return await self.session.scalar(
            select(Vulnerability).where(
                Vulnerability.target == target,
                Vulnerability.package == package,
                Vulnerability.installed_version == version,
                Vulnerability.vuln_id == vuln_id,
            )
        )
