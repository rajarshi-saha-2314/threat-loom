"""Data access for `identity_windows` (scored identity-hours)."""

from collections.abc import Sequence
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from threatloom.db.models import IdentityWindow


class WindowRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def upsert_many(self, rows: Sequence[dict[str, Any]]) -> int:
        """Insert or re-score windows (re-running detection with a new model updates them)."""
        if not rows:
            return 0
        stmt = insert(IdentityWindow)
        stmt = stmt.on_conflict_do_update(
            index_elements=[IdentityWindow.identity_key, IdentityWindow.window_start],
            set_={
                c: stmt.excluded[c]
                for c in (
                    "features",
                    "isoforest_score",
                    "xgboost_score",
                    "rule_score",
                    "alert",
                    "model_versions",
                    "scored_at",
                )
            },
        )
        await self.session.execute(stmt, list(rows))
        return len(rows)

    async def for_identity(
        self, identity_key: str, start: datetime | None = None, end: datetime | None = None
    ) -> Sequence[IdentityWindow]:
        stmt = select(IdentityWindow).where(IdentityWindow.identity_key == identity_key)
        if start is not None:
            stmt = stmt.where(IdentityWindow.window_start >= start)
        if end is not None:
            stmt = stmt.where(IdentityWindow.window_start < end)
        result = await self.session.scalars(stmt.order_by(IdentityWindow.window_start))
        return result.all()
