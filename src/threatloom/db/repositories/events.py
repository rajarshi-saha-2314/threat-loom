"""Data access for the `events` table.

Repositories keep SQL out of the API routes, agents and jobs: callers ask questions in
domain terms ("events for this identity") and get typed results back.
"""

from collections.abc import Sequence
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from threatloom.db.models import Event
from threatloom.ingestion.normalizer import NormalizedEvent


class EventRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def add_many(self, events: Sequence[NormalizedEvent]) -> int:
        """Insert events, silently skipping ones already stored. Returns rows inserted.

        ON CONFLICT (event_id) DO NOTHING makes every load idempotent: re-running the loader
        or a retried Lambda invocation never creates duplicates.
        """
        if not events:
            return 0
        stmt = (
            insert(Event)
            .on_conflict_do_nothing(index_elements=[Event.event_id])
            .returning(Event.id)
        )
        result = await self.session.execute(stmt, [e.as_row() for e in events])
        return len(result.all())

    async def count(self) -> int:
        return await self.session.scalar(select(func.count()).select_from(Event)) or 0

    async def counts_by_identity_type(self) -> dict[str, int]:
        rows = await self.session.execute(
            select(Event.identity_type, func.count()).group_by(Event.identity_type)
        )
        return {identity_type: n for identity_type, n in rows}

    async def time_range(self) -> tuple[datetime | None, datetime | None]:
        row = (
            await self.session.execute(
                select(func.min(Event.event_time), func.max(Event.event_time))
            )
        ).one()
        return row[0], row[1]

    async def for_identity(
        self, identity_key: str, start: datetime | None = None, end: datetime | None = None
    ) -> Sequence[Event]:
        """Events for one identity in time order (used by timelines and the detection agent)."""
        stmt = select(Event).where(Event.identity_key == identity_key)
        if start is not None:
            stmt = stmt.where(Event.event_time >= start)
        if end is not None:
            stmt = stmt.where(Event.event_time < end)
        result = await self.session.scalars(stmt.order_by(Event.event_time, Event.id))
        return result.all()
