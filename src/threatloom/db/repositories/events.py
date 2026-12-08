"""Data access for the `events` table.

Repositories keep SQL out of the API routes, agents and jobs: callers ask questions in
domain terms ("events for this identity") and get typed results back.
"""

from collections.abc import Sequence
from datetime import datetime
from typing import Any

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

    async def active_identities(self, start: datetime, end: datetime) -> list[str]:
        result = await self.session.scalars(
            select(Event.identity_key)
            .distinct()
            .where(Event.event_time >= start, Event.event_time < end)
        )
        return sorted(result.all())

    async def search(
        self,
        *,
        identity_key: str | None = None,
        action: str | None = None,
        start: datetime | None = None,
        end: datetime | None = None,
        errors_only: bool = False,
        limit: int = 100,
    ) -> Sequence[Event]:
        """Newest-first event search. `action` is IAM-style, e.g. "iam:CreateUser"."""
        stmt = select(Event)
        if identity_key is not None:
            stmt = stmt.where(Event.identity_key == identity_key)
        if action is not None:
            service, _, name = action.partition(":")
            stmt = stmt.where(
                Event.event_source == f"{service}.amazonaws.com", Event.event_name == name
            )
        if start is not None:
            stmt = stmt.where(Event.event_time >= start)
        if end is not None:
            stmt = stmt.where(Event.event_time < end)
        if errors_only:
            stmt = stmt.where(Event.error_code.is_not(None))
        result = await self.session.scalars(
            stmt.order_by(Event.event_time.desc(), Event.id.desc()).limit(limit)
        )
        return result.all()

    async def feature_rows(
        self, identity_keys: Sequence[str], end: datetime, batch_size: int = 50_000
    ) -> list[tuple[Any, ...]]:
        """EVENT_COLUMNS for these identities, full history before `end` (first-seen
        features need the identity's whole past, exactly as in training)."""
        from threatloom.ml.features import EVENT_COLUMNS

        rows: list[tuple[Any, ...]] = []
        for i in range(0, len(identity_keys), 500):
            chunk = list(identity_keys[i : i + 500])
            result = await self.session.stream(
                select(*[getattr(Event, c) for c in EVENT_COLUMNS])
                .where(Event.identity_key.in_(chunk), Event.event_time < end)
                .execution_options(yield_per=batch_size)
            )
            async for partition in result.partitions(batch_size):
                rows.extend(tuple(r) for r in partition)
        return rows
