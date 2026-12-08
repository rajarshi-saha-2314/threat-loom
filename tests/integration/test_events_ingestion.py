import contextlib
import gzip
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from threatloom.config import get_settings
from threatloom.db import session as db_session
from threatloom.db.models import Event
from threatloom.db.repositories.events import EventRepository
from threatloom.ingestion.cloudtrail_loader import load_path, make_postgres_sink
from threatloom.ingestion.normalizer import InvalidRecordError, NormalizedEvent, normalize_record

pytestmark = [pytest.mark.integration, pytest.mark.anyio]

SAMPLE = Path(__file__).parents[2] / "data" / "samples" / "cloudtrail_sample.json"


def sample_events() -> list[NormalizedEvent]:
    """The 10 valid sample records (the 2 invalid ones are skipped)."""
    events = []
    for record in json.loads(SAMPLE.read_text())["Records"]:
        with contextlib.suppress(InvalidRecordError):
            events.append(normalize_record(record, "sample.json"))
    return events


async def test_add_many_is_idempotent(session: AsyncSession) -> None:
    repo = EventRepository(session)
    events = sample_events()
    assert await repo.add_many(events) == 10
    assert await repo.add_many(events) == 0  # ON CONFLICT DO NOTHING
    await session.commit()
    assert await repo.count() == 10


async def test_round_trip_preserves_types(session: AsyncSession) -> None:
    repo = EventRepository(session)
    await repo.add_many(sample_events())
    await session.commit()

    stored = await session.scalar(select(Event).where(Event.event_id.endswith("0009")))
    assert stored is not None
    assert stored.request_parameters == {
        "bucketName": "victimbucket",
        "policy": [""],
        "tags": {"k": "v"},
    }
    assert stored.user_agent == "evilagent/1.0"
    assert stored.event_time == datetime(2026, 11, 3, 7, 0, tzinfo=UTC)
    assert stored.read_only is True
    assert stored.ingested_at is not None


async def test_query_helpers(session: AsyncSession) -> None:
    repo = EventRepository(session)
    await repo.add_many(sample_events())
    await session.commit()

    assert await repo.counts_by_identity_type() == {
        "IAMUser": 4,
        "AssumedRole": 1,
        "Root": 1,
        "AWSService": 1,
        "AnonymousPrincipal": 1,
        "AWSAccount": 1,
        "FederatedUser": 1,
    }
    first, last = await repo.time_range()
    assert first == datetime(2026, 11, 2, 9, 15, tzinfo=UTC)
    assert last == datetime(2026, 11, 3, 8, 0, tzinfo=UTC)

    alice = await repo.for_identity("arn:aws:iam::123456789012:user/alice")
    assert [e.event_name for e in alice] == ["ListBuckets", "ListUsers", "GetUser"]
    window = await repo.for_identity(
        "arn:aws:iam::123456789012:user/alice",
        start=datetime(2026, 11, 2, 9, 16, tzinfo=UTC),
        end=datetime(2026, 11, 3, 0, 0, tzinfo=UTC),
    )
    assert [e.event_name for e in window] == ["ListUsers"]


async def test_loader_end_to_end_into_postgres(
    engine: AsyncEngine, postgres_url: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The real CLI path: files -> parse -> normalise -> Postgres sink (DATABASE_URL)."""
    (tmp_path / "a.json.gz").write_bytes(gzip.compress(SAMPLE.read_bytes()))
    (tmp_path / "b.json").write_bytes(SAMPLE.read_bytes())  # duplicate content
    monkeypatch.setenv("DATABASE_URL", postgres_url)
    get_settings.cache_clear()
    db_session.get_engine.cache_clear()
    try:
        stats = await load_path(tmp_path, make_postgres_sink(), batch_size=3)
        await db_session.get_engine().dispose()
    finally:
        get_settings.cache_clear()
        db_session.get_engine.cache_clear()

    assert (stats.files, stats.normalized, stats.inserted, stats.duplicates) == (2, 20, 10, 10)
    async with engine.connect() as conn:
        assert await conn.scalar(text("SELECT count(*) FROM events")) == 10
        sources = (
            (await conn.execute(text("SELECT DISTINCT source_object FROM events"))).scalars().all()
        )
    assert len(sources) == 1 and sources[0].endswith("a.json.gz")
