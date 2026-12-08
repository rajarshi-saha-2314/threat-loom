"""Batch detection: score every identity-hour in a time range and raise findings.

    python -m threatloom.jobs.detect --since 2020-04-08 --until 2020-10-08

Steps: find identities active in the range -> load their full event history up to `until`
(first-seen features need it, exactly as in training) -> build window features -> score
with the production models -> upsert `identity_windows` -> insert findings for alerts.
Idempotent: re-running re-scores windows and never duplicates findings.
In production EventBridge runs it nightly for the previous day (Phase 10).
"""

import argparse
import asyncio
import json
import sys
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta

import pandas as pd
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from threatloom.agents.detection.findings import finding_rows, window_rows
from threatloom.agents.detection.scoring import DetectionModels
from threatloom.db.repositories.audit import AuditRepository
from threatloom.db.repositories.events import EventRepository
from threatloom.db.repositories.findings import FindingRepository
from threatloom.db.repositories.windows import WindowRepository
from threatloom.logging import configure_logging, get_logger
from threatloom.ml.features import EVENT_COLUMNS, features_from_events

log = get_logger(__name__)
BATCH = 2000


@dataclass
class DetectionStats:
    since: str
    until: str
    identities: int = 0
    events_loaded: int = 0
    windows_scored: int = 0
    alerts: int = 0
    new_findings: int = 0
    by_severity: dict[str, int] | None = None


async def run_detection(
    sessions: async_sessionmaker[AsyncSession],
    models: DetectionModels,
    since: datetime,
    until: datetime,
) -> DetectionStats:
    stats = DetectionStats(since.isoformat(), until.isoformat())
    async with sessions() as session:
        events = EventRepository(session)
        identities = await events.active_identities(since, until)
        rows = await events.feature_rows(identities, until)
    stats.identities, stats.events_loaded = len(identities), len(rows)
    if not rows:
        return stats

    features = features_from_events(pd.DataFrame(rows, columns=EVENT_COLUMNS))
    in_range = (features["window_start"] >= pd.Timestamp(since)) & (
        features["window_start"] < pd.Timestamp(until)
    )
    scored = models.score(features[in_range].reset_index(drop=True))
    stats.windows_scored = len(scored)
    stats.alerts = int(scored["alert"].sum())
    stats.by_severity = scored.loc[scored["alert"], "severity"].value_counts().to_dict()

    windows, findings = window_rows(scored, models.versions), finding_rows(scored, models.versions)
    async with sessions() as session, session.begin():
        for i in range(0, len(windows), BATCH):
            await WindowRepository(session).upsert_many(windows[i : i + BATCH])
        for i in range(0, len(findings), BATCH):
            stats.new_findings += await FindingRepository(session).add_many(findings[i : i + BATCH])
        await AuditRepository(session).record(
            "system:detect", "detection.run", "detection", stats.since, asdict(stats)
        )
    log.info("detection done", extra=asdict(stats))
    return stats


def _parse_day(value: str) -> datetime:
    return datetime.fromisoformat(value).replace(tzinfo=UTC)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    yesterday = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    parser.add_argument("--since", type=_parse_day, default=yesterday - timedelta(days=1))
    parser.add_argument("--until", type=_parse_day, default=yesterday)
    args = parser.parse_args(argv)
    configure_logging("INFO", stream=sys.stderr)

    from threatloom.agents.detection.scoring import load_detection_models
    from threatloom.db.session import get_sessionmaker

    stats = asyncio.run(
        run_detection(get_sessionmaker(), load_detection_models(), args.since, args.until)
    )
    print(json.dumps(asdict(stats), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
