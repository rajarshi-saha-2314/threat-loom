"""Read CloudTrail log files and load them into the `events` table.

One code path serves every source:

* the flaws.cloud dump (a `.tar` of `.json.gz` files, read in place; no extraction),
* CloudTrail's own S3 delivery format (`.json.gz` with a top-level `Records` list), and
* plain `.json` exports.

`parse_log_bytes` is shared with the Lambda handler, so local loads and S3-triggered loads
normalise records identically.

Usage:
    python -m threatloom.ingestion.cloudtrail_loader data/raw/flaws_cloudtrail_logs.tar
    python -m threatloom.ingestion.cloudtrail_loader data/raw/ --dry-run
"""

import argparse
import asyncio
import gzip
import itertools
import json
import sys
import tarfile
from collections.abc import Awaitable, Callable, Iterable, Iterator, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from threatloom.ingestion.normalizer import InvalidRecordError, NormalizedEvent, normalize_record
from threatloom.logging import configure_logging, get_logger

log = get_logger(__name__)

LOG_SUFFIXES = (".json", ".json.gz")

# A sink persists one batch and returns how many rows were newly inserted.
EventSink = Callable[[Sequence[NormalizedEvent]], Awaitable[int]]


@dataclass
class IngestStats:
    files: int = 0
    records_seen: int = 0
    normalized: int = 0
    rejected: int = 0
    inserted: int = 0
    rejected_reasons: dict[str, int] = field(default_factory=dict)

    @property
    def duplicates(self) -> int:
        return self.normalized - self.inserted

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "duplicates": self.duplicates}


class NotCloudTrailLogError(ValueError):
    """The file parsed as JSON but is not a CloudTrail log (e.g. a digest file)."""


def parse_log_bytes(data: bytes, name: str) -> list[dict[str, Any]]:
    """Decode one log file's bytes into raw records. Gzip is detected by magic bytes."""
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    payload = json.loads(data)
    records: list[dict[str, Any]]
    if isinstance(payload, dict) and isinstance(payload.get("Records"), list):
        records = payload["Records"]
        return records
    if isinstance(payload, list):
        records = payload
        return records
    raise NotCloudTrailLogError(f"{name}: no top-level 'Records' list")


def iter_log_files(path: Path) -> Iterator[tuple[str, bytes]]:
    """Yield (source name, raw bytes) for every log file under `path`, in sorted order."""
    if path.is_dir():
        for child in sorted(p for p in path.rglob("*") if p.is_file()):
            yield from iter_log_files(child)
    elif path.name.endswith(".tar") or path.name.endswith(".tar.gz"):
        yield from _iter_tar(path)
    elif path.name.endswith(LOG_SUFFIXES):
        yield str(path), path.read_bytes()


def _iter_tar(path: Path) -> Iterator[tuple[str, bytes]]:
    # Members are read into memory, never extracted, so hostile member paths
    # (../../etc) cannot write anywhere.
    with tarfile.open(path, mode="r:*") as archive:
        for member in sorted(archive.getmembers(), key=lambda m: m.name):
            if not member.isfile() or not member.name.endswith(LOG_SUFFIXES):
                continue
            handle = archive.extractfile(member)
            if handle is not None:
                yield f"{path.name}:{member.name}", handle.read()


def normalize_many(
    records: Iterable[dict[str, Any]], source: str, stats: IngestStats
) -> Iterator[NormalizedEvent]:
    for record in records:
        stats.records_seen += 1
        try:
            event = normalize_record(record, source)
        except InvalidRecordError as exc:
            stats.rejected += 1
            stats.rejected_reasons[exc.reason] = stats.rejected_reasons.get(exc.reason, 0) + 1
            continue
        stats.normalized += 1
        yield event


async def load_path(path: Path, sink: EventSink | None, batch_size: int = 5000) -> IngestStats:
    """Load every log under `path` through `sink` (None = parse and count only)."""
    stats = IngestStats()
    for source, data in iter_log_files(path):
        try:
            records = parse_log_bytes(data, source)
        except (NotCloudTrailLogError, json.JSONDecodeError, OSError) as exc:
            log.warning("skipping file", extra={"source": source, "error": str(exc)})
            continue
        stats.files += 1
        for batch in itertools.batched(normalize_many(records, source, stats), batch_size):
            if sink is not None:
                stats.inserted += await sink(batch)
        log.info("loaded file", extra={"source": source, **stats.to_dict()})
    return stats


def make_postgres_sink() -> EventSink:
    """Sink that writes each batch in its own transaction to DATABASE_URL."""
    # Imported lazily so --dry-run and parsing work without a database configured.
    from threatloom.db.repositories.events import EventRepository
    from threatloom.db.session import get_sessionmaker

    sessionmaker = get_sessionmaker()

    async def postgres_sink(batch: Sequence[NormalizedEvent]) -> int:
        async with sessionmaker() as session, session.begin():
            return await EventRepository(session).add_many(batch)

    return postgres_sink


async def _run(path: Path, batch_size: int, dry_run: bool) -> IngestStats:
    sink = None if dry_run else make_postgres_sink()
    return await load_path(path, sink=sink, batch_size=batch_size)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Load CloudTrail logs into the events table.")
    parser.add_argument("path", type=Path, help="a .tar, .json(.gz) file, or a directory")
    parser.add_argument("--batch-size", type=int, default=5000)
    parser.add_argument("--dry-run", action="store_true", help="parse and count, no database")
    args = parser.parse_args(argv)

    configure_logging("INFO", stream=sys.stderr)
    if not args.path.exists():
        parser.error(f"{args.path} does not exist")
    stats = asyncio.run(_run(args.path, args.batch_size, args.dry_run))
    print(json.dumps(stats.to_dict(), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
