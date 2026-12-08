"""AWS Lambda entry point: ingest CloudTrail log files as soon as they land in S3.

Triggered by S3 `ObjectCreated` notifications on the CloudTrail bucket. For each new log
object it reuses exactly the same parsing and normalisation as the local loader
(`parse_log_bytes` + `normalize_many`), then hands the events to a sink.

The sink is injected so the transport can change without touching parsing. Today the
handler writes straight to Postgres (DATABASE_URL), the same sink the local loader uses.
The planned deployed transport POSTs batches to the API's authenticated ingest endpoint,
keeping the database private behind the EC2 security group; it is added as a second sink
in Phase 4 together with service authentication. Tests use an in-memory sink.

Digest files and anything that is not a CloudTrail log object are skipped.
"""

import asyncio
import itertools
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import unquote_plus

from threatloom.ingestion.cloudtrail_loader import (
    EventSink,
    IngestStats,
    NotCloudTrailLogError,
    make_postgres_sink,
    normalize_many,
    parse_log_bytes,
)
from threatloom.logging import configure_logging, get_logger

log = get_logger(__name__)

BATCH_SIZE = 1000


class S3Client(Protocol):
    """The one boto3 S3 method we use; lets tests pass a fake."""

    def get_object(self, *, Bucket: str, Key: str) -> dict[str, Any]: ...  # noqa: N803


@dataclass
class LambdaResult:
    processed: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    stats: IngestStats = field(default_factory=IngestStats)

    def to_dict(self) -> dict[str, Any]:
        return {"processed": self.processed, "skipped": self.skipped, **self.stats.to_dict()}


def is_cloudtrail_log_key(key: str) -> bool:
    """True for CloudTrail log objects, e.g.
    AWSLogs/<acct>/CloudTrail/<region>/2026/12/06/<acct>_CloudTrail_<region>_..._abc.json.gz
    (digests live under CloudTrail-Digest/ and are skipped).
    """
    return "/CloudTrail/" in key and key.endswith(".json.gz")


async def process_s3_event(event: dict[str, Any], s3: S3Client, sink: EventSink) -> LambdaResult:
    result = LambdaResult()
    for record in event.get("Records", []):
        bucket = record["s3"]["bucket"]["name"]
        # S3 notifications URL-encode keys (spaces arrive as '+').
        key = unquote_plus(record["s3"]["object"]["key"])
        uri = f"s3://{bucket}/{key}"
        if not is_cloudtrail_log_key(key):
            result.skipped.append(uri)
            continue

        body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        try:
            raw_records = parse_log_bytes(body, uri)
        except NotCloudTrailLogError:
            result.skipped.append(uri)
            continue

        result.stats.files += 1
        events = normalize_many(raw_records, uri, result.stats)
        for batch in itertools.batched(events, BATCH_SIZE):
            result.stats.inserted += await sink(batch)
        result.processed.append(uri)
    log.info("lambda ingest done", extra=result.to_dict())
    return result


def handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    configure_logging("INFO")
    import boto3  # imported here so unit tests and local tools never need AWS config

    result = asyncio.run(process_s3_event(event, boto3.client("s3"), make_postgres_sink()))
    return result.to_dict()
