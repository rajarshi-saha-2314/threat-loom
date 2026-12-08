"""AWS Lambda entry point: ingest CloudTrail log files as soon as they land in S3.

Triggered by S3 `ObjectCreated` notifications on the CloudTrail bucket. For each new log
object it reuses exactly the same parsing and normalisation as the local loader
(`parse_log_bytes` + `normalize_many`), then hands the events to a sink.

Two transports, chosen by environment:

* `INGEST_URL` set (deployed): raw records are POSTed in batches to the API's
  `/api/ingest` endpoint with the `X-Ingest-Key` service key (read from Secrets Manager via
  `INGEST_KEY_SECRET_ID`). The API normalises them, so the database stays private behind
  the EC2 security group and validation lives in one place.
* otherwise: records are normalised here and written straight to Postgres (DATABASE_URL),
  the same sink the local loader uses.

Tests use in-memory sinks and a fake poster.

Digest files and anything that is not a CloudTrail log object are skipped.
"""

import asyncio
import itertools
import json
import os
import urllib.request
from collections.abc import Awaitable, Callable, Iterator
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


def _log_objects(
    event: dict[str, Any], s3: S3Client, result: LambdaResult
) -> Iterator[tuple[str, list[dict[str, Any]]]]:
    """Yield (uri, raw CloudTrail records) for each log object in the notification."""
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
        yield uri, raw_records
        result.processed.append(uri)


async def process_s3_event(event: dict[str, Any], s3: S3Client, sink: EventSink) -> LambdaResult:
    """Normalise locally and write through `sink` (direct-to-Postgres mode)."""
    result = LambdaResult()
    for uri, raw_records in _log_objects(event, s3, result):
        events = normalize_many(raw_records, uri, result.stats)
        for batch in itertools.batched(events, BATCH_SIZE):
            result.stats.inserted += await sink(batch)
    log.info("lambda ingest done", extra=result.to_dict())
    return result


# (source, records) -> the API's IngestResponse as a dict
RecordPoster = Callable[[str, list[dict[str, Any]]], Awaitable[dict[str, Any]]]


async def forward_s3_event(event: dict[str, Any], s3: S3Client, post: RecordPoster) -> LambdaResult:
    """Send raw records to the API in batches (deployed mode)."""
    result = LambdaResult()
    for uri, raw_records in _log_objects(event, s3, result):
        for batch in itertools.batched(raw_records, BATCH_SIZE):
            response = await post(uri, list(batch))
            stats = result.stats
            stats.records_seen += response["records_seen"]
            stats.normalized += response["normalized"]
            stats.rejected += response["rejected"]
            stats.inserted += response["inserted"]
            for reason, n in response["rejected_reasons"].items():
                stats.rejected_reasons[reason] = stats.rejected_reasons.get(reason, 0) + n
    log.info("lambda forward done", extra=result.to_dict())
    return result


def make_http_poster(url: str, key: str, timeout: float = 30.0) -> RecordPoster:
    if not url.startswith("https://") and "localhost" not in url:
        raise ValueError("INGEST_URL must use https")

    def _post(source: str, records: list[dict[str, Any]]) -> dict[str, Any]:
        request = urllib.request.Request(  # noqa: S310 (scheme checked above)
            url,
            data=json.dumps({"source": source, "records": records}).encode(),
            headers={"Content-Type": "application/json", "X-Ingest-Key": key},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            body: dict[str, Any] = json.loads(response.read())
            return body

    async def post(source: str, records: list[dict[str, Any]]) -> dict[str, Any]:
        return await asyncio.to_thread(_post, source, records)

    return post


def handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    configure_logging("INFO")
    import boto3  # imported here so unit tests and local tools never need AWS config

    s3 = boto3.client("s3")
    url = os.environ.get("INGEST_URL")
    if url:
        secret = boto3.client("secretsmanager").get_secret_value(
            SecretId=os.environ["INGEST_KEY_SECRET_ID"]
        )
        poster = make_http_poster(url, secret["SecretString"])
        return asyncio.run(forward_s3_event(event, s3, poster)).to_dict()
    return asyncio.run(process_s3_event(event, s3, make_postgres_sink())).to_dict()
