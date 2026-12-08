import asyncio
import gzip
import io
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from threatloom.ingestion.lambda_handler import is_cloudtrail_log_key, process_s3_event
from threatloom.ingestion.normalizer import NormalizedEvent

SAMPLE_GZ = gzip.compress(
    (Path(__file__).parents[2] / "data" / "samples" / "cloudtrail_sample.json").read_bytes()
)
LOG_KEY = (
    "AWSLogs/123456789012/CloudTrail/ap-south-1/2026/11/03/"  # pragma: allowlist secret
    "123456789012_CloudTrail_ap-south-1_20261103T0000Z_abc.json.gz"
)


class FakeS3:
    def __init__(self, objects: dict[tuple[str, str], bytes]) -> None:
        self.objects = objects
        self.calls: list[tuple[str, str]] = []

    def get_object(self, *, Bucket: str, Key: str) -> dict[str, Any]:  # noqa: N803
        self.calls.append((Bucket, Key))
        return {"Body": io.BytesIO(self.objects[(Bucket, Key)])}


class ListSink:
    def __init__(self) -> None:
        self.events: list[NormalizedEvent] = []

    async def __call__(self, batch: Sequence[NormalizedEvent]) -> int:
        self.events.extend(batch)
        return len(batch)


def s3_event(*keys: str, bucket: str = "trail-bucket") -> dict[str, Any]:
    """Shape of a real S3 ObjectCreated notification (trimmed to the fields we read)."""
    return {
        "Records": [
            {
                "eventSource": "aws:s3",
                "eventName": "ObjectCreated:Put",
                "s3": {"bucket": {"name": bucket}, "object": {"key": k}},
            }
            for k in keys
        ]
    }


@pytest.mark.parametrize(
    ("key", "expected"),
    [
        (LOG_KEY, True),
        ("AWSLogs/123456789012/CloudTrail-Digest/ap-south-1/2026/11/03/digest.json.gz", False),
        ("AWSLogs/123456789012/CloudTrail/ap-south-1/2026/11/03/notes.txt", False),
        ("other/prefix/file.json.gz", False),
    ],
)
def test_is_cloudtrail_log_key(key: str, expected: bool) -> None:
    assert is_cloudtrail_log_key(key) is expected


def test_processes_log_objects_and_skips_digests() -> None:
    digest_key = "AWSLogs/123456789012/CloudTrail-Digest/ap-south-1/2026/11/03/d.json.gz"
    s3 = FakeS3({("trail-bucket", LOG_KEY): SAMPLE_GZ})
    sink = ListSink()

    result = asyncio.run(process_s3_event(s3_event(LOG_KEY, digest_key), s3, sink))

    assert result.processed == [f"s3://trail-bucket/{LOG_KEY}"]
    assert result.skipped == [f"s3://trail-bucket/{digest_key}"]
    assert s3.calls == [("trail-bucket", LOG_KEY)]  # digest never downloaded
    assert result.stats.normalized == 10
    assert result.stats.rejected == 2
    assert result.stats.inserted == 10
    assert {e.source_object for e in sink.events} == {f"s3://trail-bucket/{LOG_KEY}"}


def test_url_encoded_keys_are_decoded() -> None:
    key = "AWSLogs/123456789012/CloudTrail/ap-south-1/2026/11/03/my log.json.gz"
    s3 = FakeS3({("trail-bucket", key): SAMPLE_GZ})
    result = asyncio.run(process_s3_event(s3_event(key.replace(" ", "+")), s3, ListSink()))
    assert s3.calls == [("trail-bucket", key)]
    assert result.processed == [f"s3://trail-bucket/{key}"]


def test_log_key_with_non_cloudtrail_content_is_skipped() -> None:
    s3 = FakeS3({("trail-bucket", LOG_KEY): gzip.compress(b'{"logFiles": []}')})
    result = asyncio.run(process_s3_event(s3_event(LOG_KEY), s3, ListSink()))
    assert result.processed == []
    assert result.skipped == [f"s3://trail-bucket/{LOG_KEY}"]


def test_forward_mode_posts_raw_records_in_batches(monkeypatch: pytest.MonkeyPatch) -> None:
    from threatloom.ingestion import lambda_handler

    monkeypatch.setattr(lambda_handler, "BATCH_SIZE", 4)
    sent: list[tuple[str, int]] = []

    async def post(source: str, records: list[dict[str, Any]]) -> dict[str, Any]:
        sent.append((source, len(records)))
        return {
            "records_seen": len(records),
            "normalized": len(records) - 1,
            "rejected": 1,
            "inserted": len(records) - 1,
            "duplicates": 0,
            "rejected_reasons": {"missing_event_time": 1},
        }

    s3 = FakeS3({("trail-bucket", LOG_KEY): SAMPLE_GZ})
    result = asyncio.run(lambda_handler.forward_s3_event(s3_event(LOG_KEY), s3, post))
    assert [n for _, n in sent] == [4, 4, 4]  # 12 sample records in batches of 4
    assert result.stats.records_seen == 12 and result.stats.rejected_reasons == {
        "missing_event_time": 3
    }
    assert result.processed == [f"s3://trail-bucket/{LOG_KEY}"]


def test_http_poster_requires_https() -> None:
    from threatloom.ingestion.lambda_handler import make_http_poster

    with pytest.raises(ValueError, match="https"):
        make_http_poster("http://example.com/api/ingest", "k")
