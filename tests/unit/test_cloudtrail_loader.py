import asyncio
import gzip
import io
import json
import tarfile
from collections.abc import Sequence
from pathlib import Path

import pytest

from threatloom.ingestion.cloudtrail_loader import (
    NotCloudTrailLogError,
    iter_log_files,
    load_path,
    main,
    parse_log_bytes,
)
from threatloom.ingestion.normalizer import NormalizedEvent

SAMPLE = Path(__file__).parents[2] / "data" / "samples" / "cloudtrail_sample.json"
SAMPLE_BYTES = SAMPLE.read_bytes()


class MemorySink:
    """Collects batches; treats a repeated event_id as a duplicate (like ON CONFLICT DO NOTHING)."""

    def __init__(self) -> None:
        self.batches: list[list[NormalizedEvent]] = []
        self.seen: set[str] = set()

    async def __call__(self, batch: Sequence[NormalizedEvent]) -> int:
        self.batches.append(list(batch))
        new = [e for e in batch if e.event_id not in self.seen]
        self.seen.update(e.event_id for e in new)
        return len(new)


def test_parse_plain_and_gzip_json() -> None:
    plain = parse_log_bytes(SAMPLE_BYTES, "plain")
    gz = parse_log_bytes(gzip.compress(SAMPLE_BYTES), "gz")
    assert len(plain) == len(gz) == 12


def test_parse_bare_list_export() -> None:
    assert parse_log_bytes(b'[{"a": 1}]', "list") == [{"a": 1}]


def test_digest_file_is_not_a_log() -> None:
    digest = json.dumps({"awsAccountId": "123456789012", "logFiles": []}).encode()
    with pytest.raises(NotCloudTrailLogError):
        parse_log_bytes(digest, "digest.json.gz")


def _write_tar(path: Path, members: dict[str, bytes]) -> None:
    with tarfile.open(path, "w") as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))


def test_iter_log_files_reads_tar_members_without_extracting(tmp_path: Path) -> None:
    tar = tmp_path / "flaws_cloudtrail_logs.tar"
    _write_tar(
        tar,
        {
            "flaws_cloudtrail_logs/flaws_cloudtrail01.json.gz": gzip.compress(SAMPLE_BYTES),
            "flaws_cloudtrail_logs/flaws_cloudtrail00.json.gz": gzip.compress(SAMPLE_BYTES),
            "flaws_cloudtrail_logs/README.txt": b"not a log",
            "../../escape.json": b'{"Records": []}',
        },
    )
    names = [name for name, _ in iter_log_files(tar)]
    # Sorted, non-log members ignored; nothing is written to disk.
    assert names == [
        "flaws_cloudtrail_logs.tar:../../escape.json",
        "flaws_cloudtrail_logs.tar:flaws_cloudtrail_logs/flaws_cloudtrail00.json.gz",
        "flaws_cloudtrail_logs.tar:flaws_cloudtrail_logs/flaws_cloudtrail01.json.gz",
    ]
    assert sorted(p.name for p in tmp_path.parent.rglob("escape.json")) == []


def test_iter_log_files_walks_directories(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "one.json").write_bytes(SAMPLE_BYTES)
    (tmp_path / "two.json.gz").write_bytes(gzip.compress(SAMPLE_BYTES))
    (tmp_path / "notes.txt").write_text("ignored")
    assert [Path(n).name for n, _ in iter_log_files(tmp_path)] == ["one.json", "two.json.gz"]


def test_load_path_counts_and_dedupes(tmp_path: Path) -> None:
    (tmp_path / "a.json").write_bytes(SAMPLE_BYTES)
    (tmp_path / "b.json.gz").write_bytes(gzip.compress(SAMPLE_BYTES))  # same records again
    (tmp_path / "digest.json").write_text('{"logFiles": []}')
    (tmp_path / "broken.json").write_text("{not json")
    sink = MemorySink()

    stats = asyncio.run(load_path(tmp_path, sink, batch_size=4))

    assert stats.files == 2  # digest and broken file skipped
    assert stats.records_seen == 24
    assert stats.normalized == 20
    assert stats.rejected == 4
    assert stats.rejected_reasons == {"missing_event_time": 2, "missing_source_or_name": 2}
    assert stats.inserted == 10
    assert stats.duplicates == 10
    assert max(len(b) for b in sink.batches) == 4


def test_dry_run_needs_no_database(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(SAMPLE), "--dry-run"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["normalized"] == 10
    assert out["inserted"] == 0
