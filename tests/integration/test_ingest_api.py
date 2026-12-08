import pytest

from .conftest import cloudtrail_record

pytestmark = [pytest.mark.integration, pytest.mark.anyio]

KEY = {"X-Ingest-Key": "test-ingest-key-0123456789"}  # pragma: allowlist secret


async def test_ingest_requires_the_service_key(api) -> None:  # type: ignore[no-untyped-def]
    body = {"source": "s3://b/k", "records": [cloudtrail_record(1)]}
    assert (await api.post("/ingest", json=body)).status_code == 401
    assert (
        await api.post("/ingest", json=body, headers={"X-Ingest-Key": "wrong"})
    ).status_code == 401


async def test_ingest_normalises_validates_and_deduplicates(api) -> None:  # type: ignore[no-untyped-def]
    body = {
        "source": "s3://b/k",
        "records": [cloudtrail_record(1), cloudtrail_record(2), {"eventName": "x"}],
    }
    first = (await api.post("/ingest", json=body, headers=KEY)).json()
    assert first["inserted"] == 2 and first["rejected"] == 1
    assert first["rejected_reasons"] == {"missing_event_time": 1}
    second = (await api.post("/ingest", json=body, headers=KEY)).json()
    assert second["inserted"] == 0 and second["duplicates"] == 2


async def test_ingest_rejects_oversized_batches(api) -> None:  # type: ignore[no-untyped-def]
    body = {"source": "s3://b/k", "records": [{}] * 5001}
    assert (await api.post("/ingest", json=body, headers=KEY)).status_code == 422
