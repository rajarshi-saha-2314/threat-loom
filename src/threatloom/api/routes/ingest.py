"""Machine ingest endpoint for the S3-triggered Lambda.

The Lambda sends *raw* CloudTrail records; normalisation happens here with the same code as
the local loader, so validation lives in one place and the database is never exposed
outside the instance. Authenticated with the `X-Ingest-Key` service key, not a user JWT.
"""

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from threatloom.api.deps import SessionDep, require_ingest_key
from threatloom.db.repositories.events import EventRepository
from threatloom.ingestion.cloudtrail_loader import IngestStats, normalize_many

router = APIRouter(tags=["ingest"], dependencies=[Depends(require_ingest_key)])

MAX_RECORDS = 5000


class IngestRequest(BaseModel):
    source: str = Field(min_length=1, max_length=1024, examples=["s3://bucket/AWSLogs/..."])
    records: list[dict[str, Any]] = Field(max_length=MAX_RECORDS)


class IngestResponse(BaseModel):
    records_seen: int
    normalized: int
    rejected: int
    inserted: int
    duplicates: int
    rejected_reasons: dict[str, int]


@router.post("/ingest", response_model=IngestResponse)
async def ingest(body: IngestRequest, session: SessionDep) -> IngestResponse:
    stats = IngestStats(files=1)
    events = list(normalize_many(body.records, body.source, stats))
    stats.inserted = await EventRepository(session).add_many(events)
    await session.commit()
    return IngestResponse(
        records_seen=stats.records_seen,
        normalized=stats.normalized,
        rejected=stats.rejected,
        inserted=stats.inserted,
        duplicates=stats.duplicates,
        rejected_reasons=stats.rejected_reasons,
    )
