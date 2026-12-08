"""SQLAlchemy 2.0 ORM models.

Tables are added phase by phase, each with its own Alembic migration, so the schema only
contains what is actually used. Phase 1: `events` (normalised CloudTrail API calls).
"""

from datetime import datetime
from typing import Any

from sqlalchemy import BigInteger, DateTime, Identity, Index, MetaData, Text, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

# Deterministic constraint/index names so Alembic migrations are stable and reviewable.
NAMING_CONVENTION = {
    "ix": "ix_%(table_name)s_%(column_0_N_name)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)
    type_annotation_map = {  # noqa: RUF012 (SQLAlchemy reads this class attribute)
        str: Text,
        datetime: DateTime(timezone=True),
        dict[str, Any]: JSONB,
        list[Any]: JSONB,
    }


class Event(Base):
    """One CloudTrail API call, flattened. See `ingestion/normalizer.py` for field rules."""

    __tablename__ = "events"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    # CloudTrail's eventID (or a content hash if absent); unique so re-loading is idempotent.
    event_id: Mapped[str] = mapped_column(unique=True)
    event_time: Mapped[datetime]
    event_source: Mapped[str]  # e.g. iam.amazonaws.com
    event_name: Mapped[str]  # e.g. ListBuckets
    event_type: Mapped[str | None]  # AwsApiCall, AwsConsoleSignIn, ...
    aws_region: Mapped[str | None]
    # Text, not inet: CloudTrail also puts service names here ("ec2.amazonaws.com").
    source_ip: Mapped[str | None]
    user_agent: Mapped[str | None]
    error_code: Mapped[str | None]  # AccessDenied, NoSuchBucket, ...
    error_message: Mapped[str | None]
    read_only: Mapped[bool | None]
    recipient_account_id: Mapped[str | None]

    # Who made the call.
    identity_type: Mapped[str]  # IAMUser, AssumedRole, Root, AWSService, ...
    identity_key: Mapped[str]  # stable per-identity grouping key (features, IAM usage)
    principal_id: Mapped[str | None]
    identity_arn: Mapped[str | None]
    account_id: Mapped[str | None]
    access_key_id: Mapped[str | None]
    user_name: Mapped[str | None]
    session_issuer_arn: Mapped[str | None]
    invoked_by: Mapped[str | None]
    mfa_authenticated: Mapped[bool | None]

    # Kept for explanations and IAM resource scoping; full raw records stay in S3/raw files.
    request_parameters: Mapped[dict[str, Any] | None]
    resources: Mapped[list[Any] | None]

    source_object: Mapped[str]  # file or S3 key the record came from (lineage)
    ingested_at: Mapped[datetime] = mapped_column(server_default=func.now())

    __table_args__ = (
        # Per-identity windows and timelines: WHERE identity_key = ? ORDER BY event_time.
        Index(None, "identity_key", "event_time"),
        # Time-range scans (training windows, "last N days" for IAM usage).
        Index(None, "event_time"),
        # IAM usage analysis: which actions were called.
        Index(None, "event_source", "event_name"),
    )
