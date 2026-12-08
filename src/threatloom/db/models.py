"""SQLAlchemy 2.0 ORM models.

Tables are added phase by phase, each with its own Alembic migration, so the schema only
contains what is actually used. Phase 1: `events` (normalised CloudTrail API calls).
Phase 4: `users`, `identity_windows` (model scores per identity-hour), `findings`,
`audit_log` and `llm_cache`. Phase 5: `vulnerabilities`, `approvals`, `enrichment_cache`.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Identity,
    Index,
    Integer,
    MetaData,
    Text,
    UniqueConstraint,
    func,
)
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


ROLES = ("viewer", "analyst", "admin")
SEVERITIES = ("low", "medium", "high", "critical")
FINDING_STATUSES = ("open", "acknowledged", "dismissed", "resolved")
PRIORITIES = ("P1", "P2", "P3", "P4")
REACHABILITY = ("imported", "test_only", "not_imported", "unknown")
APPROVAL_STATUSES = ("pending", "rejected", "executed", "failed")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


class User(Base):
    """An API user. Roles: viewer (read-only demo) < analyst < admin."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, Identity(), primary_key=True)
    email: Mapped[str] = mapped_column(unique=True)
    password_hash: Mapped[str]  # argon2id
    role: Mapped[str]
    is_active: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())

    __table_args__ = (CheckConstraint(_in("role", ROLES), name="role"),)


class IdentityWindow(Base):
    """Model scores for one identity during one hour (R3: scores stored per identity-window)."""

    __tablename__ = "identity_windows"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    identity_key: Mapped[str]
    window_start: Mapped[datetime]
    features: Mapped[dict[str, Any]]
    isoforest_score: Mapped[float] = mapped_column(Float)
    xgboost_score: Mapped[float] = mapped_column(Float)
    rule_score: Mapped[float] = mapped_column(Float)
    alert: Mapped[bool]
    model_versions: Mapped[dict[str, Any]]  # {"threatloom-xgboost": "3", ...}
    scored_at: Mapped[datetime] = mapped_column(server_default=func.now())

    __table_args__ = (
        UniqueConstraint("identity_key", "window_start"),
        Index(None, "window_start"),
    )


class Finding(Base):
    """Something an analyst should look at. Phase 4 creates `anomaly` findings; the exposure
    and access agents add `vulnerability` and `iam` findings later."""

    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    kind: Mapped[str]  # anomaly | vulnerability | iam
    dedup_key: Mapped[str] = mapped_column(unique=True)  # re-running detection is idempotent
    title: Mapped[str]
    severity: Mapped[str]
    score: Mapped[float] = mapped_column(Float)
    identity_key: Mapped[str | None]
    window_start: Mapped[datetime | None]
    window_end: Mapped[datetime | None]
    details: Mapped[dict[str, Any]]  # detectors fired, top features, rules, model versions
    explanation: Mapped[str | None]  # LLM write-up (cached), filled on demand
    status: Mapped[str] = mapped_column(default="open")
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), onupdate=func.now())

    __table_args__ = (
        CheckConstraint(_in("severity", SEVERITIES), name="severity"),
        CheckConstraint(_in("status", FINDING_STATUSES), name="status"),
        Index(None, "status", "severity"),
        Index(None, "identity_key"),
    )


class AuditLog(Base):
    """Append-only record of who did what (status changes, approvals, remediations)."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    at: Mapped[datetime] = mapped_column(server_default=func.now())
    actor: Mapped[str]  # user email or "system:<job>"
    action: Mapped[str]  # e.g. finding.status_changed
    target_type: Mapped[str]
    target_id: Mapped[str]
    details: Mapped[dict[str, Any]]

    __table_args__ = (Index(None, "target_type", "target_id"),)


class LlmCache(Base):
    """Bedrock response cache keyed by a hash of (model, system, prompt, params).

    Identical requests are answered from here, which keeps the demo's Bedrock bill near zero.
    """

    __tablename__ = "llm_cache"

    key: Mapped[str] = mapped_column(primary_key=True)  # sha256 hex
    model: Mapped[str]
    response: Mapped[dict[str, Any]]
    hits: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class Vulnerability(Base):
    """One vulnerable package version in one scan target, enriched and prioritised."""

    __tablename__ = "vulnerabilities"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    target: Mapped[str]  # scan target name, e.g. "deal-drift" or "image:threatloom-api"
    ecosystem: Mapped[str]  # PyPI, debian, ...
    package: Mapped[str]
    installed_version: Mapped[str]
    vuln_id: Mapped[str]  # canonical id: the CVE when there is one, else GHSA/PYSEC/...
    aliases: Mapped[list[Any]]
    summary: Mapped[str | None]
    fixed_versions: Mapped[list[Any]]
    cvss_score: Mapped[float | None] = mapped_column(Float)
    cvss_vector: Mapped[str | None]
    cvss_source: Mapped[str | None]  # nvd | osv | trivy
    epss: Mapped[float | None] = mapped_column(Float)
    epss_percentile: Mapped[float | None] = mapped_column(Float)
    kev: Mapped[bool] = mapped_column(default=False)
    kev_due_date: Mapped[str | None]
    reachability: Mapped[str]
    reachable_files: Mapped[list[Any]]
    risk_score: Mapped[float] = mapped_column(Float)
    priority: Mapped[str]
    risk_factors: Mapped[dict[str, Any]]  # the formula's inputs and contributions
    scanners: Mapped[list[Any]]
    first_seen: Mapped[datetime] = mapped_column(server_default=func.now())
    last_seen: Mapped[datetime] = mapped_column(server_default=func.now())

    __table_args__ = (
        UniqueConstraint("target", "package", "installed_version", "vuln_id"),
        CheckConstraint(_in("priority", PRIORITIES), name="priority"),
        CheckConstraint(_in("reachability", REACHABILITY), name="reachability"),
        Index(None, "target", "risk_score"),
    )


class Approval(Base):
    """Human-in-the-loop gate (R14): every remediation is a request that a human must approve
    before anything is executed. Executed or rejected requests are immutable."""

    __tablename__ = "approvals"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    action: Mapped[str]  # github_issue.create | iam_policy.recommend ...
    target_type: Mapped[str]
    target_id: Mapped[str]
    payload: Mapped[dict[str, Any]]  # exactly what will be executed (shown to the approver)
    status: Mapped[str] = mapped_column(default="pending")
    requested_by: Mapped[str]
    requested_at: Mapped[datetime] = mapped_column(server_default=func.now())
    decided_by: Mapped[str | None]
    decided_at: Mapped[datetime | None]
    decision_note: Mapped[str | None]
    result: Mapped[dict[str, Any] | None]

    __table_args__ = (
        CheckConstraint(_in("status", APPROVAL_STATUSES), name="status"),
        Index(None, "status"),
        Index(None, "target_type", "target_id"),
    )


class EnrichmentCache(Base):
    """Cached responses from NVD, EPSS, CISA KEV and OSV (public APIs with rate limits)."""

    __tablename__ = "enrichment_cache"

    source: Mapped[str] = mapped_column(primary_key=True)  # nvd | epss | kev | osv
    key: Mapped[str] = mapped_column(primary_key=True)
    data: Mapped[dict[str, Any]]
    fetched_at: Mapped[datetime] = mapped_column(server_default=func.now())


class Policy(Base):
    """An IAM identity policy attached to an identity (uploaded or read from AWS)."""

    __tablename__ = "iam_policies"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    identity_key: Mapped[str]  # same key as events.identity_key (usually the ARN)
    name: Mapped[str]
    document: Mapped[dict[str, Any]]
    source: Mapped[str] = mapped_column(default="upload")  # upload | file | aws
    updated_by: Mapped[str]
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), onupdate=func.now())

    __table_args__ = (UniqueConstraint("identity_key", "name"),)


class PolicyRecommendation(Base):
    """A least-privilege policy generated from CloudTrail usage. Never applied automatically:
    a human requests approval, and approval only marks it accepted (R14)."""

    __tablename__ = "policy_recommendations"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    identity_key: Mapped[str]
    lookback_days: Mapped[int]
    period_start: Mapped[datetime]
    period_end: Mapped[datetime]
    original: Mapped[dict[str, Any]]  # {policy name: document} at generation time
    recommended: Mapped[list[Any]]  # one or more policy documents (size limit)
    summary: Mapped[dict[str, Any]]  # counts, reduction, sensitive removals, ...
    changes: Mapped[list[Any]]  # per original pattern: grants / used / status
    by_service: Mapped[dict[str, Any]]
    diff_text: Mapped[str]
    created_by: Mapped[str]
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    approval_id: Mapped[int | None] = mapped_column(BigInteger, ForeignKey("approvals.id"))

    __table_args__ = (Index(None, "identity_key", "created_at"),)
