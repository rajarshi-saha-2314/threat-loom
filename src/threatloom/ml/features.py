"""Per-identity, per-time-window behavioural features.

Unit of analysis: one identity (`identity_key`, see ingestion/normalizer.py) in one 1-hour
window. An hour is long enough to contain a whole attack burst (recon -> escalation ->
persistence usually happens within minutes) and short enough that one noisy hour of a
busy identity does not hide it.

"First-seen" features (new actions, regions, IPs) compare a window only with the
identity's *earlier* windows, never later ones, so they are safe to use with a time-based
train/test split (no look-ahead leakage). The first window of every identity therefore
has everything "new": a known cold-start effect, kept visible through
`identity_prior_windows` so the models can learn to discount it.
"""

import re
from collections.abc import Iterable
from pathlib import Path

import numpy as np
import pandas as pd

WINDOW = "1h"
KEYS = ["identity_key", "window_start"]

# Columns the feature pipeline needs from the `events` table.
EVENT_COLUMNS = [
    "event_time",
    "identity_key",
    "identity_type",
    "event_source",
    "event_name",
    "aws_region",
    "source_ip",
    "user_agent",
    "error_code",
    "read_only",
]

ACCESS_DENIED_CODES = frozenset(
    {
        "AccessDenied",
        "AccessDeniedException",
        "UnauthorizedOperation",
        "Client.UnauthorizedOperation",
    }
)

# High-impact APIs an attacker uses for privilege escalation, persistence, defence evasion,
# credential access, resource hijacking or exfiltration (MITRE ATT&CK cloud matrix).
# Names are IAM action style: <service>:<EventName> with API-version suffixes removed.
SENSITIVE_ACTIONS: dict[str, str] = {
    # Persistence / privilege escalation (T1098, T1136.003)
    "iam:CreateUser": "T1136.003",
    "iam:CreateAccessKey": "T1098.001",
    "iam:CreateLoginProfile": "T1098",
    "iam:UpdateLoginProfile": "T1098",
    "iam:AttachUserPolicy": "T1098.003",
    "iam:AttachRolePolicy": "T1098.003",
    "iam:AttachGroupPolicy": "T1098.003",
    "iam:PutUserPolicy": "T1098.003",
    "iam:PutRolePolicy": "T1098.003",
    "iam:PutGroupPolicy": "T1098.003",
    "iam:CreatePolicyVersion": "T1098.003",
    "iam:SetDefaultPolicyVersion": "T1098.003",
    "iam:AddUserToGroup": "T1098.003",
    "iam:UpdateAssumeRolePolicy": "T1098.003",
    "iam:CreateRole": "T1136.003",
    "sts:GetFederationToken": "T1550.001",
    # Defence evasion (T1562.008)
    "cloudtrail:StopLogging": "T1562.008",
    "cloudtrail:DeleteTrail": "T1562.008",
    "cloudtrail:UpdateTrail": "T1562.008",
    "cloudtrail:PutEventSelectors": "T1562.008",
    "guardduty:DeleteDetector": "T1562.001",
    "guardduty:UpdateDetector": "T1562.001",
    "config:StopConfigurationRecorder": "T1562.001",
    "config:DeleteConfigurationRecorder": "T1562.001",
    # Credential access (T1552)
    "secretsmanager:GetSecretValue": "T1552",  # pragma: allowlist secret
    "ssm:GetParameters": "T1552",
    "ssm:GetParameter": "T1552",
    "ec2:GetPasswordData": "T1552",  # pragma: allowlist secret
    # Resource hijacking / execution (T1496, T1651)
    "ec2:RunInstances": "T1496",
    "ec2:CreateKeyPair": "T1098.004",
    "ec2:ImportKeyPair": "T1098.004",
    "ec2:AuthorizeSecurityGroupIngress": "T1562.007",
    "ssm:SendCommand": "T1651",
    "lambda:CreateFunction": "T1648",
    "lambda:UpdateFunctionCode": "T1648",
    # Exfiltration / data exposure (T1537, T1530)
    "s3:PutBucketPolicy": "T1537",
    "s3:PutBucketAcl": "T1537",
    "s3:DeleteBucketPolicy": "T1537",
    "ec2:ModifySnapshotAttribute": "T1537",
    "ec2:ModifyImageAttribute": "T1537",
    "rds:ModifyDBSnapshotAttribute": "T1537",
    # Impact
    "kms:ScheduleKeyDeletion": "T1485",
    "organizations:LeaveOrganization": "T1666",
}

FEATURE_COLUMNS = [
    "n_events",
    "log_n_events",
    "n_distinct_actions",
    "n_distinct_services",
    "n_distinct_regions",
    "n_distinct_ips",
    "n_distinct_user_agents",
    "error_ratio",
    "n_access_denied",
    "write_ratio",
    "off_hours_ratio",
    "n_sensitive",
    "n_distinct_sensitive",
    "n_first_seen_actions",
    "n_new_regions",
    "n_new_ips",
    "n_new_user_agents",
    "identity_prior_windows",
]

# Lambda and a few other services append the API version to eventName
# ("CreateFunction20150331", "UpdateFunctionCode20150331v2").
_API_VERSION_SUFFIX = re.compile(r"\d{8}(v\d+)?$")


def action_name(event_source: str, event_name: str) -> str:
    """CloudTrail (eventSource, eventName) -> IAM-style action, e.g. ('iam.amazonaws.com',
    'CreateUser') -> 'iam:CreateUser'."""
    service = event_source.split(".", 1)[0]
    return f"{service}:{_API_VERSION_SUFFIX.sub('', event_name)}"


def prepare_events(events: pd.DataFrame) -> pd.DataFrame:
    """Add derived per-event columns. Input: EVENT_COLUMNS (extra columns are kept)."""
    df = events.copy()
    df["event_time"] = pd.to_datetime(df["event_time"], utc=True)
    service = df["event_source"].str.split(".", n=1).str[0]
    df["service"] = service
    df["action"] = service + ":" + df["event_name"].str.replace(_API_VERSION_SUFFIX, "", regex=True)
    df["window_start"] = df["event_time"].dt.floor(WINDOW)
    df["is_error"] = df["error_code"].notna()
    df["is_access_denied"] = df["error_code"].isin(ACCESS_DENIED_CODES)
    df["is_write"] = df["read_only"].eq(False)  # unknown read_only counts as not-write
    hour = df["event_time"].dt.hour
    # Off-hours in UTC: 22:00-06:00 or weekend. flaws.cloud traffic is global, so this is a
    # weak signal there; it matters more for a single-timezone organisation.
    df["is_off_hours"] = (hour < 6) | (hour >= 22) | (df["event_time"].dt.day_of_week >= 5)
    df["is_sensitive"] = df["action"].isin(SENSITIVE_ACTIONS)
    df["sensitive_action"] = df["action"].where(df["is_sensitive"])
    return df.sort_values(["event_time"], kind="stable").reset_index(drop=True)


def _first_seen_counts(df: pd.DataFrame, column: str) -> pd.Series:
    """Per window: how many distinct values of `column` this identity had never used before."""
    present = df[df[column].notna()]
    first_window = present.groupby(["identity_key", column], sort=False)["window_start"].transform(
        "min"
    )
    new = present[present["window_start"] == first_window]
    return new.groupby(KEYS)[column].nunique()


def build_features(prepared: pd.DataFrame) -> pd.DataFrame:
    """One row per (identity_key, window_start) with FEATURE_COLUMNS, sorted by time."""
    g = prepared.groupby(KEYS, sort=True)
    feats = g.agg(
        n_events=("action", "size"),
        n_distinct_actions=("action", "nunique"),
        n_distinct_services=("service", "nunique"),
        n_distinct_regions=("aws_region", "nunique"),
        n_distinct_ips=("source_ip", "nunique"),
        n_distinct_user_agents=("user_agent", "nunique"),
        error_ratio=("is_error", "mean"),
        n_access_denied=("is_access_denied", "sum"),
        write_ratio=("is_write", "mean"),
        off_hours_ratio=("is_off_hours", "mean"),
        n_sensitive=("is_sensitive", "sum"),
        n_distinct_sensitive=("sensitive_action", "nunique"),
        identity_type=("identity_type", "first"),
    )
    feats["log_n_events"] = np.log1p(feats["n_events"])
    for column, name in [
        ("action", "n_first_seen_actions"),
        ("aws_region", "n_new_regions"),
        ("source_ip", "n_new_ips"),
        ("user_agent", "n_new_user_agents"),
    ]:
        feats[name] = _first_seen_counts(prepared, column).reindex(feats.index, fill_value=0)
    feats["identity_prior_windows"] = feats.groupby(level="identity_key").cumcount()

    feats = feats.reset_index().sort_values(["window_start", "identity_key"], kind="stable")
    int_cols = [c for c in FEATURE_COLUMNS if c.startswith("n_") or c == "identity_prior_windows"]
    feats[int_cols] = feats[int_cols].astype("int64")
    return feats.reset_index(drop=True)[[*KEYS, "identity_type", *FEATURE_COLUMNS]]


def features_from_events(events: pd.DataFrame) -> pd.DataFrame:
    return build_features(prepare_events(events))


# ----------------------------------------------------------------------------- I/O


async def export_events(out_path: Path, batch_size: int = 50_000) -> int:
    """Stream the `events` table (EVENT_COLUMNS only) to a Parquet file. Returns row count."""
    import pyarrow as pa
    import pyarrow.parquet as pq
    from sqlalchemy import select

    from threatloom.db.models import Event
    from threatloom.db.session import get_sessionmaker

    columns = [getattr(Event, c) for c in EVENT_COLUMNS]
    # Explicit schema: otherwise a batch whose column happens to be all-NULL infers a
    # different type and the Parquet writer rejects it.
    special = {"event_time": pa.timestamp("us", tz="UTC"), "read_only": pa.bool_()}
    schema = pa.schema([(c, special.get(c, pa.large_string())) for c in EVENT_COLUMNS])
    out_path.parent.mkdir(parents=True, exist_ok=True)
    writer: pq.ParquetWriter | None = None
    total = 0
    async with get_sessionmaker()() as session:
        result = await session.stream(
            select(*columns)
            .order_by(Event.event_time, Event.id)
            .execution_options(yield_per=batch_size)
        )
        async for partition in result.partitions(batch_size):
            frame = pd.DataFrame([tuple(r) for r in partition], columns=EVENT_COLUMNS)
            table = pa.Table.from_pandas(frame, schema=schema, preserve_index=False)
            if writer is None:
                writer = pq.ParquetWriter(out_path, schema)
            writer.write_table(table)
            total += len(frame)
    if writer is not None:
        writer.close()
    return total


def read_events(path: Path) -> pd.DataFrame:
    return pd.read_parquet(path, columns=EVENT_COLUMNS)


def concat_events(frames: Iterable[pd.DataFrame]) -> pd.DataFrame:
    return pd.concat([f[EVENT_COLUMNS] for f in frames], ignore_index=True)
