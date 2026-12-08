import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from threatloom.ingestion.normalizer import InvalidRecordError, normalize_record

SAMPLE = Path(__file__).parents[2] / "data" / "samples" / "cloudtrail_sample.json"


@pytest.fixture(scope="module")
def records() -> list[dict[str, Any]]:
    return json.loads(SAMPLE.read_text())["Records"]  # type: ignore[no-any-return]


def by_id(records: list[dict[str, Any]], suffix: str) -> dict[str, Any]:
    return next(r for r in records if r.get("eventID", "").endswith(suffix))


def test_iam_user_fields_are_flattened(records: list[dict[str, Any]]) -> None:
    e = normalize_record(by_id(records, "0001"), "sample.json")
    assert e.event_time == datetime(2026, 11, 2, 9, 15, tzinfo=UTC)
    assert (e.event_source, e.event_name, e.aws_region) == (
        "s3.amazonaws.com",
        "ListBuckets",
        "us-east-1",
    )
    assert e.identity_type == "IAMUser"
    assert e.identity_key == "arn:aws:iam::123456789012:user/alice"
    assert e.user_name == "alice"
    assert e.access_key_id == "AKIA_EXAMPLE_ALICE"
    assert e.source_ip == "198.51.100.10"
    assert e.read_only is True
    assert e.error_code is None
    assert e.source_object == "sample.json"


def test_error_fields_are_kept(records: list[dict[str, Any]]) -> None:
    e = normalize_record(by_id(records, "0002"), "s")
    assert e.error_code == "AccessDenied"
    assert e.error_message is not None and "iam:ListUsers" in e.error_message
    assert e.request_parameters is None


def test_assumed_role_is_keyed_on_role_not_session(records: list[dict[str, Any]]) -> None:
    e = normalize_record(by_id(records, "0003"), "s")
    assert e.identity_key == "arn:aws:iam::123456789012:role/deploy-role"
    assert e.identity_arn == "arn:aws:sts::123456789012:assumed-role/deploy-role/ci-session-42"
    assert e.session_issuer_arn == "arn:aws:iam::123456789012:role/deploy-role"
    assert e.user_name == "deploy-role"
    assert e.mfa_authenticated is False  # "false" string parsed to bool


def test_root_console_login(records: list[dict[str, Any]]) -> None:
    e = normalize_record(by_id(records, "0004"), "s")
    assert e.identity_type == "Root"
    assert e.identity_key == "arn:aws:iam::123456789012:root"
    assert e.event_type == "AwsConsoleSignIn"
    assert e.read_only is False


@pytest.mark.parametrize(
    ("suffix", "identity_type", "identity_key"),
    [
        ("0005", "AWSService", "service:cloudtrail.amazonaws.com"),
        ("0006", "AnonymousPrincipal", "anonymous"),
        ("0007", "AWSAccount", "account:210987654321"),
        ("0008", "FederatedUser", "arn:aws:iam::123456789012:user/bob"),
    ],
)
def test_identity_key_rules(
    records: list[dict[str, Any]], suffix: str, identity_type: str, identity_key: str
) -> None:
    e = normalize_record(by_id(records, suffix), "s")
    assert e.identity_type == identity_type
    assert e.identity_key == identity_key


def test_resources_list_is_kept(records: list[dict[str, Any]]) -> None:
    e = normalize_record(by_id(records, "0005"), "s")
    assert e.resources == [
        {"type": "AWS::S3::Object", "ARN": "arn:aws:s3:::example-trail-bucket/AWSLogs/log.json.gz"}
    ]


def test_nul_characters_are_stripped_everywhere(records: list[dict[str, Any]]) -> None:
    """Postgres rejects \\x00 in text/JSONB; attacker-controlled fields must not break loads."""
    e = normalize_record(by_id(records, "0009"), "s")
    assert e.user_agent == "evilagent/1.0"
    assert e.request_parameters == {
        "bucketName": "victimbucket",
        "policy": [""],
        "tags": {"k": "v"},
    }


def test_missing_event_id_gets_stable_content_hash(records: list[dict[str, Any]]) -> None:
    record = next(r for r in records if "eventID" not in r)
    first = normalize_record(record, "a")
    second = normalize_record(dict(record), "b")
    assert first.event_id.startswith("sha256:")
    assert first.event_id == second.event_id


def test_missing_identity_block_is_anonymous() -> None:
    e = normalize_record(
        {"eventTime": "2026-01-01T00:00:00Z", "eventSource": "s3.amazonaws.com", "eventName": "X"},
        "s",
    )
    assert (e.identity_type, e.identity_key) == ("Unknown", "anonymous")


def test_unknown_identity_type_falls_back_to_principal() -> None:
    e = normalize_record(
        {
            "eventTime": "2026-01-01T00:00:00Z",
            "eventSource": "s3.amazonaws.com",
            "eventName": "X",
            "userIdentity": {"type": "IdentityCenterUser", "principalId": "p-123"},
        },
        "s",
    )
    assert e.identity_key == "IdentityCenterUser:p-123"


@pytest.mark.parametrize(
    ("record", "reason"),
    [
        ({"eventSource": "s3.amazonaws.com", "eventName": "X"}, "missing_event_time"),
        ({"eventTime": "yesterday", "eventSource": "s", "eventName": "X"}, "bad_event_time"),
        (
            {"eventTime": "2026-01-01T00:00:00", "eventSource": "s", "eventName": "X"},
            "bad_event_time",
        ),
        (
            {"eventTime": "2026-01-01T00:00:00Z", "eventSource": "s3.amazonaws.com"},
            "missing_source_or_name",
        ),
        (["not", "a", "dict"], "not_an_object"),
    ],
)
def test_invalid_records_are_rejected_with_reason(record: Any, reason: str) -> None:
    with pytest.raises(InvalidRecordError) as excinfo:
        normalize_record(record, "s")
    assert excinfo.value.reason == reason


def test_as_row_matches_model_columns() -> None:
    from threatloom.db.models import Event

    e = normalize_record(
        {"eventTime": "2026-01-01T00:00:00Z", "eventSource": "s3.amazonaws.com", "eventName": "X"},
        "s",
    )
    model_columns = {c.name for c in Event.__table__.columns} - {"id", "ingested_at"}
    assert set(e.as_row()) == model_columns
