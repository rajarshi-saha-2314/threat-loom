"""Flatten raw CloudTrail records into one normalised row per API call.

CloudTrail records are deeply nested and vary by identity type. Everything downstream
(per-identity features, IAM usage analysis, timelines) needs the same few fields in flat
columns, plus one stable answer to "who did this?": the `identity_key`.

The `identity_key` rules are a deliberate design choice:

* IAMUser / Root: the principal's ARN.
* AssumedRole: the *role* ARN (`sessionContext.sessionIssuer.arn`), not the session ARN.
  Sessions are short-lived and named arbitrarily, so keying on them would split one role's
  behaviour into many tiny "identities". The session ARN is still kept in `identity_arn`.
* FederatedUser: the IAM user that issued the federation token (session issuer).
* AWSService: `service:<invokedBy>` (e.g. `service:cloudtrail.amazonaws.com`).
* AWSAccount: `account:<accountId>` (cross-account caller).
* AnonymousPrincipal / missing identity: `anonymous`.
* Anything else: the ARN if present, else `<type>:<principalId>`.

Records come from untrusted sources (including attacker-controlled request parameters), so
NUL characters are stripped (Postgres text/JSONB cannot store them) and a record missing a
required field is rejected rather than half-loaded.
"""

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any


class InvalidRecordError(ValueError):
    """A record is missing a field we cannot do without (time, source, name).

    `reason` is a short stable code used to count rejections by cause.
    """

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class NormalizedEvent:
    event_id: str
    event_time: datetime
    event_source: str
    event_name: str
    event_type: str | None
    aws_region: str | None
    source_ip: str | None
    user_agent: str | None
    error_code: str | None
    error_message: str | None
    read_only: bool | None
    recipient_account_id: str | None
    identity_type: str
    identity_key: str
    principal_id: str | None
    identity_arn: str | None
    account_id: str | None
    access_key_id: str | None
    user_name: str | None
    session_issuer_arn: str | None
    invoked_by: str | None
    mfa_authenticated: bool | None
    request_parameters: dict[str, Any] | None
    resources: list[Any] | None
    source_object: str

    def as_row(self) -> dict[str, Any]:
        return asdict(self)


def normalize_record(record: dict[str, Any], source_object: str) -> NormalizedEvent:
    """Convert one raw CloudTrail record. Raises InvalidRecordError if it is unusable."""
    if not isinstance(record, dict):
        raise InvalidRecordError("not_an_object")

    event_time = _parse_time(record.get("eventTime"))
    event_source = _clean_str(record.get("eventSource"))
    event_name = _clean_str(record.get("eventName"))
    if not event_source or not event_name:
        raise InvalidRecordError("missing_source_or_name")

    identity = record.get("userIdentity")
    identity = identity if isinstance(identity, dict) else {}
    session = identity.get("sessionContext")
    session = session if isinstance(session, dict) else {}
    issuer = session.get("sessionIssuer")
    issuer = issuer if isinstance(issuer, dict) else {}
    attributes = session.get("attributes")
    attributes = attributes if isinstance(attributes, dict) else {}

    identity_type = _clean_str(identity.get("type")) or "Unknown"
    issuer_arn = _clean_str(issuer.get("arn"))
    # Federated and assumed-role sessions are attributed to the issuing user or role.
    user_name = _clean_str(identity.get("userName")) or _clean_str(issuer.get("userName"))

    return NormalizedEvent(
        event_id=_clean_str(record.get("eventID")) or _content_hash(record),
        event_time=event_time,
        event_source=event_source,
        event_name=event_name,
        event_type=_clean_str(record.get("eventType")),
        aws_region=_clean_str(record.get("awsRegion")),
        source_ip=_clean_str(record.get("sourceIPAddress")),
        user_agent=_clean_str(record.get("userAgent")),
        error_code=_clean_str(record.get("errorCode")),
        error_message=_clean_str(record.get("errorMessage")),
        read_only=_parse_bool(record.get("readOnly")),
        recipient_account_id=_clean_str(record.get("recipientAccountId")),
        identity_type=identity_type,
        identity_key=_identity_key(identity_type, identity, issuer_arn),
        principal_id=_clean_str(identity.get("principalId")),
        identity_arn=_clean_str(identity.get("arn")),
        account_id=_clean_str(identity.get("accountId")),
        access_key_id=_clean_str(identity.get("accessKeyId")),
        user_name=user_name,
        session_issuer_arn=issuer_arn,
        invoked_by=_clean_str(identity.get("invokedBy")),
        mfa_authenticated=_parse_bool(attributes.get("mfaAuthenticated")),
        request_parameters=_clean_json(record.get("requestParameters"), dict),
        resources=_clean_json(record.get("resources"), list),
        source_object=source_object,
    )


def _identity_key(identity_type: str, identity: dict[str, Any], issuer_arn: str | None) -> str:
    arn = _clean_str(identity.get("arn"))
    if identity_type in ("AssumedRole", "FederatedUser") and issuer_arn:
        return issuer_arn
    if identity_type == "AWSService":
        return f"service:{_clean_str(identity.get('invokedBy')) or 'unknown'}"
    if identity_type == "AWSAccount":
        return f"account:{_clean_str(identity.get('accountId')) or 'unknown'}"
    if identity_type in ("AnonymousPrincipal", "Unknown") and not arn:
        return "anonymous"
    if arn:
        return arn
    return f"{identity_type}:{_clean_str(identity.get('principalId')) or 'unknown'}"


def _parse_time(value: Any) -> datetime:
    if not isinstance(value, str) or not value:
        raise InvalidRecordError("missing_event_time")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise InvalidRecordError("bad_event_time", repr(value)) from exc
    if parsed.tzinfo is None:
        raise InvalidRecordError("bad_event_time", f"no timezone in {value!r}")
    return parsed


def _parse_bool(value: Any) -> bool | None:
    """CloudTrail uses real booleans in some fields and "true"/"false" strings in others."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.lower() in ("true", "false"):
        return value.lower() == "true"
    return None


def _clean_str(value: Any) -> str | None:
    if value is None:
        return None
    text = value if isinstance(value, str) else str(value)
    text = text.replace("\x00", "")
    return text or None


def _strip_nul(value: Any) -> Any:
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, dict):
        return {_strip_nul(k): _strip_nul(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_strip_nul(v) for v in value]
    return value


def _clean_json[T](value: Any, expected: type[T]) -> T | None:
    return _strip_nul(value) if isinstance(value, expected) else None


def _content_hash(record: dict[str, Any]) -> str:
    """Deterministic id for the rare record without eventID, so re-loads stay idempotent."""
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)
    return "sha256:" + hashlib.sha256(canonical.encode()).hexdigest()
