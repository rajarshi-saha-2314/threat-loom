"""Which IAM actions did an identity actually use, according to CloudTrail?

A CloudTrail event is `eventSource` + `eventName`; an IAM action is `prefix:Action`. They
mostly line up, with known exceptions handled here (CloudWatch logs as `monitoring`, S3's
`ListObjects` is authorised by `s3:ListBucket`, Lambda and CloudFront append API versions to
event names, ...). Anything that still does not map to a catalogued action is reported as
unmapped rather than guessed.

Only *successful* calls (and EC2 `DryRunOperation`, which confirms authorisation) count as
usage. Calls rejected by authorisation (AccessDenied, UnauthorizedOperation, ...) are recorded
as denied attempts. Other errors are inconclusive and ignored: some services validate
parameters or throttle *before* checking permissions (on flaws.cloud, 222,646 `RunInstances`
calls by Level6 failed with RequestLimitExceeded; that proves nothing about its rights).
"""

import re
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import and_, exists, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from threatloom.agents.access.catalog import ActionCatalog
from threatloom.db.models import Event, Finding

SOURCE_PREFIX = {
    "monitoring": "cloudwatch",
    "email": "ses",
    "models.lex": "lex",
    "runtime.lex": "lex",
    "data.iot": "iot",
    "api.mediatailor": "mediatailor",
    "s3-control": "s3",
    "streams.dynamodb": "dynamodb",
    "api.ecr": "ecr",
    "api.sso": "sso",
    "signin": None,  # console sign-in is not an IAM action
    "amazonmq": "mq",
    "tagging": "tag",
    "migrationhub": "mgh",
    "pinpoint": "mobiletargeting",
    "mturk-requester": "mechanicalturk",
}
EVENT_ACTION = {
    ("s3", "ListObjects"): "ListBucket",
    ("s3", "ListObjectsV2"): "ListBucket",
    ("s3", "ListObjectVersions"): "ListBucketVersions",
    ("s3", "ListBuckets"): "ListAllMyBuckets",
    ("s3", "HeadBucket"): "ListBucket",
    ("s3", "HeadObject"): "GetObject",
    ("s3", "GetBucketLifecycle"): "GetLifecycleConfiguration",
    ("s3", "GetBucketNotification"): "GetBucketNotification",
    ("s3", "GetBucketReplication"): "GetReplicationConfiguration",
    ("s3", "GetBucketEncryption"): "GetEncryptionConfiguration",
    ("s3", "GetBucketPublicAccessBlock"): "GetBucketPublicAccessBlock",
    ("s3", "GetBucketInventoryConfiguration"): "GetInventoryConfiguration",
    ("s3", "GetBucketMetricsConfiguration"): "GetMetricsConfiguration",
    ("s3", "GetBucketAnalyticsConfiguration"): "GetAnalyticsConfiguration",
    ("s3", "ListBucketInventoryConfigurations"): "GetInventoryConfiguration",
    ("s3", "ListBucketMetricsConfigurations"): "GetMetricsConfiguration",
    ("s3", "ListBucketAnalyticsConfigurations"): "GetAnalyticsConfiguration",
    ("s3", "GetBucketCors"): "GetBucketCORS",
    ("s3", "ListMultipartUploads"): "ListBucketMultipartUploads",
    ("budgets", "DescribeBudgets"): "ViewBudget",
    ("autoscaling", "DescribeScalingPolicies"): "DescribePolicies",
    ("sts", "GetCallerIdentity"): None,  # need no permission
    ("sts", "GetSessionToken"): None,
}
# Lambda and CloudFront event names carry an API version: ListFunctions20150331,
# GetFunction20150331v2, ListDistributions2020_05_31 (mangled to e.g. "202224v2" in flaws.cloud).
_API_VERSION_SUFFIX = re.compile(r"\d+(_\d+)*(v\d+)?$")
# API Gateway authorises by HTTP method on a resource path, not by operation name.
_APIGATEWAY_VERB = (
    (("Get",), "GET"),
    (("Create", "Generate", "Import", "Test"), "POST"),
    (("Put",), "PUT"),
    (("Update",), "PATCH"),
    (("Delete", "Flush"), "DELETE"),
)
SUCCESS_ERRORS = ("Client.DryRunOperation", "DryRunOperation")
DENIED_ERRORS = "AccessDenied|Unauthorized|NotAuthorized|Forbidden"  # Postgres regex, ~*


def cloudtrail_action(event_source: str, event_name: str, catalog: ActionCatalog) -> str | None:
    """Map a CloudTrail event to the IAM action that authorised it (None if no action does)."""
    source = event_source.removesuffix(".amazonaws.com")
    if source in SOURCE_PREFIX:
        prefix = SOURCE_PREFIX[source]
        if prefix is None:
            return None
    elif catalog.has_prefix(source):
        prefix = source
    else:
        parts = source.split(".")
        prefix = next((p for p in (parts[-1], parts[0]) if catalog.has_prefix(p)), source)
    name = event_name
    if prefix in {"lambda", "cloudfront"}:
        name = _API_VERSION_SUFFIX.sub("", name)
    elif prefix == "apigateway":
        name = next((verb for starts, verb in _APIGATEWAY_VERB if name.startswith(starts)), name)
    if (prefix, name) in EVENT_ACTION:
        mapped = EVENT_ACTION[(prefix, name)]
        if mapped is None:
            return None
        name = mapped
    return catalog.canonical(f"{prefix}:{name}") or f"{prefix}:{name}"


@dataclass
class ActionUsage:
    calls: int = 0
    denied: int = 0
    first: datetime | None = None
    last: datetime | None = None


@dataclass
class Usage:
    identity_key: str
    since: datetime
    until: datetime
    actions: dict[str, ActionUsage] = field(default_factory=dict)  # successful (authorised)
    denied_only: dict[str, ActionUsage] = field(default_factory=dict)  # never authorised
    unmapped: set[str] = field(default_factory=set)
    events: int = 0  # conclusive events: successful or denied

    @property
    def used(self) -> set[str]:
        return set(self.actions)


async def analyze_usage(
    session: AsyncSession,
    identity_key: str,
    since: datetime,
    until: datetime,
    catalog: ActionCatalog,
    *,
    exclude_anomalies: bool = False,
) -> Usage:
    """Usage in [since, until). With `exclude_anomalies`, events inside hours the detection
    agent flagged for this identity (open, acknowledged or resolved, not dismissed) are left
    out: a policy must not be learned from an attacker's activity."""
    denied = Event.error_code.regexp_match(DENIED_ERRORS, "i")
    succeeded = Event.error_code.is_(None) | Event.error_code.in_(SUCCESS_ERRORS)
    stmt = (
        select(
            Event.event_source,
            Event.event_name,
            func.count().filter(succeeded).label("ok"),
            func.count().filter(denied).label("denied"),
            func.min(Event.event_time),
            func.max(Event.event_time),
        )
        .where(
            Event.identity_key == identity_key,
            Event.event_time >= since,
            Event.event_time < until,
        )
        .group_by(Event.event_source, Event.event_name)
    )
    if exclude_anomalies:
        flagged = exists().where(
            and_(
                Finding.kind == "anomaly",
                Finding.identity_key == Event.identity_key,
                Finding.status != "dismissed",
                Event.event_time >= Finding.window_start,
                Event.event_time < Finding.window_end,
            )
        )
        stmt = stmt.where(~flagged)
    usage = Usage(identity_key, since, until)
    for source, name, ok, n_denied, first, last in await session.execute(stmt):
        usage.events += ok + n_denied
        action = cloudtrail_action(source, name, catalog)
        if action is None or not (ok or n_denied):
            continue
        if action not in catalog:
            usage.unmapped.add(action)
        target = usage.actions if ok else usage.denied_only
        agg = target.setdefault(action, ActionUsage())
        agg.calls += ok
        agg.denied += n_denied
        agg.first = min(filter(None, (agg.first, first)), default=None)
        agg.last = max(filter(None, (agg.last, last)), default=None)
    # an action authorised through one event name is not "denied only" through another
    for action in set(usage.denied_only) & set(usage.actions):
        usage.actions[action].denied += usage.denied_only.pop(action).denied
    return usage
