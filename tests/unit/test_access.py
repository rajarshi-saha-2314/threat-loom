"""Access agent units: wildcard matching, policy parsing and evaluation, CloudTrail -> IAM
action mapping, and least-privilege generation on tricky policies."""

from datetime import UTC, datetime

import pytest

from threatloom.agents.access.catalog import ActionCatalog, action_matches, load_catalog
from threatloom.agents.access.policy_generator import generate, policy_size
from threatloom.agents.access.policy_parser import PolicyError, evaluate, parse_policy
from threatloom.agents.access.usage_analyzer import ActionUsage, Usage, cloudtrail_action

CATALOG = ActionCatalog(
    {
        "s3": ["GetObject", "GetObjectAcl", "PutObject", "DeleteObject", "ListBucket",
               "ListAllMyBuckets", "GetBucketPolicy"],
        "iam": ["ListUsers", "GetUser", "CreateUser", "CreateAccessKey", "PassRole"],
        "ec2": ["DescribeInstances", "DescribeRegions", "RunInstances", "TerminateInstances"],
    }
)  # fmt: skip
T = datetime(2026, 1, 1, tzinfo=UTC)


def usage(*actions: str, denied: tuple[str, ...] = ()) -> Usage:
    u = Usage("arn:aws:iam::1:user/alice", T, T, events=len(actions) + len(denied))
    u.actions = {a: ActionUsage(calls=1) for a in actions}
    u.denied_only = {a: ActionUsage(denied=1) for a in denied}
    return u


def policy(*statements: dict[str, object], name: str = "p") -> object:
    return parse_policy({"Version": "2012-10-17", "Statement": list(statements)}, name)


# ------------------------------------------------------------------------ wildcards


@pytest.mark.parametrize(
    ("pattern", "action", "expected"),
    [
        ("s3:Get*", "s3:GetObject", True),
        ("s3:get*", "S3:GETOBJECT", True),  # IAM matching is case-insensitive
        ("s3:Get*", "s3:PutObject", False),
        ("s3:Get*Acl", "s3:GetObjectAcl", True),  # wildcard in the middle
        ("s3:Get*Acl", "s3:GetObject", False),
        ("s3:Get?bject", "s3:GetObject", True),  # ? is exactly one character
        ("s3:Get?bject", "s3:GetObjObject", False),
        ("s3:*", "s3:ListBucket", True),
        ("s3:*", "s3control:ListJobs", False),  # the prefix must match exactly
        ("*", "iam:CreateUser", True),
        ("s3:Get.*", "s3:GetObject", False),  # regex characters are literal
    ],
)
def test_action_matches(pattern: str, action: str, expected: bool) -> None:
    assert action_matches(pattern, action) is expected


def test_catalog_expansion_uses_canonical_names() -> None:
    assert CATALOG.expand("s3:get*") == {"s3:GetObject", "s3:GetObjectAcl", "s3:GetBucketPolicy"}
    assert CATALOG.expand("S3:GETOBJECT") == {"s3:GetObject"}
    assert CATALOG.expand("*") == CATALOG.all and len(CATALOG) == 16
    assert CATALOG.expand("nosuch:*") == frozenset()
    assert CATALOG.expand("s3:NoSuchAction") == frozenset()


def test_real_catalog_snapshot() -> None:
    real = load_catalog()
    assert len(real) > 15_000 and real.fetched >= "2026-12-01"
    assert "s3:GetObject" in real and len(real.expand("ec2:Describe*")) > 100


# -------------------------------------------------------------------------- parsing


def test_parse_accepts_real_world_shapes() -> None:
    p = parse_policy(
        '{"Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}}', "single"
    )
    (s,) = p.statements
    assert s.actions == ("s3:GetObject",) and s.resources == ("*",) and s.all_resources


@pytest.mark.parametrize(
    ("statement", "message"),
    [
        (
            {"Effect": "Allow", "Action": "s3:*", "Resource": "*", "Principal": "*"},
            "resource-based",
        ),
        ({"Effect": "allow", "Action": "s3:*", "Resource": "*"}, "Effect"),
        ({"Effect": "Allow", "Action": "s3:*", "NotAction": "iam:*", "Resource": "*"}, "Action"),
        ({"Effect": "Allow", "Action": "s3:*"}, "Resource"),
        ({"Effect": "Allow", "Action": "s3 GetObject", "Resource": "*"}, "invalid action"),
        ({"Effect": "Allow", "Action": [], "Resource": "*"}, "non-empty"),
        ({"Effect": "Allow", "Action": "s3:*", "Resource": "*", "Condition": []}, "Condition"),
    ],
)
def test_parse_rejects_invalid_statements(statement: dict[str, object], message: str) -> None:
    with pytest.raises(PolicyError, match=message):
        policy(statement)


def test_parse_rejects_bad_documents() -> None:
    with pytest.raises(PolicyError, match="JSON"):
        parse_policy("{not json")
    with pytest.raises(PolicyError, match="Version"):
        parse_policy({"Version": "2020-01-01", "Statement": []})
    with pytest.raises(PolicyError, match="Statement"):
        parse_policy({"Version": "2012-10-17", "Statement": []})


# ----------------------------------------------------------------------- evaluation


def test_explicit_deny_beats_allow_but_scoped_deny_only_restricts() -> None:
    p = policy(
        {"Effect": "Allow", "Action": ["s3:*", "iam:*"], "Resource": "*"},
        {"Effect": "Deny", "Action": "iam:Create*", "Resource": "*"},
        {"Effect": "Deny", "Action": "s3:DeleteObject", "Resource": "arn:aws:s3:::audit/*"},
    )
    assert not evaluate([p], "iam:CreateUser").allowed
    assert evaluate([p], "iam:ListUsers").allowed
    scoped = evaluate([p], "s3:DeleteObject")
    assert scoped.allowed and len(scoped.restricted_by) == 1


def test_not_action_grants_everything_else() -> None:
    p = policy({"Effect": "Allow", "NotAction": ["iam:*", "ec2:Run*"], "Resource": "*"})
    assert evaluate([p], "s3:PutObject").allowed
    assert evaluate([p], "ec2:DescribeInstances").allowed
    assert not evaluate([p], "iam:ListUsers").allowed
    assert not evaluate([p], "ec2:RunInstances").allowed


# -------------------------------------------------------------------------- mapping


@pytest.mark.parametrize(
    ("source", "name", "action"),
    [
        ("s3.amazonaws.com", "ListObjects", "s3:ListBucket"),
        ("s3.amazonaws.com", "ListBuckets", "s3:ListAllMyBuckets"),
        ("s3.amazonaws.com", "HeadObject", "s3:GetObject"),
        ("lambda.amazonaws.com", "ListFunctions20150331", "lambda:ListFunctions"),
        ("lambda.amazonaws.com", "GetFunction20150331v2", "lambda:GetFunction"),
        ("lambda.amazonaws.com", "GetPolicy202224v2", "lambda:GetPolicy"),  # flaws.cloud form
        ("cloudfront.amazonaws.com", "ListDistributions2020_05_31", "cloudfront:ListDistributions"),
        ("apigateway.amazonaws.com", "GetRestApis", "apigateway:GET"),
        ("apigateway.amazonaws.com", "UpdateStage", "apigateway:PATCH"),
        ("monitoring.amazonaws.com", "DescribeAlarms", "cloudwatch:DescribeAlarms"),
        ("tagging.amazonaws.com", "GetResources", "tag:GetResources"),
        ("iam.amazonaws.com", "listusers", "iam:ListUsers"),  # canonical case
        ("signin.amazonaws.com", "ConsoleLogin", None),
        ("sts.amazonaws.com", "GetCallerIdentity", None),
        ("brandnew.amazonaws.com", "DoThing", "brandnew:DoThing"),  # passed through, unmapped
    ],
)
def test_cloudtrail_action(source: str, name: str, action: str | None) -> None:
    assert cloudtrail_action(source, name, load_catalog()) == action


# ----------------------------------------------------------------------- generation


def test_least_privilege_keeps_used_actions_scopes_and_denies() -> None:
    p = policy(
        {"Sid": "Data", "Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::data/*"},
        {"Sid": "Admin", "Effect": "Allow", "Action": ["iam:*", "ec2:Describe*"], "Resource": "*"},
        {"Sid": "NoRun", "Effect": "Deny", "Action": "ec2:RunInstances", "Resource": "*"},
        name="team",
    )
    rec = generate([p], usage("s3:GetObject", "ec2:DescribeInstances"), CATALOG)
    # s3:* (7) + iam:* (5) + ec2:Describe* (2) = 14 granted; 2 used
    assert len(rec.granted) == 14 and rec.kept == {"s3:GetObject", "ec2:DescribeInstances"}
    assert rec.reduction == pytest.approx(1 - 2 / 14)
    (doc,) = rec.documents
    by_sid = {s["Sid"]: s for s in doc["Statement"] if "Sid" in s}
    s3_stmt = next(s for s in doc["Statement"] if s["Action"] == ["s3:GetObject"])
    assert s3_stmt["Resource"] == ["arn:aws:s3:::data/*"]  # never widened to "*"
    assert by_sid["NoRun"]["Effect"] == "Deny"  # guardrail copied unchanged
    assert {r["action"] for r in rec.removed_sensitive} == {"iam:CreateUser", "iam:CreateAccessKey"}

    new = [parse_policy(doc, "new")]
    assert all(evaluate(new, a).allowed for a in rec.kept)
    assert not any(evaluate(new, a).allowed for a in rec.removed)
    statuses = {c.pattern: c.status for c in rec.changes}
    assert statuses == {"s3:*": "narrowed", "iam:*": "removed", "ec2:Describe*": "narrowed",
                        "ec2:RunInstances": "unchanged (deny)"}  # fmt: skip
    assert "- iam:*" in rec.diff_text()


def test_unconditional_deny_removes_from_granted_and_used_but_denied_is_reported() -> None:
    p = policy(
        {"Effect": "Allow", "Action": "iam:*", "Resource": "*"},
        {"Effect": "Deny", "Action": "iam:Create*", "Resource": "*"},
    )
    rec = generate(
        [p], usage("iam:ListUsers", "ec2:RunInstances", denied=("iam:PassRole",)), CATALOG
    )
    assert rec.granted == {"iam:ListUsers", "iam:GetUser", "iam:PassRole"}
    assert rec.used_not_granted == {"ec2:RunInstances"}  # granted elsewhere: not our call
    assert rec.denied_attempts == {"iam:PassRole"}


def test_action_granted_by_two_scoped_statements_keeps_both_scopes() -> None:
    p = policy(
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::a/*"},
        {"Effect": "Allow", "Action": "s3:Get*", "Resource": "arn:aws:s3:::b/*",
         "Condition": {"Bool": {"aws:SecureTransport": "true"}}},
    )  # fmt: skip
    rec = generate([p], usage("s3:GetObject"), CATALOG)
    scopes = [(s.get("Resource"), s.get("Condition")) for s in rec.documents[0]["Statement"]]
    assert (["arn:aws:s3:::a/*"], None) in scopes
    assert (["arn:aws:s3:::b/*"], {"Bool": {"aws:SecureTransport": "true"}}) in scopes


def test_all_resource_grant_wins_over_scoped_duplicates() -> None:
    p = policy(
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::a/*"},
        {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
    )
    (stmt,) = generate([p], usage("s3:GetObject"), CATALOG).documents[0]["Statement"]
    assert stmt["Resource"] == ["*"] and stmt["Action"] == ["s3:GetObject"]


def test_not_action_statement_is_narrowed_to_explicit_actions() -> None:
    p = policy({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"})
    rec = generate([p], usage("s3:ListBucket", "ec2:DescribeRegions"), CATALOG)
    assert len(rec.granted) == 11  # 16 - 5 iam
    (stmt,) = rec.documents[0]["Statement"]
    assert stmt["Action"] == ["ec2:DescribeRegions", "s3:ListBucket"] and "NotAction" not in stmt
    assert rec.changes[0].pattern == "NOT iam:*" and rec.changes[0].used == 2


def test_wildcard_is_expanded_even_for_actions_newer_than_the_catalog() -> None:
    p = policy({"Effect": "Allow", "Action": "s3:*", "Resource": "*"})
    rec = generate([p], usage("s3:BrandNewAction"), CATALOG)
    assert "s3:BrandNewAction" in rec.kept and len(rec.granted) == 8


def test_large_policies_are_split_under_the_size_limit() -> None:
    p = policy({"Effect": "Allow", "Action": "*", "Resource": "*"})
    used = sorted(CATALOG.all)
    rec = generate([p], usage(*used), CATALOG, size_limit=200)
    assert len(rec.documents) > 1 and all(policy_size(d) <= 200 for d in rec.documents)
    kept = {a for d in rec.documents for s in d["Statement"] for a in s["Action"]}
    assert kept == set(used) and rec.reduction == 0


def test_nothing_used_means_no_documents() -> None:
    p = policy({"Effect": "Allow", "Action": "s3:*", "Resource": "*"})
    rec = generate([p], usage(denied=("s3:GetObject",)), CATALOG)
    assert rec.documents == [] and rec.reduction == 1.0
