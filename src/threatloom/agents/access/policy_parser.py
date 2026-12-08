"""Parse and validate IAM identity policies, and answer "does this policy grant action X?".

Handles what real policies contain: one statement or a list, `Allow` and `Deny`, `Action` or
`NotAction`, `Resource` or `NotResource`, `Condition`, single strings or lists, wildcards
(`*`, `?`) anywhere in an action, and case-insensitive matching.

Evaluation is at the *action* level, because CloudTrail usage is an action-level signal:
an explicit `Deny` that applies to every resource without conditions removes the action;
any other matching `Deny` (scoped to resources or conditional) leaves the action granted but
is copied unchanged into the recommendation, so it keeps restricting exactly what it did.
"""

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from threatloom.agents.access.catalog import ActionCatalog, action_matches

_ACTION = re.compile(r"^(\*|[A-Za-z0-9*?-]+:[A-Za-z0-9*?]+)$")
VERSIONS = {"2012-10-17", "2008-10-17"}


class PolicyError(ValueError):
    pass


def _as_list(value: Any, field_name: str) -> tuple[str, ...]:
    items = [value] if isinstance(value, str) else value
    if not isinstance(items, list) or not items or not all(isinstance(i, str) for i in items):
        raise PolicyError(f"{field_name} must be a string or a non-empty list of strings")
    return tuple(items)


@dataclass(frozen=True)
class Statement:
    effect: str
    actions: tuple[str, ...] = ()
    not_actions: tuple[str, ...] = ()
    resources: tuple[str, ...] = ()
    not_resources: tuple[str, ...] = ()
    condition: dict[str, Any] = field(default_factory=dict)
    sid: str | None = None
    policy: str | None = None  # name of the policy it came from

    def matches(self, action: str) -> bool:
        if self.actions:
            return any(action_matches(p, action) for p in self.actions)
        return not any(action_matches(p, action) for p in self.not_actions)

    @property
    def all_resources(self) -> bool:
        """Applies to every resource with no conditions."""
        return self.resources == ("*",) and not self.condition

    def expand(self, catalog: ActionCatalog) -> frozenset[str]:
        if self.actions:
            return frozenset().union(*(catalog.expand(p) for p in self.actions))
        excluded = frozenset().union(*(catalog.expand(p) for p in self.not_actions))
        return catalog.all - excluded

    def scope(self) -> dict[str, Any]:
        """The parts of the statement a narrowed copy must keep."""
        out: dict[str, Any] = {}
        if self.resources:
            out["Resource"] = list(self.resources)
        if self.not_resources:
            out["NotResource"] = list(self.not_resources)
        if self.condition:
            out["Condition"] = self.condition
        return out

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {"Sid": self.sid} if self.sid else {}
        out["Effect"] = self.effect
        if self.actions:
            out["Action"] = list(self.actions)
        else:
            out["NotAction"] = list(self.not_actions)
        return out | self.scope()


@dataclass(frozen=True)
class Policy:
    name: str
    statements: tuple[Statement, ...]

    @property
    def allows(self) -> tuple[Statement, ...]:
        return tuple(s for s in self.statements if s.effect == "Allow")

    @property
    def denies(self) -> tuple[Statement, ...]:
        return tuple(s for s in self.statements if s.effect == "Deny")


def parse_statement(raw: Any, index: int, policy: str) -> Statement:
    if not isinstance(raw, dict):
        raise PolicyError(f"statement {index} is not an object")
    if "Principal" in raw or "NotPrincipal" in raw:
        raise PolicyError("resource-based policies (with Principal) are not identity policies")
    effect = raw.get("Effect")
    if effect not in ("Allow", "Deny"):
        raise PolicyError(f"statement {index}: Effect must be Allow or Deny")
    if ("Action" in raw) == ("NotAction" in raw):
        raise PolicyError(f"statement {index}: exactly one of Action / NotAction is required")
    if ("Resource" in raw) == ("NotResource" in raw):
        raise PolicyError(f"statement {index}: exactly one of Resource / NotResource is required")
    actions = _as_list(raw["Action"], "Action") if "Action" in raw else ()
    not_actions = _as_list(raw["NotAction"], "NotAction") if "NotAction" in raw else ()
    for a in actions + not_actions:
        if not _ACTION.match(a):
            raise PolicyError(f"statement {index}: invalid action {a!r}")
    condition = raw.get("Condition", {})
    if not isinstance(condition, dict):
        raise PolicyError(f"statement {index}: Condition must be an object")
    return Statement(
        effect=effect,
        actions=actions,
        not_actions=not_actions,
        resources=_as_list(raw["Resource"], "Resource") if "Resource" in raw else (),
        not_resources=_as_list(raw["NotResource"], "NotResource") if "NotResource" in raw else (),
        condition=condition,
        sid=raw.get("Sid"),
        policy=policy,
    )


def parse_policy(document: dict[str, Any] | str, name: str = "policy") -> Policy:
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except json.JSONDecodeError as exc:
            raise PolicyError(f"not valid JSON: {exc}") from None
    if not isinstance(document, dict):
        raise PolicyError("a policy must be a JSON object")
    if document.get("Version", "2012-10-17") not in VERSIONS:
        raise PolicyError(f"unsupported policy Version {document.get('Version')!r}")
    raw = document.get("Statement")
    statements = [raw] if isinstance(raw, dict) else raw
    if not isinstance(statements, list) or not statements:
        raise PolicyError("Statement must be an object or a non-empty list")
    return Policy(name, tuple(parse_statement(s, i, name) for i, s in enumerate(statements)))


@dataclass(frozen=True)
class Decision:
    allowed: bool
    allowed_by: tuple[Statement, ...] = ()
    denied_by: tuple[Statement, ...] = ()  # unconditional, all-resource denies
    restricted_by: tuple[Statement, ...] = ()  # scoped or conditional denies


def evaluate(policies: Iterable[Policy], action: str) -> Decision:
    allows: list[Statement] = []
    denies: list[Statement] = []
    restricted: list[Statement] = []
    for policy in policies:
        for s in policy.statements:
            if not s.matches(action):
                continue
            if s.effect == "Allow":
                allows.append(s)
            elif s.all_resources and not s.not_resources:
                denies.append(s)
            else:
                restricted.append(s)
    return Decision(bool(allows) and not denies, tuple(allows), tuple(denies), tuple(restricted))
