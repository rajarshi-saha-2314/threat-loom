"""Least-privilege policy from observed usage, plus a diff a reviewer can read.

1. *Granted*: every catalogued action the identity's Allow statements match (wildcards and
   NotAction expanded), minus actions an unconditional all-resource Deny removes.
2. *Kept*: granted actions CloudTrail shows were used in the look-back window.
3. Each kept action is written explicitly (no wildcards) into a statement with the same
   Resource / NotResource / Condition as the original statement(s) that granted it, so the
   new policy never reaches resources the old one could not, and never fewer resources for an
   action that is kept. Deny statements are copied as-is.
4. The result is split into documents under IAM's 6,144-character managed-policy limit.

Reduction = 1 - kept / granted, counted in distinct actions.
"""

import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

from threatloom.agents.access.catalog import ActionCatalog, action_matches
from threatloom.agents.access.policy_parser import Policy, Statement, evaluate
from threatloom.agents.access.usage_analyzer import Usage
from threatloom.ml.features import SENSITIVE_ACTIONS

MANAGED_POLICY_LIMIT = 6144  # characters, whitespace excluded


@dataclass(frozen=True)
class PatternChange:
    policy: str | None
    sid: str | None
    effect: str
    pattern: str
    grants: int
    used: int

    @property
    def status(self) -> str:
        if self.effect == "Deny":
            return "unchanged (deny)"
        if self.used == 0:
            return "removed"
        return "kept" if self.used == self.grants else "narrowed"

    def to_json(self) -> dict[str, Any]:
        return {"policy": self.policy, "sid": self.sid, "effect": self.effect,
                "pattern": self.pattern, "grants": self.grants, "used": self.used,
                "status": self.status}  # fmt: skip


@dataclass
class Recommendation:
    identity_key: str
    granted: set[str]
    kept: set[str]
    used_not_granted: set[str]
    denied_attempts: set[str]
    documents: list[dict[str, Any]]
    changes: list[PatternChange]
    by_service: dict[str, dict[str, int]] = field(default_factory=dict)
    unmapped: set[str] = field(default_factory=set)

    @property
    def removed(self) -> set[str]:
        return self.granted - self.kept

    @property
    def reduction(self) -> float:
        return 1 - len(self.kept) / len(self.granted) if self.granted else 0.0

    @property
    def removed_sensitive(self) -> list[dict[str, str]]:
        return [
            {"action": a, "technique": SENSITIVE_ACTIONS[a]}
            for a in sorted(self.removed & set(SENSITIVE_ACTIONS))
        ]

    def summary(self) -> dict[str, Any]:
        return {
            "granted_actions": len(self.granted),
            "used_actions": len(self.kept),
            "removed_actions": len(self.removed),
            "reduction_pct": round(100 * self.reduction, 2),
            "services_granted": len({a.split(":")[0] for a in self.granted}),
            "services_kept": len({a.split(":")[0] for a in self.kept}),
            "documents": len(self.documents),
            "document_sizes": [policy_size(d) for d in self.documents],
            "used_not_granted": sorted(self.used_not_granted),
            "denied_attempts": sorted(self.denied_attempts),
            "unmapped": sorted(self.unmapped),
            "removed_sensitive": self.removed_sensitive,
            "patterns": dict(Counter(c.status for c in self.changes)),
        }

    def diff_text(self, limit: int = 60) -> str:
        """Human-readable diff: one line per original pattern, most impactful first."""
        s = self.summary()
        lines = [
            f"# {self.identity_key}",
            f"# {s['granted_actions']} actions granted across {s['services_granted']} services;"
            f" {s['used_actions']} used -> {s['reduction_pct']}% fewer actions",
        ]
        order = {"removed": 0, "narrowed": 1, "kept": 2, "unchanged (deny)": 3}
        changes = sorted(self.changes, key=lambda c: (order[c.status], -c.grants, c.pattern))
        for c in changes[:limit]:
            sign = {"removed": "-", "narrowed": "~", "kept": " "}.get(c.status, "!")
            lines.append(f"{sign} {c.pattern:<50} {c.status:<17} used {c.used}/{c.grants}")
        if len(changes) > limit:
            lines.append(f"  ... {len(changes) - limit} more patterns (see `changes`)")
        for item in self.removed_sensitive:
            lines.append(f"- sensitive: {item['action']} ({item['technique']}) no longer granted")
        if self.used_not_granted:
            used = ", ".join(sorted(self.used_not_granted))
            lines.append(f"! used but not granted by these policies: {used}")
        return "\n".join(lines)


def policy_size(document: dict[str, Any]) -> int:
    return len(json.dumps(document, separators=(",", ":")))


def _doc(statements: list[dict[str, Any]]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": statements}


def _granted(policies: list[Policy], catalog: ActionCatalog) -> set[str]:
    granted: set[str] = set()
    for p in policies:
        for s in p.allows:
            granted |= s.expand(catalog)
    for p in policies:
        for s in p.denies:
            if s.all_resources and not s.not_resources:
                granted -= s.expand(catalog)
    return granted


def _split(statements: list[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    """Pack statements into as few documents as fit; split oversized statements' actions."""
    pieces: list[dict[str, Any]] = []
    for st in statements:
        actions = st.get("Action")
        if not isinstance(actions, list) or policy_size(_doc([st])) <= limit:
            pieces.append(st)
            continue
        chunk: list[str] = []
        for action in actions:
            if chunk and policy_size(_doc([{**st, "Action": [*chunk, action]}])) > limit:
                pieces.append({**st, "Action": chunk})
                chunk = []
            chunk.append(action)
        pieces.append({**st, "Action": chunk})
    documents: list[list[dict[str, Any]]] = []
    for piece in pieces:
        if documents and policy_size(_doc([*documents[-1], piece])) <= limit:
            documents[-1].append(piece)
        else:
            documents.append([piece])
    return [_doc(d) for d in documents]


def _pattern_changes(
    policies: list[Policy], catalog: ActionCatalog, granted: set[str], kept: set[str]
) -> list[PatternChange]:
    changes = []
    for p in policies:
        for st in p.statements:
            entries: list[tuple[str, frozenset[str], str | None]]
            if st.actions:
                entries = [(a, catalog.expand(a), a) for a in st.actions]
            else:  # NotAction: one entry for the whole statement
                entries = [("NOT " + ", ".join(st.not_actions), st.expand(catalog), None)]
            for label, expanded, pattern in entries:
                in_use = {
                    a for a in kept if (action_matches(pattern, a) if pattern else st.matches(a))
                }
                matched = set(expanded) | in_use
                if st.effect == "Allow":
                    matched &= granted
                changes.append(
                    PatternChange(p.name, st.sid, st.effect, label, len(matched), len(in_use))
                )
    return changes


def generate(
    policies: list[Policy],
    usage: Usage,
    catalog: ActionCatalog,
    size_limit: int = MANAGED_POLICY_LIMIT,
) -> Recommendation:
    granted = _granted(policies, catalog)
    kept: set[str] = set()
    used_not_granted: set[str] = set()
    groups: dict[str, tuple[Statement, set[str]]] = {}
    for action in sorted(usage.used):
        decision = evaluate(policies, action)
        if not decision.allowed:
            used_not_granted.add(action)
            continue
        # One unconditional all-resource grant covers everything. Otherwise keep the action
        # under *every* granting statement's scope: picking one could cut off resources the
        # identity really uses, and merging scopes is not possible with conditions.
        broad = next((s for s in decision.allowed_by if s.all_resources), None)
        for statement in [broad] if broad else decision.allowed_by:
            key = json.dumps(statement.scope(), sort_keys=True)
            groups.setdefault(key, (statement, set()))[1].add(action)
        kept.add(action)
    granted |= kept  # actions newer than the catalog snapshot still count

    statements: list[dict[str, Any]] = [
        {"Sid": f"UsedActions{i}", "Effect": "Allow", "Action": sorted(actions)} | t.scope()
        for i, (t, actions) in enumerate(groups.values(), start=1)
    ]
    for p in policies:
        statements.extend(s.to_json() for s in p.denies)

    by_service: dict[str, dict[str, int]] = defaultdict(lambda: {"granted": 0, "used": 0})
    for a in granted:
        by_service[a.split(":")[0]]["granted"] += 1
    for a in kept:
        by_service[a.split(":")[0]]["used"] += 1
    return Recommendation(
        identity_key=usage.identity_key,
        granted=granted,
        kept=kept,
        used_not_granted=used_not_granted,
        denied_attempts=set(usage.denied_only),
        documents=_split(statements, size_limit) if kept else [],
        changes=_pattern_changes(policies, catalog, granted, kept),
        by_service=dict(sorted(by_service.items())),
        unmapped=usage.unmapped,
    )
