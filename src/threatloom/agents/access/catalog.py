"""Every IAM action AWS knows about, used to expand wildcards (`s3:Get*`, `ec2:*`, `*`).

The snapshot in `data/iam_actions.json.gz` comes from the service map behind AWS's own policy
generator; refresh it with `scripts/update_iam_catalog.py`. Matching is case-insensitive,
like IAM itself, and results use AWS's canonical spelling (`s3:GetObject`).
"""

import gzip
import json
import re
from functools import cache, lru_cache
from importlib.resources import files
from typing import Any

CATALOG_FILE = "iam_actions.json.gz"


@lru_cache(maxsize=4096)
def pattern_regex(pattern: str) -> re.Pattern[str]:
    """IAM wildcard pattern -> regex: `*` any run of characters, `?` exactly one."""
    body = re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".")
    return re.compile(body, re.IGNORECASE)


def action_matches(pattern: str, action: str) -> bool:
    return pattern_regex(pattern).fullmatch(action) is not None


class ActionCatalog:
    def __init__(self, actions: dict[str, list[str]], fetched: str = "unknown") -> None:
        self.fetched = fetched
        self.by_prefix: dict[str, tuple[str, ...]] = {
            prefix.lower(): tuple(f"{prefix}:{name}" for name in names)
            for prefix, names in actions.items()
        }
        self._canonical = {a.lower(): a for names in self.by_prefix.values() for a in names}
        self.all: frozenset[str] = frozenset(self._canonical.values())

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> "ActionCatalog":
        return cls(data["actions"], data.get("fetched", "unknown"))

    def __len__(self) -> int:
        return len(self.all)

    def __contains__(self, action: object) -> bool:
        return isinstance(action, str) and action.lower() in self._canonical

    def has_prefix(self, prefix: str) -> bool:
        return prefix.lower() in self.by_prefix

    def canonical(self, action: str) -> str | None:
        return self._canonical.get(action.lower())

    def expand(self, pattern: str) -> frozenset[str]:
        """All known actions matched by one pattern (`*` = everything)."""
        if pattern == "*":
            return self.all
        prefix, sep, name = pattern.partition(":")
        if not sep:
            return frozenset()
        regex = pattern_regex(pattern)
        if "*" in prefix or "?" in prefix:
            candidates: tuple[str, ...] = tuple(self.all)
        else:
            candidates = self.by_prefix.get(prefix.lower(), ())
        if "*" not in name and "?" not in name and "*" not in prefix and "?" not in prefix:
            exact = self.canonical(pattern)
            return frozenset({exact}) if exact else frozenset()
        return frozenset(a for a in candidates if regex.fullmatch(a))


@cache
def load_catalog() -> ActionCatalog:
    raw = files("threatloom.agents.access").joinpath("data", CATALOG_FILE).read_bytes()
    return ActionCatalog.from_json(json.loads(gzip.decompress(raw)))
