"""Rule-based baseline: what a SOC would write by hand before any ML.

Every model must beat this to justify its existence. Each rule is a transparent,
explainable condition on the window features; the score is a weighted count of rules
fired, with a tiny volume tie-breaker so rankings (precision@k) are deterministic.
"""

from dataclasses import dataclass

import pandas as pd


@dataclass(frozen=True)
class Rule:
    name: str
    weight: float
    description: str


RULES: tuple[Rule, ...] = (
    Rule(
        "sensitive_api", 3.0, "called at least one high-impact API (IAM changes, logging off, ...)"
    ),
    Rule("new_region_burst", 2.0, "used 2+ regions this identity had never used before"),
    Rule("error_spike", 2.0, "50%+ of 10+ calls failed (permission probing)"),
    Rule("enumeration_burst", 1.0, "15+ distinct API actions in one hour"),
    Rule("new_ip_and_agent", 1.0, "new source IP and new user agent at the same time"),
)


def rule_hits(features: pd.DataFrame) -> pd.DataFrame:
    """Boolean frame: one column per rule."""
    return pd.DataFrame(
        {
            "sensitive_api": features["n_sensitive"] >= 1,
            "new_region_burst": features["n_new_regions"] >= 2,
            "error_spike": (features["error_ratio"] >= 0.5) & (features["n_events"] >= 10),
            "enumeration_burst": features["n_distinct_actions"] >= 15,
            "new_ip_and_agent": (features["n_new_ips"] >= 1) & (features["n_new_user_agents"] >= 1),
        },
        index=features.index,
    )


def rule_score(features: pd.DataFrame) -> pd.Series:
    hits = rule_hits(features)
    weights = pd.Series({r.name: r.weight for r in RULES})
    score = hits.astype(float).mul(weights).sum(axis=1)
    # Tie-breaker < smallest rule weight, so it only orders windows with equal rule scores.
    return score + 0.01 * features["log_n_events"] / (1 + features["log_n_events"].max())


def fired_rules(features: pd.DataFrame) -> pd.Series:
    """Human-readable list of fired rules per window (for explanations)."""
    hits = rule_hits(features)
    return hits.apply(lambda row: [name for name, hit in row.items() if hit], axis=1)
