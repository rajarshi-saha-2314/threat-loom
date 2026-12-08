"""Transparent risk score for a vulnerability (0-100) and a priority band.

    risk = 40 x CVSS/10            how bad if exploited      (missing CVSS -> 5.0, flagged)
         + 25 x EPSS percentile    how likely to be exploited soon, relative to all CVEs
         + 20 x KEV                known exploited in the wild (CISA)
         + 15 x reachability       imported 1.0 | unknown 0.5 | test_only 0.3 | not_imported 0

Priority: P1 if risk >= 70, or if it is in KEV and reachable (imported or unknown);
P2 if risk >= 50; P3 if risk >= 30; else P4.

Why these weights: severity alone (CVSS) is what overwhelms teams today, so it gets less than
half the score; exploitation evidence (EPSS + KEV = 45) decides most of the ranking, and
reachability separates code the app really runs from packages it merely installs. KEV is a
fact rather than a prediction, hence the override into P1. All inputs and each term's
contribution are stored with the result so any rank can be explained.
"""

from dataclasses import dataclass
from typing import Any

from threatloom.agents.exposure.enrichment import EnrichedVuln
from threatloom.agents.exposure.reachability import Reachability

WEIGHTS = {"cvss": 40.0, "epss": 25.0, "kev": 20.0, "reachability": 15.0}
REACH_FACTOR = {"imported": 1.0, "unknown": 0.5, "test_only": 0.3, "not_imported": 0.0}
DEFAULT_CVSS = 5.0
SEVERITY_FOR_PRIORITY = {"P1": "critical", "P2": "high", "P3": "medium", "P4": "low"}


@dataclass(frozen=True)
class RiskAssessment:
    score: float
    priority: str
    factors: dict[str, Any]


def assess(v: EnrichedVuln, reach: Reachability) -> RiskAssessment:
    cvss = v.cvss_score if v.cvss_score is not None else DEFAULT_CVSS
    epss_pct = v.epss_percentile or 0.0
    reach_factor = REACH_FACTOR[reach.status]
    contributions = {
        "cvss": WEIGHTS["cvss"] * cvss / 10,
        "epss": WEIGHTS["epss"] * epss_pct,
        "kev": WEIGHTS["kev"] * float(v.kev),
        "reachability": WEIGHTS["reachability"] * reach_factor,
    }
    score = round(sum(contributions.values()), 2)
    kev_reachable = v.kev and reach.status in {"imported", "unknown"}
    if score >= 70 or kev_reachable:
        priority = "P1"
    elif score >= 50:
        priority = "P2"
    elif score >= 30:
        priority = "P3"
    else:
        priority = "P4"
    factors = {
        "inputs": {
            "cvss": v.cvss_score,
            "cvss_missing": v.cvss_score is None,
            "epss": v.epss,
            "epss_percentile": v.epss_percentile,
            "kev": v.kev,
            "reachability": reach.status,
        },
        "contributions": {k: round(c, 2) for k, c in contributions.items()},
        "kev_override": kev_reachable and score < 70,
    }
    return RiskAssessment(score, priority, factors)


def rank_key(item: tuple[EnrichedVuln, RiskAssessment]) -> tuple[float, float, float, str]:
    """Sort key: risk desc, then EPSS desc, then CVSS desc, then id (stable, deterministic)."""
    v, r = item
    return (-r.score, -(v.epss or 0.0), -(v.cvss_score or 0.0), v.vuln.canonical_id)
