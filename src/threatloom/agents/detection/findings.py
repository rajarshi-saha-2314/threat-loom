"""Turn scored windows into analyst-facing findings."""

from datetime import timedelta
from typing import Any

import pandas as pd

from threatloom.ml.features import FEATURE_COLUMNS

# Most specific first: the first matching rule names the finding.
_RULE_TITLES = [
    ("sensitive_api", "High-impact API calls"),
    ("new_region_burst", "Activity in regions never used before"),
    ("error_spike", "Permission probing (burst of denied calls)"),
    ("enumeration_burst", "API enumeration burst"),
    ("new_ip_and_agent", "New source IP and client at once"),
]


def short_identity(identity_key: str) -> str:
    """arn:aws:iam::123:user/alice -> user/alice; service:ec2.amazonaws.com unchanged."""
    return identity_key.split(":", 5)[-1] if identity_key.startswith("arn:") else identity_key


def finding_title(rules: list[str], identity_key: str) -> str:
    label = next((title for rule, title in _RULE_TITLES if rule in rules), "Unusual behaviour")
    return f"{label}: {short_identity(identity_key)}"


def window_rows(scored: pd.DataFrame, versions: dict[str, str]) -> list[dict[str, Any]]:
    """Rows for `identity_windows`."""
    now = pd.Timestamp.now(tz="UTC").to_pydatetime()
    rows = []
    for r in scored.itertuples(index=False):
        rows.append(
            {
                "identity_key": r.identity_key,
                "window_start": r.window_start.to_pydatetime(),
                "features": {c: _py(getattr(r, c)) for c in FEATURE_COLUMNS},
                "isoforest_score": float(r.isoforest_score),
                "xgboost_score": float(r.xgboost_score),
                "rule_score": float(r.rule_score),
                "alert": bool(r.alert),
                "model_versions": versions,
                "scored_at": now,
            }
        )
    return rows


def finding_rows(scored: pd.DataFrame, versions: dict[str, str]) -> list[dict[str, Any]]:
    """Rows for `findings`: one per alerting window."""
    rows = []
    for r in scored[scored["alert"]].itertuples(index=False):
        start = r.window_start.to_pydatetime()
        detectors = [
            name
            for name, fired in (
                ("xgboost", r.xgboost_alert),
                ("isolation_forest", r.isoforest_alert),
            )
            if fired
        ]
        rows.append(
            {
                "kind": "anomaly",
                "dedup_key": f"anomaly:{r.identity_key}:{start.isoformat()}",
                "title": finding_title(list(r.rules), r.identity_key),
                "severity": r.severity,
                # Rank inside a severity by the supervised probability, then the IF score.
                "score": round(float(r.xgboost_score) + 0.01 * float(r.isoforest_score), 6),
                "identity_key": r.identity_key,
                "window_start": start,
                "window_end": start + timedelta(hours=1),
                "details": {
                    "detectors": detectors,
                    "scores": {
                        "xgboost": round(float(r.xgboost_score), 4),
                        "isolation_forest": round(float(r.isoforest_score), 4),
                        "rules": round(float(r.rule_score), 2),
                    },
                    "rules": list(r.rules),
                    "top_features": list(r.top_features),
                    "features": {c: _py(getattr(r, c)) for c in FEATURE_COLUMNS},
                    "identity_type": r.identity_type,
                    "model_versions": versions,
                },
                "status": "open",
            }
        )
    return rows


def _py(value: Any) -> Any:
    return value.item() if hasattr(value, "item") else value
