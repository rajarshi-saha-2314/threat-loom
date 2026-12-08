import numpy as np
import pandas as pd

from threatloom.agents.detection.findings import finding_rows, finding_title, short_identity
from threatloom.agents.detection.scoring import DetectionModels, Detector
from threatloom.ml.features import FEATURE_COLUMNS


def features(rows: list[dict[str, float]]) -> pd.DataFrame:
    base = dict.fromkeys(FEATURE_COLUMNS, 0.0) | {"n_events": 1, "log_n_events": 0.69}
    df = pd.DataFrame([base | r for r in rows])
    df.insert(0, "identity_type", "IAMUser")
    df.insert(0, "window_start", pd.Timestamp("2026-11-02 09:00", tz="UTC"))
    df.insert(0, "identity_key", [f"arn:aws:iam::1:user/u{i}" for i in range(len(rows))])
    return df


def models() -> DetectionModels:
    # "XGBoost" = column xgb, "Isolation Forest" = column iso (thresholds 0.5)
    return DetectionModels(
        Detector("iso", "1", 0.5, lambda df: df["n_new_ips"].to_numpy(dtype=float)),
        Detector("xgb", "2", 0.5, lambda df: df["n_new_regions"].to_numpy(dtype=float)),
    )


def test_severity_policy() -> None:
    scored = models().score(
        features(
            [
                {"n_new_ips": 1, "n_new_regions": 1, "n_sensitive": 1},  # both + sensitive
                {"n_new_ips": 1, "n_new_regions": 1},  # both
                {"n_new_regions": 1},  # xgboost only
                {
                    "n_new_ips": 1,
                    "n_new_user_agents": 1,
                    "n_sensitive": 0,
                    "n_events": 20,
                    "error_ratio": 0.9,
                },  # iso only + 2 rule points (error spike)
                {"n_new_ips": 1},  # iso only
                {},  # nothing
            ]
        )
    )
    assert scored["severity"].tolist() == ["critical", "high", "high", "medium", "low", "none"]
    assert scored["alert"].tolist() == [True] * 5 + [False]


def test_finding_rows_only_for_alerts_with_stable_dedup_keys() -> None:
    scored = models().score(features([{"n_new_regions": 1, "n_sensitive": 2}, {}]))
    rows = finding_rows(scored, {"xgb": "2"})
    assert len(rows) == 1
    row = rows[0]
    assert row["dedup_key"] == "anomaly:arn:aws:iam::1:user/u0:2026-11-02T09:00:00+00:00"
    assert row["details"]["detectors"] == ["xgboost"] and row["severity"] == "high"
    assert row["title"] == "High-impact API calls: user/u0"
    assert (row["window_end"] - row["window_start"]).total_seconds() == 3600
    assert isinstance(row["details"]["features"]["n_sensitive"], int | float)


def test_titles_and_short_identity() -> None:
    assert short_identity("arn:aws:iam::123:role/admin") == "role/admin"
    assert short_identity("service:ec2.amazonaws.com") == "service:ec2.amazonaws.com"
    assert finding_title([], "anonymous") == "Unusual behaviour: anonymous"
    assert finding_title(["new_ip_and_agent", "error_spike"], "x").startswith("Permission probing")


def test_top_features_come_from_positive_contributions() -> None:
    def explain(df: pd.DataFrame) -> pd.DataFrame:
        out = pd.DataFrame(0.0, index=df.index, columns=FEATURE_COLUMNS)
        out["n_new_regions"], out["error_ratio"] = 2.0, -1.0
        return out

    m = DetectionModels(
        Detector("iso", "1", 9, lambda df: np.zeros(len(df))),
        Detector("xgb", "1", 9, lambda df: np.zeros(len(df)), explain),
    )
    top = m.score(features([{}]))["top_features"].iloc[0]
    assert top == [{"feature": "n_new_regions", "contribution": 2.0}]
