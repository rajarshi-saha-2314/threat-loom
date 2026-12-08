"""Score identity-hour windows with both production detectors and decide what to alert on.

Why two models (see EVALUATION.md): XGBoost ranks attack patterns it was trained on almost
perfectly but misses novel ones; Isolation Forest needs no labels and covers novel
behaviour at the cost of more false positives. A window raises an alert when *either*
detector exceeds the threshold chosen for it on the validation period (80% recall).

Severity policy (transparent and deliberately simple):

| condition | severity |
|---|---|
| both detectors fire **and** a high-impact API was called | critical |
| both detectors fire, or XGBoost fires on its own | high |
| only Isolation Forest fires, and 2+ baseline rule points | medium |
| only Isolation Forest fires | low |
"""

from collections.abc import Callable
from dataclasses import dataclass, field

import numpy as np
import pandas as pd

from threatloom.ml.baseline_rules import fired_rules, rule_score
from threatloom.ml.features import FEATURE_COLUMNS

Scorer = Callable[[pd.DataFrame], np.ndarray]
Explainer = Callable[[pd.DataFrame], pd.DataFrame]

ISOFOREST = "threatloom-isoforest"
XGBOOST = "threatloom-xgboost"


@dataclass(frozen=True)
class Detector:
    name: str
    version: str
    threshold: float
    score: Scorer
    # Optional per-window feature contributions (same index as the input, one column per
    # feature, positive = pushed towards "attack").
    explain: Explainer | None = None


@dataclass
class DetectionModels:
    isoforest: Detector
    xgboost: Detector
    top_k_features: int = 3
    versions: dict[str, str] = field(init=False)

    def __post_init__(self) -> None:
        self.versions = {
            self.isoforest.name: self.isoforest.version,
            self.xgboost.name: self.xgboost.version,
        }

    def score(self, features: pd.DataFrame) -> pd.DataFrame:
        """Return `features` plus scores, per-detector alerts, severity and evidence."""
        out = features.copy()
        out["isoforest_score"] = self.isoforest.score(features)
        out["xgboost_score"] = self.xgboost.score(features)
        out["rule_score"] = rule_score(features).to_numpy()
        out["isoforest_alert"] = out["isoforest_score"] >= self.isoforest.threshold
        out["xgboost_alert"] = out["xgboost_score"] >= self.xgboost.threshold
        out["alert"] = out["isoforest_alert"] | out["xgboost_alert"]
        out["rules"] = fired_rules(features)
        out["severity"] = severity(out)
        out["top_features"] = self._top_features(features)
        return out

    def _top_features(self, features: pd.DataFrame) -> pd.Series:
        if self.xgboost.explain is None or features.empty:
            return pd.Series([[] for _ in range(len(features))], index=features.index)
        contrib = self.xgboost.explain(features)
        k = self.top_k_features
        return contrib.apply(
            lambda row: [
                {"feature": f, "contribution": round(float(v), 3)}
                for f, v in row.sort_values(ascending=False).head(k).items()
                if v > 0
            ],
            axis=1,
        )


def severity(scored: pd.DataFrame) -> pd.Series:
    both = scored["isoforest_alert"] & scored["xgboost_alert"]
    iso_only = scored["isoforest_alert"] & ~scored["xgboost_alert"]
    conditions = [
        both & (scored["n_sensitive"] >= 1),
        both | scored["xgboost_alert"],
        iso_only & (scored["rule_score"] >= 2),
        iso_only,
    ]
    values = np.select(conditions, ["critical", "high", "medium", "low"], default="none")
    return pd.Series(values, index=scored.index)


def load_detection_models() -> DetectionModels:
    """Production models from the MLflow registry (requires the MLflow server)."""
    from xgboost import DMatrix

    from threatloom.ml.registry import load_production_model

    iso, xgb = load_production_model(ISOFOREST), load_production_model(XGBOOST)
    iso_model, xgb_model = iso.model, xgb.model

    def iso_score(df: pd.DataFrame) -> np.ndarray:
        scores: np.ndarray = -iso_model.score_samples(df[FEATURE_COLUMNS].to_numpy(dtype=float))
        return scores

    def xgb_score(df: pd.DataFrame) -> np.ndarray:
        proba: np.ndarray = xgb_model.predict_proba(df[FEATURE_COLUMNS].to_numpy(dtype=float))
        return proba[:, 1]

    def xgb_explain(df: pd.DataFrame) -> pd.DataFrame:
        # XGBoost's native SHAP values (last column is the bias term).
        booster = xgb_model.get_booster()
        dm = DMatrix(df[FEATURE_COLUMNS].to_numpy(dtype=float), feature_names=FEATURE_COLUMNS)
        contrib = booster.predict(dm, pred_contribs=True)[:, :-1]
        return pd.DataFrame(contrib, columns=FEATURE_COLUMNS, index=df.index)

    return DetectionModels(
        Detector(iso.name, iso.version, iso.threshold, iso_score),
        Detector(xgb.name, xgb.version, xgb.threshold, xgb_score, xgb_explain),
    )
