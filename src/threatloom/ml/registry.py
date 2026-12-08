"""MLflow model registry: register every trained model, promote only if it is better.

Promotion uses the registry alias `production` (MLflow's replacement for the deprecated
"Production" stage). A new version takes the alias only if its *validation* PR-AUC beats
the current production version's; the test period is never used to pick models.
The API and jobs load `models:/<name>@production`.
"""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import numpy as np
import pandas as pd

from threatloom.logging import get_logger

log = get_logger(__name__)

PRODUCTION_ALIAS = "production"
PROMOTION_METRIC = "val_pr_auc"


@dataclass(frozen=True)
class PromotionDecision:
    model_name: str
    version: str
    promoted: bool
    new_metric: float
    current_metric: float | None
    reason: str


def should_promote(new_metric: float, current_metric: float | None, min_gain: float = 0.0) -> bool:
    """Promote if there is no production model yet, or the new one is strictly better."""
    if current_metric is None or np.isnan(current_metric):
        return True
    return new_metric > current_metric + min_gain


def register_and_maybe_promote(
    model_uri: str, model_name: str, new_metric: float
) -> PromotionDecision:
    import mlflow
    from mlflow import MlflowClient
    from mlflow.exceptions import MlflowException

    client = MlflowClient()
    version = mlflow.register_model(model_uri, model_name).version
    current_metric: float | None = None
    try:
        current = client.get_model_version_by_alias(model_name, PRODUCTION_ALIAS)
        if current.run_id is not None:
            current_metric = client.get_run(current.run_id).data.metrics.get(PROMOTION_METRIC)
    except MlflowException:
        current = None  # no production version yet

    promoted = should_promote(new_metric, current_metric)
    if promoted:
        client.set_registered_model_alias(model_name, PRODUCTION_ALIAS, version)
        reason = "first model" if current is None else f"{new_metric:.4f} > {current_metric:.4f}"
    else:
        reason = f"{new_metric:.4f} <= production {current_metric:.4f}"
    client.set_model_version_tag(model_name, version, "promotion", reason)
    decision = PromotionDecision(
        model_name, str(version), promoted, new_metric, current_metric, reason
    )
    log.info("registry decision", extra=decision.__dict__)
    return decision


def production_uri(model_name: str) -> str:
    return f"models:/{model_name}@{PRODUCTION_ALIAS}"


def load_production_scorer(model_name: str) -> Callable[[pd.DataFrame], np.ndarray]:
    """Return a function features -> anomaly score (higher = more suspicious)."""
    import mlflow.sklearn
    import mlflow.xgboost

    from threatloom.ml.features import FEATURE_COLUMNS
    from threatloom.ml.mlflow_utils import configure_mlflow

    configure_mlflow()
    uri = production_uri(model_name)
    if "isoforest" in model_name:
        iso = mlflow.sklearn.load_model(uri)
        return lambda df: -iso.score_samples(df[FEATURE_COLUMNS].to_numpy(dtype=float))
    xgb = mlflow.xgboost.load_model(uri)
    return lambda df: xgb.predict_proba(df[FEATURE_COLUMNS].to_numpy(dtype=float))[:, 1]


@dataclass(frozen=True)
class ProductionModel:
    """A production model with what serving needs: its version and alert threshold."""

    name: str
    version: str
    threshold: float
    model: Any  # IsolationForest or XGBClassifier


def load_production_model(model_name: str) -> ProductionModel:
    """Load `models:/<name>@production` plus the validation threshold logged by its run."""
    import mlflow
    import mlflow.sklearn
    import mlflow.xgboost
    from mlflow import MlflowClient

    from threatloom.ml.mlflow_utils import configure_mlflow

    configure_mlflow()
    client = MlflowClient()
    mv = client.get_model_version_by_alias(model_name, PRODUCTION_ALIAS)
    if mv.run_id is None:
        raise RuntimeError(f"{model_name} v{mv.version} has no training run")
    threshold = client.get_run(mv.run_id).data.metrics.get("val_threshold")
    if threshold is None:
        raise RuntimeError(f"{model_name} v{mv.version} has no val_threshold metric; retrain it")
    uri = f"models:/{model_name}/{mv.version}"  # pin the version we read the threshold for
    flavor = mlflow.sklearn if "isoforest" in model_name else mlflow.xgboost
    return ProductionModel(model_name, str(mv.version), float(threshold), flavor.load_model(uri))
