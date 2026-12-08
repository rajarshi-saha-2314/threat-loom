"""Train the supervised detector: XGBoost on labelled per-identity window features.

Gradient-boosted trees suit this tabular, imbalanced problem: they handle unscaled and
skewed counts, capture interactions (e.g. "new region AND sensitive API"), and expose
feature importances for explanations. Class imbalance (~1% positives) is handled with
`scale_pos_weight`; early stopping on the validation period's PR-AUC prevents overfitting.

Usage:
    python -m threatloom.ml.train_supervised
"""

import argparse
import json
import sys

import numpy as np
import pandas as pd
from xgboost import XGBClassifier

from threatloom.logging import configure_logging, get_logger
from threatloom.ml.dataset import DATASET_PATH
from threatloom.ml.evaluate import RECALL_METRIC, evaluate_model, pr_auc
from threatloom.ml.features import FEATURE_COLUMNS
from threatloom.ml.mlflow_utils import start_run
from threatloom.ml.registry import register_and_maybe_promote

log = get_logger(__name__)
MODEL_NAME = "threatloom-xgboost"

PARAMS = {
    "n_estimators": 600,
    "max_depth": 4,
    "learning_rate": 0.05,
    "subsample": 0.8,
    "colsample_bytree": 0.8,
    "min_child_weight": 2,
    "eval_metric": "aucpr",
    "early_stopping_rounds": 50,
    "tree_method": "hist",
    # One thread: the data is small (~40k rows) and with all 8 cores XGBoost spent most of
    # its time in thread contention (measured 60x slower on WSL2).
    "n_jobs": 1,
}


def fit_xgboost(train: pd.DataFrame, val: pd.DataFrame, seed: int = 42) -> XGBClassifier:
    y = train["label"].to_numpy()
    pos = max(int(y.sum()), 1)
    model = XGBClassifier(**PARAMS, scale_pos_weight=(len(y) - pos) / pos, random_state=seed)
    model.fit(
        train[FEATURE_COLUMNS].to_numpy(dtype=float),
        y,
        eval_set=[(val[FEATURE_COLUMNS].to_numpy(dtype=float), val["label"].to_numpy())],
        verbose=False,
    )
    return model


def attack_probability(model: XGBClassifier, df: pd.DataFrame) -> np.ndarray:
    return model.predict_proba(df[FEATURE_COLUMNS].to_numpy(dtype=float))[:, 1]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args(argv)
    configure_logging("INFO", stream=sys.stderr)

    import mlflow
    import mlflow.xgboost

    data = pd.read_parquet(DATASET_PATH)
    train, val, test = (data[data["split"] == s] for s in ("train", "val", "test"))
    with start_run("xgboost") as run:
        mlflow.log_params(
            {
                **PARAMS,
                "seed": args.seed,
                "features": len(FEATURE_COLUMNS),
                "train_windows": len(train),
                "train_positives": int(train["label"].sum()),
            }
        )
        model = fit_xgboost(train, val, args.seed)
        s_val, s_test = attack_probability(model, val), attack_probability(model, test)
        metrics = evaluate_model("xgboost", val, test, s_val, s_test)
        val_pr_auc = pr_auc(val["label"].to_numpy(), s_val)
        mlflow.log_metrics(
            {
                "best_iteration": float(model.best_iteration),
                "val_pr_auc": val_pr_auc,
                "test_pr_auc": metrics.pr_auc,
                "test_precision_at_10": metrics.precision_at_10,
                "test_precision_at_50": metrics.precision_at_50,
                "test_precision_at_100": metrics.precision_at_100,
                "test_fp_per_day": metrics.fp_per_day,
                # Alert threshold (80% recall on validation), used unchanged when serving.
                "val_threshold": metrics.threshold,
                RECALL_METRIC: metrics.recall_at_threshold,
            }
        )
        importance = dict(
            zip(FEATURE_COLUMNS, model.feature_importances_.round(4).tolist(), strict=True)
        )
        mlflow.log_dict(
            {"features": FEATURE_COLUMNS, "importance_gain": importance}, "features.json"
        )
        info = mlflow.xgboost.log_model(model, name="model")
        decision = register_and_maybe_promote(info.model_uri, MODEL_NAME, val_pr_auc)
        print(
            json.dumps(
                {
                    "run_id": run.info.run_id,
                    **decision.__dict__,
                    "top_features": sorted(importance.items(), key=lambda kv: -kv[1])[:6],
                },
                default=str,
                indent=2,
            )
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
