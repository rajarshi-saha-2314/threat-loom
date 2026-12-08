"""Train the unsupervised detector: Isolation Forest on per-identity window features.

Isolation Forest needs no labels: it isolates points with random splits and scores a
window as anomalous if it gets isolated in few splits. It is trained on all training-period
windows (attacks included, as they would be in reality: ~1% contamination) and is useful
precisely when there are no labels, e.g. on day one of a new deployment.

Usage:
    python -m threatloom.ml.train_unsupervised
"""

import argparse
import json
import sys

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from threatloom.logging import configure_logging, get_logger
from threatloom.ml.dataset import DATASET_PATH
from threatloom.ml.evaluate import RECALL_METRIC, evaluate_model, pr_auc
from threatloom.ml.features import FEATURE_COLUMNS
from threatloom.ml.mlflow_utils import start_run
from threatloom.ml.registry import register_and_maybe_promote

log = get_logger(__name__)
MODEL_NAME = "threatloom-isoforest"
# Saved with skops (no pickle). The only non-default type an Isolation Forest needs is the
# tree node storage; we trust it because the model is produced by this pipeline and stored
# in our private registry. See SECURITY.md.
SKOPS_TRUSTED_TYPES = ["sklearn.tree._tree.Tree"]


def fit_isolation_forest(
    train: pd.DataFrame, seed: int = 42, n_estimators: int = 300
) -> IsolationForest:
    model = IsolationForest(
        n_estimators=n_estimators,
        max_samples=min(4096, len(train)),
        random_state=seed,
        n_jobs=-1,
    )
    model.fit(train[FEATURE_COLUMNS].to_numpy(dtype=float))
    return model


def anomaly_scores(model: IsolationForest, df: pd.DataFrame) -> np.ndarray:
    """Higher = more anomalous (sklearn's score_samples is the opposite)."""
    scores: np.ndarray = -model.score_samples(df[FEATURE_COLUMNS].to_numpy(dtype=float))
    return scores


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--n-estimators", type=int, default=300)
    args = parser.parse_args(argv)
    configure_logging("INFO", stream=sys.stderr)

    import mlflow.sklearn

    data = pd.read_parquet(DATASET_PATH)
    train, val, test = (data[data["split"] == s] for s in ("train", "val", "test"))
    with start_run("isolation_forest") as run:
        mlflow.log_params(
            {
                "seed": args.seed,
                "n_estimators": args.n_estimators,
                "max_samples": 4096,
                "features": len(FEATURE_COLUMNS),
                "train_windows": len(train),
                "train_positive_rate": round(float(train["label"].mean()), 5),
            }
        )
        model = fit_isolation_forest(train, args.seed, args.n_estimators)
        s_val, s_test = anomaly_scores(model, val), anomaly_scores(model, test)
        metrics = evaluate_model("isolation_forest", val, test, s_val, s_test)
        mlflow.log_metrics(
            {
                "val_pr_auc": pr_auc(val["label"].to_numpy(), s_val),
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
        mlflow.log_dict({"features": FEATURE_COLUMNS}, "features.json")
        info = mlflow.sklearn.log_model(
            model, name="model", skops_trusted_types=SKOPS_TRUSTED_TYPES
        )
        decision = register_and_maybe_promote(
            info.model_uri, MODEL_NAME, pr_auc(val["label"].to_numpy(), s_val)
        )
        print(json.dumps({"run_id": run.info.run_id, **decision.__dict__}, default=str, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
