"""Evaluation: precision@k, PR-AUC and false positives per day, on the held-out test period.

Why these metrics: a SOC analyst works a ranked queue top-down, so what matters is how
many of the top k alerts are real (precision@k) and how good the whole ranking is under
heavy class imbalance (PR-AUC; ROC-AUC looks flattering when 99% of windows are
negative). FP/day translates a threshold into analyst workload.

The alert threshold is chosen on the *validation* period (score that reaches 80% recall
there) and then applied unchanged to the test period, as it would be in production.

Usage:
    python -m threatloom.ml.evaluate   # scores baseline + registered models, updates EVALUATION.md
"""

import argparse
import json
import re
import sys
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, precision_recall_curve

from threatloom.logging import configure_logging

KS = (10, 50, 100)
TARGET_RECALL = 0.80
RECALL_METRIC = f"test_recall_at_val_recall_{int(TARGET_RECALL * 100)}"
EVALUATION_MD = Path("EVALUATION.md")
MARK_START = "<!-- anomaly-metrics:start -->"
MARK_END = "<!-- anomaly-metrics:end -->"


def precision_at_k(y_true: np.ndarray, scores: np.ndarray, k: int) -> float:
    """Fraction of the k highest-scoring windows that are true attacks."""
    if len(y_true) == 0:
        return float("nan")
    k = min(k, len(y_true))
    top = np.argsort(-scores, kind="stable")[:k]
    return float(np.mean(y_true[top]))


def pr_auc(y_true: np.ndarray, scores: np.ndarray) -> float:
    """Area under the precision-recall curve (average precision)."""
    if y_true.sum() == 0:
        return float("nan")
    return float(average_precision_score(y_true, scores))


def threshold_for_recall(y_true: np.ndarray, scores: np.ndarray, recall: float) -> float:
    """Highest score threshold whose recall is >= `recall` (on the data given)."""
    _, recalls, thresholds = precision_recall_curve(y_true, scores)
    ok = np.where(recalls[:-1] >= recall)[0]
    return float(thresholds[ok[-1]]) if len(ok) else float(thresholds[0])


Scorer = Callable[[pd.DataFrame], np.ndarray]


@dataclass
class Metrics:
    model: str
    precision_at_10: float
    precision_at_50: float
    precision_at_100: float
    pr_auc: float
    recall_at_threshold: float
    fp_per_day: float
    threshold: float
    test_windows: int
    test_positives: int


def evaluate_model(
    name: str, val: pd.DataFrame, test: pd.DataFrame, s_val: np.ndarray, s_test: np.ndarray
) -> Metrics:
    y_val = val["label"].to_numpy()
    y_test = test["label"].to_numpy()
    threshold = threshold_for_recall(y_val, s_val, TARGET_RECALL)
    alerts = s_test >= threshold
    days = max(
        (test["window_start"].max() - test["window_start"].min()).total_seconds() / 86400, 1.0
    )
    return Metrics(
        model=name,
        precision_at_10=precision_at_k(y_test, s_test, 10),
        precision_at_50=precision_at_k(y_test, s_test, 50),
        precision_at_100=precision_at_k(y_test, s_test, 100),
        pr_auc=pr_auc(y_test, s_test),
        recall_at_threshold=float(alerts[y_test == 1].mean()) if y_test.sum() else float("nan"),
        fp_per_day=float((alerts & (y_test == 0)).sum() / days),
        threshold=threshold,
        test_windows=len(test),
        test_positives=int(y_test.sum()),
    )


def recall_by_scenario(test: pd.DataFrame, s_test: np.ndarray, threshold: float) -> pd.Series:
    """Of each scenario's positive test windows, the share that would raise an alert."""
    positives = test.assign(alert=s_test >= threshold)[test["label"].to_numpy() == 1]
    return positives.groupby("scenario")["alert"].mean().sort_index()


def leave_one_scenario_out(
    dataset: pd.DataFrame,
    fit: Callable[[pd.DataFrame, pd.DataFrame], Scorer],
) -> pd.Series:
    """Recall on each attack scenario when the model never saw that scenario labelled.

    For every scenario, its windows are removed from train and validation, a model is fitted
    with `fit(train, val)`, the alert threshold is chosen on that validation data, and recall
    is measured on the held-out scenario's *test* windows. This estimates how a supervised
    detector copes with a novel attack type, which labelled-data metrics hide.
    """
    train = dataset[dataset["split"] == "train"]
    val = dataset[dataset["split"] == "val"]
    test = dataset[dataset["split"] == "test"]
    recalls: dict[str, float] = {}
    for scenario in sorted(set(dataset.loc[dataset["label"] == 1, "scenario"])):
        tr, va = train[train["scenario"] != scenario], val[val["scenario"] != scenario]
        scorer = fit(tr, va)
        threshold = threshold_for_recall(va["label"].to_numpy(), scorer(va), TARGET_RECALL)
        held_out = test[test["scenario"] == scenario]
        recalls[scenario] = float((scorer(held_out) >= threshold).mean())
    return pd.Series(recalls, name="unseen").sort_index()


def compare(
    dataset: pd.DataFrame, scorers: dict[str, Scorer]
) -> tuple[list[Metrics], pd.DataFrame]:
    val = dataset[dataset["split"] == "val"].reset_index(drop=True)
    test = dataset[dataset["split"] == "test"].reset_index(drop=True)
    results, per_scenario = [], {}
    for name, scorer in scorers.items():
        s_val, s_test = scorer(val), scorer(test)
        metrics = evaluate_model(name, val, test, s_val, s_test)
        results.append(metrics)
        per_scenario[name] = recall_by_scenario(test, s_test, metrics.threshold)
    table = pd.DataFrame(per_scenario)
    positives = test[test["label"] == 1]
    table.insert(0, "Test windows", positives.groupby("scenario").size())
    return results, table


def render_markdown(
    results: list[Metrics], per_scenario: pd.DataFrame, summary: dict[str, object]
) -> str:
    lines = [
        f"Test period: {summary['test_from']} to {summary['test_to']} "
        f"({results[0].test_windows:,} identity-hours, "
        f"{results[0].test_positives} injected-attack windows).",
        "Threshold for FP/day and recall chosen on validation at "
        f"{int(TARGET_RECALL * 100)}% recall.",
        "",
        "| Model | P@10 | P@50 | P@100 | PR-AUC | Recall @thr | FP/day @thr |",
        "|---|---|---|---|---|---|---|",
    ]
    for m in results:
        lines.append(
            f"| {m.model} | {m.precision_at_10:.2f} | {m.precision_at_50:.2f} | "
            f"{m.precision_at_100:.2f} | {m.pr_auc:.3f} | {m.recall_at_threshold:.2f} | "
            f"{m.fp_per_day:.2f} |"
        )
    lines += ["", "Recall per scenario at each model's validation threshold:", ""]
    header = "| Scenario | " + " | ".join(per_scenario.columns) + " |"
    lines += [header, "|---" * (len(per_scenario.columns) + 1) + "|"]
    for scenario, row in per_scenario.iterrows():
        cells = [f"{int(v)}" if col == "Test windows" else f"{v:.2f}" for col, v in row.items()]
        lines.append(f"| {scenario} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def write_evaluation_md(block: str, path: Path = EVALUATION_MD) -> None:
    text = path.read_text()
    new = f"{MARK_START}\n{block}\n{MARK_END}"
    if MARK_START in text:
        text = re.sub(
            re.escape(MARK_START) + r".*?" + re.escape(MARK_END), lambda _: new, text, flags=re.S
        )
    else:
        text = text.replace(
            "## Anomaly detection metrics *(Phase 3)*", f"## Anomaly detection metrics\n\n{new}"
        )
    path.write_text(text)


def main(argv: list[str] | None = None) -> int:
    from threatloom.ml.baseline_rules import rule_score
    from threatloom.ml.dataset import DATASET_PATH
    from threatloom.ml.registry import load_production_scorer

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-write", action="store_true", help="do not update EVALUATION.md")
    parser.add_argument(
        "--skip-loso", action="store_true", help="skip the leave-one-scenario-out XGBoost refits"
    )
    args = parser.parse_args(argv)
    configure_logging("WARNING", stream=sys.stderr)

    dataset = pd.read_parquet(DATASET_PATH)
    scorers: dict[str, Scorer] = {"Rule baseline": lambda df: rule_score(df).to_numpy()}
    for label, model_name in [
        ("Isolation Forest", "threatloom-isoforest"),
        ("XGBoost", "threatloom-xgboost"),
    ]:
        scorers[label] = load_production_scorer(model_name)
    results, per_scenario = compare(dataset, scorers)
    if not args.skip_loso:
        from threatloom.ml.train_supervised import attack_probability, fit_xgboost

        def fit(train: pd.DataFrame, val: pd.DataFrame) -> Scorer:
            model = fit_xgboost(train, val)
            return lambda df: attack_probability(model, df)

        per_scenario["XGBoost, scenario unseen"] = leave_one_scenario_out(dataset, fit)
    test = dataset[dataset["split"] == "test"]
    summary = {
        "test_from": test["window_start"].min().date(),
        "test_to": test["window_start"].max().date(),
    }
    block = render_markdown(results, per_scenario, summary)
    if not args.no_write:
        write_evaluation_md(block)
    print(block)
    print(json.dumps([asdict(r) for r in results], indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
