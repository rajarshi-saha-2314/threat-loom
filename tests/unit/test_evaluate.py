from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import numpy as np
import pandas as pd
import pytest

from threatloom.ml.evaluate import (
    MARK_END,
    MARK_START,
    compare,
    evaluate_model,
    leave_one_scenario_out,
    pr_auc,
    precision_at_k,
    recall_by_scenario,
    render_markdown,
    threshold_for_recall,
    write_evaluation_md,
)
from threatloom.ml.registry import should_promote


def test_precision_at_k() -> None:
    y = np.array([1, 0, 1, 0, 0])
    s = np.array([0.9, 0.8, 0.7, 0.1, 0.0])
    assert precision_at_k(y, s, 1) == 1.0
    assert precision_at_k(y, s, 2) == 0.5
    assert precision_at_k(y, s, 3) == pytest.approx(2 / 3)
    assert precision_at_k(y, s, 100) == pytest.approx(2 / 5)  # k capped at n


def test_pr_auc_perfect_and_random() -> None:
    y = np.array([0, 0, 1, 1])
    assert pr_auc(y, np.array([0.1, 0.2, 0.8, 0.9])) == 1.0
    assert np.isnan(pr_auc(np.zeros(3), np.array([0.1, 0.2, 0.3])))


def test_threshold_for_recall() -> None:
    y = np.array([1, 1, 1, 1, 0, 0])
    s = np.array([0.9, 0.8, 0.7, 0.2, 0.5, 0.1])
    t = threshold_for_recall(y, s, 0.75)
    assert (s[y == 1] >= t).mean() >= 0.75
    assert t == pytest.approx(0.7)


def _split(n: int, positives: list[int], start: datetime) -> pd.DataFrame:
    label = np.zeros(n, dtype=int)
    label[positives] = 1
    return pd.DataFrame(
        {
            "window_start": [start + timedelta(hours=i) for i in range(n)],
            "label": label,
            "scenario": ["recon_burst" if v else "none" for v in label],
        }
    )


def test_evaluate_model_uses_validation_threshold_on_test() -> None:
    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    val, test = _split(48, [3, 10], t0), _split(48, [5, 20], t0 + timedelta(days=2))
    s_val = np.where(val["label"] == 1, 0.9, 0.1)
    s_test = np.where(test["label"] == 1, 0.95, 0.05)
    s_test[0] = 0.92  # one false positive above threshold
    m = evaluate_model("m", val, test, s_val, s_test)
    assert m.threshold == pytest.approx(0.9)
    assert m.recall_at_threshold == 1.0
    assert m.fp_per_day == pytest.approx(1 / (47 / 24))
    assert m.precision_at_10 == pytest.approx(2 / 10)


def test_compare_and_render() -> None:
    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    data = pd.concat(
        [
            _split(24, [2], t0).assign(split="val"),
            _split(24, [4], t0 + timedelta(days=1)).assign(split="test"),
        ],
        ignore_index=True,
    )
    results, per_scenario = compare(data, {"oracle": lambda df: df["label"].to_numpy(dtype=float)})
    assert results[0].pr_auc == 1.0
    assert per_scenario.loc["recon_burst", "oracle"] == 1.0
    md = render_markdown(results, per_scenario, {"test_from": "a", "test_to": "b"})
    assert "| oracle | 0.10 |" in md
    assert "| recon_burst | 1 | 1.00 |" in md


def test_recall_by_scenario_uses_threshold() -> None:
    test = pd.DataFrame({"label": [1, 1, 1, 0], "scenario": ["a", "a", "b", "none"]})
    recall = recall_by_scenario(test, np.array([0.9, 0.1, 0.8, 0.95]), threshold=0.5)
    assert recall.to_dict() == {"a": 0.5, "b": 1.0}


def test_leave_one_scenario_out_hides_the_scenario_from_fit() -> None:
    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    rows = []
    for split, offset in (("train", 0), ("val", 100), ("test", 200)):
        for i in range(30):
            scenario = "a" if i % 10 == 0 else "b" if i % 10 == 5 else "none"
            rows.append(
                {
                    "window_start": t0 + timedelta(hours=offset + i),
                    "split": split,
                    "label": int(scenario != "none"),
                    "scenario": scenario,
                    "x": {"a": 1.0, "b": 2.0, "none": 0.0}[scenario],
                }
            )
    data = pd.DataFrame(rows)
    seen: list[set[str]] = []

    def fit(train: pd.DataFrame, val: pd.DataFrame) -> Callable[[pd.DataFrame], np.ndarray]:
        seen.append(set(train["scenario"]) | set(val["scenario"]))
        known = set(train.loc[train["label"] == 1, "x"])  # "memorises" the attacks it saw
        return lambda df: df["x"].isin(known).to_numpy(dtype=float)

    recall = leave_one_scenario_out(data, fit)
    assert seen == [{"b", "none"}, {"a", "none"}]
    assert recall.to_dict() == {"a": 0.0, "b": 0.0}  # a memorising model misses novel attacks


def test_write_evaluation_md_replaces_block(tmp_path: pytest.TempPathFactory) -> None:
    path = tmp_path / "EVAL.md"  # type: ignore[operator]
    path.write_text("# E\n\n## Anomaly detection metrics *(Phase 3)*\n\nrest\n")
    write_evaluation_md("first", path)
    write_evaluation_md("second", path)
    text = path.read_text()
    assert text.count(MARK_START) == 1 and text.count(MARK_END) == 1
    assert "second" in text and "first" not in text and "rest" in text


@pytest.mark.parametrize(
    ("new", "current", "expected"),
    [
        (0.5, None, True),
        (0.5, float("nan"), True),
        (0.6, 0.5, True),
        (0.5, 0.5, False),
        (0.4, 0.5, False),
    ],
)
def test_should_promote(new: float, current: float | None, expected: bool) -> None:
    assert should_promote(new, current) is expected
