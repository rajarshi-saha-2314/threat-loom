"""Build the labelled, time-split feature table used by every model and the evaluation.

Pipeline: events table -> Parquet export -> inject attacks (labels.py) -> per-identity
window features (features.py) -> label -> time-based split.

Usage:
    python -m threatloom.ml.dataset            # uses data/processed/, exports if needed
    python -m threatloom.ml.dataset --refresh  # re-export events from Postgres
"""

import argparse
import asyncio
import json
import sys
from dataclasses import dataclass
from pathlib import Path

import pandas as pd

from threatloom.logging import configure_logging, get_logger
from threatloom.ml.features import (
    EVENT_COLUMNS,
    export_events,
    features_from_events,
    read_events,
)
from threatloom.ml.labels import inject_attacks, label_features

log = get_logger(__name__)

PROCESSED = Path("data/processed")
EVENTS_PATH = PROCESSED / "events.parquet"
DATASET_PATH = PROCESSED / "dataset.parquet"
ATTACKS_PATH = PROCESSED / "injected_attacks.parquet"

DEFAULT_SEED = 42
# ~1 injected attack per 40 days of real activity per identity-hour pool; yields
# roughly 1% positive windows, a realistic "needle in haystack" ratio for a SOC.
DEFAULT_N_ATTACKS = 800
TRAIN_FRAC, VAL_FRAC = 0.70, 0.15


@dataclass(frozen=True)
class SplitBounds:
    val_start: pd.Timestamp
    test_start: pd.Timestamp


def time_split_bounds(windows: pd.Series) -> SplitBounds:
    """Cut points so that train/val/test hold 70/15/15% of windows, strictly by time.

    Splitting by time (not randomly) mimics deployment: models are trained on the past
    and judged on the future, and no future window can leak into training.
    """
    ordered = windows.sort_values(kind="stable").reset_index(drop=True)
    return SplitBounds(
        val_start=ordered.iloc[int(len(ordered) * TRAIN_FRAC)],
        test_start=ordered.iloc[int(len(ordered) * (TRAIN_FRAC + VAL_FRAC))],
    )


def assign_split(features: pd.DataFrame, bounds: SplitBounds) -> pd.Series:
    w = features["window_start"]
    return pd.Series(
        [
            "train" if t < bounds.val_start else "val" if t < bounds.test_start else "test"
            for t in w
        ],
        index=features.index,
        dtype="string",
    )


def build_dataset(
    real_events: pd.DataFrame, n_attacks: int = DEFAULT_N_ATTACKS, seed: int = DEFAULT_SEED
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Return (labelled feature table with `split`, injected attack catalogue)."""
    injection = inject_attacks(real_events, n_attacks=n_attacks, seed=seed)
    combined = pd.concat(
        [real_events[EVENT_COLUMNS], injection.events[EVENT_COLUMNS]], ignore_index=True
    )
    features = features_from_events(combined)
    labelled = label_features(features, injection.windows)
    bounds = time_split_bounds(labelled["window_start"])
    labelled["split"] = assign_split(labelled, bounds)
    return labelled, pd.DataFrame(injection.attacks)


def summarize(dataset: pd.DataFrame) -> dict[str, object]:
    by_split = dataset.groupby("split")["label"].agg(["size", "sum"])
    return {
        "windows": len(dataset),
        "identities": int(dataset["identity_key"].nunique()),
        "positives": int(dataset["label"].sum()),
        "positive_rate": round(float(dataset["label"].mean()), 5),
        "splits": {
            s: {
                "windows": int(r["size"]),
                "positives": int(r["sum"]),
                "from": str(dataset.loc[dataset["split"] == s, "window_start"].min()),
                "to": str(dataset.loc[dataset["split"] == s, "window_start"].max()),
            }
            for s, r in by_split.iterrows()
        },
        "positives_by_scenario": dataset.loc[dataset["label"] == 1, "scenario"]
        .value_counts()
        .to_dict(),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--refresh", action="store_true", help="re-export events from Postgres")
    parser.add_argument("--n-attacks", type=int, default=DEFAULT_N_ATTACKS)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    args = parser.parse_args(argv)
    configure_logging("INFO", stream=sys.stderr)

    if args.refresh or not EVENTS_PATH.exists():
        n = asyncio.run(export_events(EVENTS_PATH))
        log.info("exported events", extra={"rows": n, "path": str(EVENTS_PATH)})
    real = read_events(EVENTS_PATH)
    dataset, attacks = build_dataset(real, n_attacks=args.n_attacks, seed=args.seed)
    dataset.to_parquet(DATASET_PATH, index=False)
    attacks.to_parquet(ATTACKS_PATH, index=False)
    print(json.dumps(summarize(dataset), indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
