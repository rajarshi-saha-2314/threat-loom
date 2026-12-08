from datetime import UTC, datetime, timedelta

import pandas as pd
import pytest

from threatloom.ml.baseline_rules import RULES, fired_rules, rule_score
from threatloom.ml.dataset import assign_split, build_dataset, time_split_bounds
from threatloom.ml.features import (
    EVENT_COLUMNS,
    FEATURE_COLUMNS,
    action_name,
    features_from_events,
)
from threatloom.ml.labels import SCENARIOS, inject_attacks, label_features

T0 = datetime(2026, 11, 2, 9, 0, tzinfo=UTC)  # a Monday
ALICE = "arn:aws:iam::123456789012:user/alice"
BOB = "arn:aws:iam::123456789012:user/bob"


def ev(
    minutes: float,
    action: str,
    identity: str = ALICE,
    region: str = "us-east-1",
    ip: str = "198.51.100.10",
    ua: str = "aws-cli/2",
    error: str | None = None,
    read_only: bool | None = True,
) -> dict[str, object]:
    service, name = action.split(":")
    return {
        "event_time": T0 + timedelta(minutes=minutes),
        "identity_key": identity,
        "identity_type": "IAMUser",
        "event_source": f"{service}.amazonaws.com",
        "event_name": name,
        "aws_region": region,
        "source_ip": ip,
        "user_agent": ua,
        "error_code": error,
        "read_only": read_only,
    }


def frame(rows: list[dict[str, object]]) -> pd.DataFrame:
    return pd.DataFrame(rows, columns=EVENT_COLUMNS)


@pytest.mark.parametrize(
    ("source", "name", "expected"),
    [
        ("iam.amazonaws.com", "CreateUser", "iam:CreateUser"),
        ("lambda.amazonaws.com", "CreateFunction20150331", "lambda:CreateFunction"),
        ("lambda.amazonaws.com", "UpdateFunctionCode20150331v2", "lambda:UpdateFunctionCode"),
        ("s3.amazonaws.com", "ListBuckets", "s3:ListBuckets"),
    ],
)
def test_action_name(source: str, name: str, expected: str) -> None:
    assert action_name(source, name) == expected


def test_window_aggregates() -> None:
    rows = [
        ev(0, "s3:ListBuckets"),
        ev(5, "iam:ListUsers", error="AccessDenied"),
        ev(10, "iam:CreateUser", read_only=False),
        ev(20, "ec2:DescribeInstances", region="eu-west-1", ip="203.0.113.5"),
        ev(70, "s3:ListBuckets"),  # next hour
    ]
    feats = features_from_events(frame(rows))
    assert list(feats.columns[3:]) == FEATURE_COLUMNS
    first, second = feats.iloc[0], feats.iloc[1]
    assert first["window_start"] == pd.Timestamp(T0)
    assert first["n_events"] == 4
    assert first["n_distinct_actions"] == 4
    assert first["n_distinct_services"] == 3
    assert first["n_distinct_regions"] == 2
    assert first["n_distinct_ips"] == 2
    assert first["error_ratio"] == pytest.approx(0.25)
    assert first["n_access_denied"] == 1
    assert first["write_ratio"] == pytest.approx(0.25)
    assert first["n_sensitive"] == 1
    assert first["n_distinct_sensitive"] == 1
    assert first["off_hours_ratio"] == 0.0  # Monday 09:00-09:20 UTC
    assert second["n_events"] == 1
    assert second["identity_prior_windows"] == 1


def test_first_seen_features_only_look_backwards() -> None:
    rows = [
        ev(0, "s3:ListBuckets"),
        ev(60, "s3:ListBuckets"),  # hour 2: nothing new
        ev(120, "iam:ListUsers", region="ap-south-1", ip="203.0.113.9", ua="boto3"),  # hour 3: new
        ev(180, "s3:ListBuckets", region="ap-south-1"),  # hour 4: seen before
    ]
    feats = features_from_events(frame(rows)).set_index("window_start")
    cols = ["n_first_seen_actions", "n_new_regions", "n_new_ips", "n_new_user_agents"]
    assert feats[cols].values.tolist() == [[1, 1, 1, 1], [0, 0, 0, 0], [1, 1, 1, 1], [0, 0, 0, 0]]


def test_first_seen_is_per_identity() -> None:
    rows = [ev(0, "s3:ListBuckets"), ev(60, "s3:ListBuckets", identity=BOB)]
    feats = features_from_events(frame(rows))
    assert feats["n_first_seen_actions"].tolist() == [1, 1]  # new for bob even though alice used it
    assert feats["identity_prior_windows"].tolist() == [0, 0]


def test_off_hours_and_weekend() -> None:
    sat = (datetime(2026, 11, 7, 12, 0, tzinfo=UTC) - T0).total_seconds() / 60
    rows = [ev(14 * 60, "s3:ListBuckets"), ev(sat, "s3:ListBuckets")]  # 23:00 Mon, Sat noon
    assert features_from_events(frame(rows))["off_hours_ratio"].tolist() == [1.0, 1.0]


def _background(days: int = 20) -> pd.DataFrame:
    rows = []
    for d in range(days):
        for h in (9, 10, 14):
            for who in (ALICE, BOB):
                rows.append(ev(d * 1440 + h * 60 + 5, "s3:ListBuckets", identity=who))
                rows.append(ev(d * 1440 + h * 60 + 9, "ec2:DescribeInstances", identity=who))
    return frame(rows)


def test_injection_is_deterministic_and_labels_hit_victim_windows() -> None:
    real = _background()
    a = inject_attacks(real, n_attacks=30, seed=7)
    b = inject_attacks(real, n_attacks=30, seed=7)
    pd.testing.assert_frame_equal(a.events, b.events)
    assert {s.name for s in SCENARIOS} >= set(a.windows["scenario"])
    assert len(a.attacks) == 30
    # Every injected event's window is labelled, and victims are real identities
    # (except backdoor users created by the persistence scenario).
    ev_windows = set(
        zip(a.events["identity_key"], a.events["event_time"].dt.floor("1h"), strict=True)
    )
    lab_windows = set(zip(a.windows["identity_key"], a.windows["window_start"], strict=True))
    assert ev_windows == lab_windows
    victims = {x["identity_key"] for x in a.attacks}
    assert victims <= {ALICE, BOB}


def test_label_features_marks_only_injected_windows() -> None:
    real = _background()
    inj = inject_attacks(real, n_attacks=10, seed=1)
    combined = pd.concat([real, inj.events[EVENT_COLUMNS]], ignore_index=True)
    labelled = label_features(features_from_events(combined), inj.windows)
    assert labelled["label"].sum() == len(inj.windows)
    assert set(labelled.loc[labelled["label"] == 0, "scenario"]) == {"none"}


def test_time_split_has_no_overlap() -> None:
    dataset, attacks = build_dataset(_background(days=40), n_attacks=40, seed=3)
    bounds = time_split_bounds(dataset["window_start"])
    dataset["split2"] = assign_split(dataset, bounds)
    tr = dataset[dataset["split"] == "train"]["window_start"]
    va = dataset[dataset["split"] == "val"]["window_start"]
    te = dataset[dataset["split"] == "test"]["window_start"]
    assert tr.max() < va.min() and va.max() < te.min()
    assert len(attacks) == 40
    assert (dataset["split"] == dataset["split2"]).all()


def test_rule_baseline_scores_and_explains() -> None:
    rows = [
        ev(0, "s3:ListBuckets"),
        ev(60, "iam:CreateUser", read_only=False),
        *[ev(120 + i, "iam:ListUsers", error="AccessDenied") for i in range(12)],
    ]
    feats = features_from_events(frame(rows))
    scores = rule_score(feats)
    assert scores.iloc[1] > scores.iloc[0]  # sensitive API beats a quiet hour
    assert "sensitive_api" in fired_rules(feats).iloc[1]
    assert "error_spike" in fired_rules(feats).iloc[2]
    assert set(fired_rules(feats).explode().dropna()) <= {r.name for r in RULES}
