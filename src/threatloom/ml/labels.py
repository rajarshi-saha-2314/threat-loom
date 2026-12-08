"""Ground-truth labels by attack injection.

Why injection: the flaws.cloud logs have no labels. They are anonymised (IPs, account IDs
and keys replaced), so known-attacker lists cannot be matched, and most of their traffic is
CTF players probing the account, so "real" is not the same as "benign". Instead we inject
realistic attack sequences, modelled on documented AWS attack techniques (MITRE ATT&CK
cloud matrix, Stratus Red Team), into the real background traffic, at random identities and
times. We know exactly which identity-hours contain an attack (label 1). Every other
identity-hour is label 0: "not one of our injected attacks", which still includes real
CTF probing. That makes the task harder, not easier, and the metrics conservative for
precision.

Design rules that keep the evaluation honest:

* Most attacks ride on a *compromised existing identity* in an hour where it is really
  active, so attack events are mixed with that identity's normal events.
* Attackers vary in volume (loud recon bursts vs. a handful of low-and-slow calls), error
  rate, regions and user agents. The stealthy scenario reuses the victim's own user agent
  and home region.
* Generation is seeded and split-independent: positives are spread uniformly over the
  whole timeline, so the time-based split decides which attacks are train/val/test.
* The same scenarios are replayed against a sandbox AWS account by
  `scripts/demo_attack.py`, so the live demo produces the same kinds of patterns.
"""

import ipaddress
from dataclasses import dataclass, field
from datetime import timedelta

import numpy as np
import pandas as pd

from threatloom.ml.features import EVENT_COLUMNS, KEYS, WINDOW

AWS_REGIONS = [
    "us-east-1", "us-east-2", "us-west-1", "us-west-2", "ca-central-1", "sa-east-1",
    "eu-west-1", "eu-west-2", "eu-west-3", "eu-central-1", "eu-north-1",
    "ap-south-1", "ap-southeast-1", "ap-southeast-2", "ap-northeast-1", "ap-northeast-2",
]  # fmt: skip

ATTACKER_USER_AGENTS = [
    "aws-cli/1.16.312 Python/2.7.16 Linux/4.14.133 botocore/1.13.48",
    "Boto3/1.9.201 Python/3.7.3 Linux/5.0.0-kali3-amd64 Botocore/1.12.201",
    "Boto3/1.17.1 Python/3.9.1 Linux/5.10.0 Botocore/1.20.1 Pacu",
    "aws-sdk-go/1.25.36 (go1.13.4; linux; amd64)",
    "S3 Browser 9.5.5 https://s3browser.com",
]

DISCOVERY_ACTIONS = [
    "sts:GetCallerIdentity", "iam:ListUsers", "iam:ListRoles", "iam:ListPolicies",
    "iam:GetAccountAuthorizationDetails", "iam:ListAttachedUserPolicies", "iam:ListGroups",
    "iam:GetUser", "s3:ListBuckets", "ec2:DescribeInstances", "ec2:DescribeRegions",
    "ec2:DescribeSecurityGroups", "lambda:ListFunctions", "rds:DescribeDBInstances",
    "cloudtrail:DescribeTrails", "guardduty:ListDetectors", "secretsmanager:ListSecrets",
    "ssm:DescribeParameters", "kms:ListKeys", "sns:ListTopics",
]  # fmt: skip

READ_PREFIXES = ("List", "Get", "Describe", "Head")


@dataclass(frozen=True)
class Step:
    """One phase of an attack: `count` calls drawn from `actions`."""

    actions: tuple[str, ...]
    count: tuple[int, int]  # inclusive range
    error_rate: tuple[float, float] = (0.0, 0.2)
    regions: str = "home"  # home | many | new


@dataclass(frozen=True)
class Scenario:
    name: str
    techniques: tuple[str, ...]
    steps: tuple[Step, ...]
    duration_minutes: tuple[int, int]
    stealthy: bool = False
    creates_backdoor_user: bool = False
    weight: float = 1.0


SCENARIOS: tuple[Scenario, ...] = (
    Scenario(
        "recon_burst", ("T1087.004", "T1580", "T1526"),
        (Step(tuple(DISCOVERY_ACTIONS), (25, 120), (0.3, 0.8), "many"),),
        (5, 40), weight=0.25,
    ),
    Scenario(
        "privilege_escalation", ("T1098.003", "T1098.001"),
        (
            Step(tuple(DISCOVERY_ACTIONS[:8]), (4, 15), (0.1, 0.5)),
            Step(("iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:AttachUserPolicy",
                  "iam:PutUserPolicy", "iam:AddUserToGroup"), (1, 4), (0.0, 0.5)),
            Step(("iam:CreateAccessKey",), (1, 2), (0.0, 0.3)),
        ),
        (3, 30), weight=0.15,
    ),
    Scenario(
        "persistence_backdoor_user", ("T1136.003", "T1098.001"),
        (
            Step(("sts:GetCallerIdentity", "iam:ListUsers", "iam:GetUser"), (2, 8), (0.0, 0.3)),
            Step(("iam:CreateUser", "iam:CreateLoginProfile", "iam:CreateAccessKey",
                  "iam:AttachUserPolicy"), (3, 6), (0.0, 0.2)),
        ),
        (2, 20), creates_backdoor_user=True, weight=0.15,
    ),
    Scenario(
        "defense_evasion", ("T1562.008", "T1562.001"),
        (
            Step(("cloudtrail:DescribeTrails", "guardduty:ListDetectors",
                  "config:DescribeConfigurationRecorders"), (1, 5), (0.0, 0.3)),
            Step(("cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:UpdateTrail",
                  "guardduty:DeleteDetector", "config:StopConfigurationRecorder"),
                 (1, 3), (0.0, 0.5)),
        ),
        (1, 15), weight=0.10,
    ),
    Scenario(
        "cryptomining", ("T1496", "T1098.004"),
        (
            Step(("ec2:DescribeRegions", "ec2:DescribeImages", "ec2:DescribeInstanceTypes"),
                 (2, 6)),
            Step(("ec2:RunInstances", "ec2:CreateKeyPair", "ec2:AuthorizeSecurityGroupIngress",
                  "ec2:CreateSecurityGroup"), (4, 24), (0.1, 0.6), "new"),
        ),
        (5, 45), weight=0.15,
    ),
    Scenario(
        "s3_exfiltration", ("T1530", "T1537"),
        (
            Step(("s3:ListBuckets", "s3:GetBucketAcl", "s3:GetBucketPolicy",
                  "s3:GetBucketLocation"),
                 (3, 12), (0.0, 0.4)),
            Step(("s3:PutBucketPolicy", "s3:PutBucketAcl", "s3:DeleteBucketPolicy"),
                 (1, 2), (0.0, 0.5)),
        ),
        (2, 25), weight=0.10,
    ),
    Scenario(
        "credential_access_low_and_slow", ("T1552", "T1555.006"),
        (
            Step(("sts:GetCallerIdentity", "ssm:DescribeParameters", "secretsmanager:ListSecrets"),
                 (1, 3), (0.0, 0.2)),
            Step(("secretsmanager:GetSecretValue", "ssm:GetParameters"), (1, 2), (0.0, 0.3)),
        ),
        (20, 59), stealthy=True, weight=0.10,
    ),
)  # fmt: skip


@dataclass
class InjectionResult:
    events: pd.DataFrame  # injected events, EVENT_COLUMNS + attack_id
    windows: pd.DataFrame  # one row per positive (identity_key, window_start): attack_id, scenario
    attacks: list[dict[str, object]] = field(default_factory=list)


def _service_host(action: str) -> tuple[str, str]:
    service, name = action.split(":", 1)
    return f"{service}.amazonaws.com", name


def _random_public_ip(rng: np.random.Generator) -> str:
    """A random global-unicast IPv4 address (not private/reserved), as an attacker source."""
    while True:
        ip = ipaddress.IPv4Address(int(rng.integers(1 << 24, (223 << 24))))
        if ip.is_global:
            return str(ip)


def _identity_profiles(real: pd.DataFrame) -> pd.DataFrame:
    """Per identity: type, home region, most common user agent, account id, regions used."""
    g = real.groupby("identity_key")
    profile = pd.DataFrame(
        {
            "identity_type": g["identity_type"].first(),
            "home_region": g["aws_region"].agg(
                lambda s: s.mode().iat[0] if s.notna().any() else "us-east-1"
            ),
            "user_agent": g["user_agent"].agg(
                lambda s: s.mode().iat[0] if s.notna().any() else None
            ),
            "regions": g["aws_region"].agg(lambda s: frozenset(s.dropna())),
        }
    )
    return profile


def inject_attacks(
    real: pd.DataFrame, n_attacks: int, seed: int, account_id: str = "123456789012"
) -> InjectionResult:
    """Generate `n_attacks` attack sequences hosted on real identity-hours of `real`.

    `real` must contain EVENT_COLUMNS. Victims are drawn from active (identity, hour) pairs
    of identities that can hold credentials (IAM users, assumed roles, root).
    """
    rng = np.random.default_rng(seed)
    real = real.copy()
    real["event_time"] = pd.to_datetime(real["event_time"], utc=True)
    real["window_start"] = real["event_time"].dt.floor(WINDOW)

    eligible = real[real["identity_type"].isin(["IAMUser", "AssumedRole", "Root"])]
    candidate_windows = eligible[KEYS].drop_duplicates().reset_index(drop=True)
    profiles = _identity_profiles(eligible)

    weights = np.array([s.weight for s in SCENARIOS])
    weights = weights / weights.sum()
    rows: list[dict[str, object]] = []
    windows: list[dict[str, object]] = []
    attacks: list[dict[str, object]] = []

    for attack_no in range(n_attacks):
        scenario = SCENARIOS[int(rng.choice(len(SCENARIOS), p=weights))]
        victim = candidate_windows.iloc[int(rng.integers(len(candidate_windows)))]
        identity = str(victim["identity_key"])
        profile = profiles.loc[identity]
        attack_id = f"atk-{seed}-{attack_no:05d}"
        start = victim["window_start"] + timedelta(minutes=int(rng.integers(0, 50)))
        duration = int(rng.integers(scenario.duration_minutes[0], scenario.duration_minutes[1] + 1))
        source_ip = _random_public_ip(rng)
        user_agent = (
            profile["user_agent"]
            if scenario.stealthy and profile["user_agent"] is not None
            else ATTACKER_USER_AGENTS[int(rng.integers(len(ATTACKER_USER_AGENTS)))]
        )
        unused_regions = [r for r in AWS_REGIONS if r not in profile["regions"]] or AWS_REGIONS
        new_regions = list(
            rng.choice(
                unused_regions,
                size=min(len(unused_regions), int(rng.integers(2, 6))),
                replace=False,
            )
        )

        times: list[pd.Timestamp] = []
        calls: list[tuple[str, str, bool]] = []  # action, region, is_error
        for step in scenario.steps:
            count = int(rng.integers(step.count[0], step.count[1] + 1))
            error_rate = float(rng.uniform(*step.error_rate))
            for _ in range(count):
                action = str(rng.choice(step.actions))
                if step.regions == "many":
                    region = str(rng.choice(AWS_REGIONS))
                elif step.regions == "new":
                    region = str(rng.choice(new_regions))
                else:
                    region = str(profile["home_region"])
                calls.append((action, region, bool(rng.random() < error_rate)))
        offsets = np.sort(rng.uniform(0, duration * 60, size=len(calls)))
        times = [start + timedelta(seconds=float(o)) for o in offsets]

        for t, (action, region, is_error) in zip(times, calls, strict=True):
            source, name = _service_host(action)
            rows.append(
                {
                    "event_time": t,
                    "identity_key": identity,
                    "identity_type": profile["identity_type"],
                    "event_source": source,
                    "event_name": name,
                    "aws_region": region,
                    "source_ip": source_ip,
                    "user_agent": user_agent,
                    "error_code": "AccessDenied" if is_error else None,
                    "read_only": name.startswith(READ_PREFIXES),
                    "attack_id": attack_id,
                }
            )
        hit_windows = {pd.Timestamp(t).floor(WINDOW) for t in times}

        backdoor_identity = None
        if scenario.creates_backdoor_user:
            backdoor_identity = f"arn:aws:iam::{account_id}:user/svc-{rng.integers(1000, 9999)}"
            use_start = times[-1] + timedelta(hours=float(rng.uniform(1, 48)))
            use_calls = int(rng.integers(5, 30))
            bd_ip = _random_public_ip(rng)
            bd_offsets = np.sort(rng.uniform(0, 30 * 60, size=use_calls))
            for o in bd_offsets:
                action = str(rng.choice(DISCOVERY_ACTIONS))
                source, name = _service_host(action)
                t = use_start + timedelta(seconds=float(o))
                rows.append(
                    {
                        "event_time": t,
                        "identity_key": backdoor_identity,
                        "identity_type": "IAMUser",
                        "event_source": source,
                        "event_name": name,
                        "aws_region": str(rng.choice(AWS_REGIONS)),
                        "source_ip": bd_ip,
                        "user_agent": ATTACKER_USER_AGENTS[
                            int(rng.integers(len(ATTACKER_USER_AGENTS)))
                        ],
                        "error_code": "AccessDenied" if rng.random() < 0.3 else None,
                        "read_only": True,
                        "attack_id": attack_id,
                    }
                )
                windows.append(
                    {
                        "identity_key": backdoor_identity,
                        "window_start": pd.Timestamp(t).floor(WINDOW),
                        "attack_id": attack_id,
                        "scenario": scenario.name,
                    }
                )

        for w in hit_windows:
            windows.append(
                {
                    "identity_key": identity,
                    "window_start": w,
                    "attack_id": attack_id,
                    "scenario": scenario.name,
                }
            )
        attacks.append(
            {
                "attack_id": attack_id,
                "scenario": scenario.name,
                "techniques": ",".join(scenario.techniques),
                "identity_key": identity,
                "start": start,
                "n_events": len(calls),
                "backdoor_identity": backdoor_identity,
            }
        )

    events = pd.DataFrame(rows, columns=[*EVENT_COLUMNS, "attack_id"])
    events["event_time"] = pd.to_datetime(events["event_time"], utc=True)
    win = pd.DataFrame(windows).drop_duplicates(subset=KEYS, keep="first").reset_index(drop=True)
    return InjectionResult(events=events, windows=win, attacks=attacks)


def label_features(features: pd.DataFrame, injected_windows: pd.DataFrame) -> pd.DataFrame:
    """Attach `label` (1 = window contains an injected attack) and `scenario` to features."""
    labelled = features.merge(
        injected_windows[[*KEYS, "attack_id", "scenario"]], on=KEYS, how="left"
    )
    labelled["label"] = labelled["attack_id"].notna().astype("int64")
    labelled["scenario"] = labelled["scenario"].fillna("none")
    return labelled
