"""Access agent end to end: CloudTrail events + stored policy -> recommendation via the API
-> approval -> accepted (never applied to AWS)."""

from datetime import timedelta

import httpx2
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from threatloom.db.repositories.events import EventRepository
from threatloom.db.repositories.findings import FindingRepository
from threatloom.ingestion.normalizer import normalize_record

from .conftest import T0, MakeUser, cloudtrail_record

pytestmark = [pytest.mark.integration, pytest.mark.anyio]

ALICE = "arn:aws:iam::123456789012:user/alice"
POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["s3:List*", "s3:GetObject"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["iam:*", "ec2:*"], "Resource": "*"},
        {"Effect": "Deny", "Action": "iam:DeleteUser", "Resource": "*"},
    ],
}


async def seed(sessions: async_sessionmaker[AsyncSession]) -> None:
    records = [
        cloudtrail_record(1),  # s3 ListBuckets -> s3:ListAllMyBuckets
        cloudtrail_record(2, event_name="ListObjects", minutes=5),  # -> s3:ListBucket
        cloudtrail_record(3, source="iam.amazonaws.com", event_name="ListUsers", minutes=6),
        cloudtrail_record(4, source="iam.amazonaws.com", event_name="CreateUser", minutes=7,
                          error="AccessDenied"),  # tried, not allowed
        cloudtrail_record(5, source="ec2.amazonaws.com", event_name="RunInstances", minutes=8,
                          error="Client.RequestLimitExceeded"),  # inconclusive: not usage
        cloudtrail_record(6, source="ec2.amazonaws.com", event_name="TerminateInstances",
                          minutes=9, error="Client.DryRunOperation"),  # authorised dry run
        cloudtrail_record(7, source="sts.amazonaws.com", event_name="GetCallerIdentity",
                          minutes=10),  # needs no permission
        cloudtrail_record(8, event_name="GetObject", minutes=60 * 24 * 40),  # outside window
    ]  # fmt: skip
    async with sessions() as session:
        await EventRepository(session).add_many([normalize_record(r, "test") for r in records])
        await session.commit()


async def test_recommendation_flow(
    api: httpx2.AsyncClient, make_user: MakeUser, sessions: async_sessionmaker[AsyncSession]
) -> None:
    await seed(sessions)
    admin, analyst = await make_user("admin"), await make_user("analyst")
    viewer = await make_user("viewer")
    body = {"identity_key": ALICE, "name": "team-policy", "document": POLICY}

    assert (await api.put("/access/policies", json=body, headers=analyst)).status_code == 403
    bad = {**body, "document": {"Statement": [{"Effect": "Allow", "Action": "s3:*"}]}}
    resp = await api.put("/access/policies", json=bad, headers=admin)
    assert resp.status_code == 422 and "Resource" in resp.json()["detail"]
    assert (await api.put("/access/policies", json=body, headers=admin)).status_code == 200
    stored = await api.get("/access/policies", params={"identity_key": ALICE}, headers=viewer)
    assert [p["name"] for p in stored.json()] == ["team-policy"]

    until = (T0 + timedelta(days=30)).isoformat()
    req = {"identity_key": ALICE, "lookback_days": 30, "until": until}
    assert (await api.post("/access/recommendations", json=req, headers=viewer)).status_code == 403
    resp = await api.post("/access/recommendations", json=req, headers=analyst)
    assert resp.status_code == 201, resp.text
    rec = resp.json()
    kept = {a for doc in rec["recommended"] for s in doc["Statement"] if s["Effect"] == "Allow"
            for a in s["Action"]}  # fmt: skip
    assert kept == {"s3:ListAllMyBuckets", "s3:ListBucket", "iam:ListUsers",
                    "ec2:TerminateInstances"}  # fmt: skip
    summary = rec["summary"]
    assert summary["denied_attempts"] == ["iam:CreateUser"]
    assert summary["used_actions"] == 4 and summary["reduction_pct"] > 95
    assert {r["action"] for r in summary["removed_sensitive"]} >= {"iam:CreateAccessKey"}
    assert any(s["Effect"] == "Deny" for s in rec["recommended"][0]["Statement"])
    assert "% fewer actions" in rec["diff_text"]

    # approval: requested by an analyst, accepted by an admin, never applied to AWS
    resp = await api.post(f"/access/recommendations/{rec['id']}/approval", headers=analyst)
    assert resp.status_code == 201
    approval_id = resp.json()["approval_id"]
    dup = await api.post(f"/access/recommendations/{rec['id']}/approval", headers=analyst)
    assert dup.status_code == 409
    approval = (await api.get(f"/approvals/{approval_id}", headers=viewer)).json()
    assert approval["payload"]["documents"] == rec["recommended"]
    done = (await api.post(f"/approvals/{approval_id}/approve", headers=admin, json={})).json()
    assert done["status"] == "executed" and done["result"]["applied_to_aws"] is False
    detail = (await api.get(f"/access/recommendations/{rec['id']}", headers=viewer)).json()
    assert detail["approval_status"] == "executed"
    listed = (await api.get("/access/recommendations", params={"identity_key": ALICE},
                            headers=viewer)).json()  # fmt: skip
    assert [r["id"] for r in listed] == [rec["id"]]


async def test_refuses_without_policies_or_evidence(
    api: httpx2.AsyncClient, make_user: MakeUser, sessions: async_sessionmaker[AsyncSession]
) -> None:
    await seed(sessions)
    admin, analyst = await make_user("admin"), await make_user("analyst")
    req = {"identity_key": ALICE, "lookback_days": 30, "until": T0.isoformat()}
    resp = await api.post("/access/recommendations", json=req, headers=analyst)
    assert resp.status_code == 422 and "no policies" in resp.json()["detail"]
    body = {"identity_key": ALICE, "name": "p", "document": POLICY}
    await api.put("/access/policies", json=body, headers=admin)
    # window before any activity: no evidence is not evidence of no use
    resp = await api.post("/access/recommendations", json=req, headers=analyst)
    assert resp.status_code == 422 and "no conclusive CloudTrail activity" in resp.json()["detail"]


async def test_activity_in_flagged_hours_is_not_learned(
    api: httpx2.AsyncClient, make_user: MakeUser, sessions: async_sessionmaker[AsyncSession]
) -> None:
    await seed(sessions)
    async with sessions() as session:
        await FindingRepository(session).add_many([{
            "kind": "anomaly", "dedup_key": "anomaly:alice:t0", "title": "IAM enumeration",
            "severity": "high", "score": 0.9, "identity_key": ALICE, "status": "open",
            "window_start": T0 + timedelta(minutes=6), "window_end": T0 + timedelta(minutes=7),
            "details": {},
        }])  # fmt: skip
        await session.commit()
    admin, analyst = await make_user("admin"), await make_user("analyst")
    await api.put("/access/policies", headers=admin,
                  json={"identity_key": ALICE, "name": "p", "document": POLICY})  # fmt: skip
    req = {
        "identity_key": ALICE,
        "lookback_days": 30,
        "until": (T0 + timedelta(days=30)).isoformat(),
    }
    rec = (await api.post("/access/recommendations", json=req, headers=analyst)).json()
    assert rec["summary"]["used_only_while_flagged"] == ["iam:ListUsers"]
    assert rec["summary"]["events_excluded_as_anomalous"] == 1
    kept = {
        a for s in rec["recommended"][0]["Statement"] if s["Effect"] == "Allow" for a in s["Action"]
    }
    assert "iam:ListUsers" not in kept

    rec = (await api.post("/access/recommendations", json=req | {"exclude_anomalies": False},
                          headers=analyst)).json()  # fmt: skip
    assert rec["summary"]["used_only_while_flagged"] == [] and rec["summary"]["used_actions"] == 4
