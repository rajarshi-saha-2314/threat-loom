"""Exposure agent end to end: scan (fake pip-audit + fake network) -> ranked vulnerabilities
-> findings -> remediation request -> human approval -> GitHub issue (fake executor)."""

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx2
import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from threatloom.agents.exposure import agent as agent_module
from threatloom.agents.exposure.agent import ExposureAgent
from threatloom.agents.exposure.enrichment import Enricher, PostgresCache
from threatloom.agents.exposure.scanners import PackageVuln, ScanResult
from threatloom.api.main import create_app
from threatloom.config import ScanTarget, Settings
from threatloom.db.models import AuditLog
from threatloom.guardrails.approval import ApprovalGate
from threatloom.llm.fake import FakeChatModel

from ..unit.test_exposure import FakeNetwork
from .conftest import MakeUser

pytestmark = [pytest.mark.integration, pytest.mark.anyio]


class FakeGitHub:
    def __init__(self, fail: bool = False) -> None:
        self.created: list[dict[str, Any]] = []
        self.fail = fail

    async def create_issue(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self.fail:
            raise RuntimeError("GitHub is down")
        self.created.append(payload)
        return {"number": len(self.created), "url": "https://github.com/o/r/issues/1"}


@pytest.fixture
def project(tmp_path: Path) -> Path:
    (tmp_path / "app.py").write_text("from PIL import Image\n")
    return tmp_path


@pytest.fixture
def fake_pip_audit(monkeypatch: pytest.MonkeyPatch) -> None:
    def scan(project: Path, target: str) -> ScanResult:
        return ScanResult(
            target=target, scanned_packages=40, manifest="requirements.txt",
            vulns=[
                PackageVuln(target, "PyPI", "pillow", "9.0.0", "PYSEC-1",
                            aliases=("CVE-2023-1111",), fixed_versions=("9.3.0",),
                            scanner="pip-audit"),
                PackageVuln(target, "PyPI", "urllib3", "1.0", "GHSA-2222", scanner="pip-audit",
                            fixed_versions=("2.0",)),
                # imported, no CVSS anywhere (scored 5.0) -> P3, but no fix: ranked, not queued
                PackageVuln(target, "PyPI", "pillow", "9.0.0", "GHSA-3333", scanner="pip-audit"),
            ],
        )  # fmt: skip

    monkeypatch.setattr(agent_module, "scan_python_project", scan)


@pytest.fixture
def github() -> FakeGitHub:
    return FakeGitHub()


def make_client(
    settings: Settings,
    sessions: async_sessionmaker[AsyncSession],
    github: FakeGitHub,
    four_eyes: bool = False,
) -> httpx2.AsyncClient:
    agent = ExposureAgent(
        Enricher(PostgresCache(sessions), FakeNetwork(), nvd_interval=0), sessions
    )
    gate = ApprovalGate({"github_issue.create": github.create_issue}, four_eyes=four_eyes)
    app = create_app(settings, sessionmaker=sessions, llm=FakeChatModel(),
                     exposure_agent=agent, approval_gate=gate)  # fmt: skip
    return httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://test/api")


@pytest.fixture
def settings(api_settings: Settings, project: Path) -> Settings:
    return api_settings.model_copy(
        update={"scan_targets": {"demo": ScanTarget(path=str(project), github_repo="o/r")}}
    )


@pytest.fixture
async def client(
    settings: Settings,
    sessions: async_sessionmaker[AsyncSession],
    github: FakeGitHub,
    fake_pip_audit: None,
) -> AsyncIterator[httpx2.AsyncClient]:
    async with make_client(settings, sessions, github) as c:
        yield c


async def scan_and_get_finding(
    client: httpx2.AsyncClient, make_user: MakeUser
) -> tuple[int, dict[str, str]]:
    analyst = await make_user("analyst")
    report = (await client.post("/scans/demo", headers=analyst)).json()
    assert report["vulnerabilities"] == 3 and report["by_priority"] == {"P1": 1, "P3": 2}
    assert report["new_findings"] == 2  # the unfixable one is not queued
    findings = (await client.get("/findings?kind=vulnerability", headers=analyst)).json()
    top = next(f for f in findings["items"] if f["severity"] == "critical")
    return top["id"], analyst


async def test_scan_ranks_vulnerabilities(client: httpx2.AsyncClient, make_user: MakeUser) -> None:
    viewer = await make_user("viewer")
    assert (await client.post("/scans/demo", headers=viewer)).status_code == 403
    _, analyst = await scan_and_get_finding(client, make_user)

    page = (await client.get("/vulnerabilities", headers=viewer)).json()
    assert page["total"] == 3
    first, second, third = page["items"]
    inputs = third["risk_factors"]["inputs"]
    assert (third["vuln_id"], third["cvss_score"], inputs["cvss_missing"]) == (
        "GHSA-3333",
        None,
        True,
    )
    # KEV + imported + EPSS 0.99 -> P1; the critical-CVSS one is not imported -> P3
    assert (first["vuln_id"], first["priority"], first["kev"], first["reachability"]) == (
        "CVE-2023-1111", "P1", True, "imported"
    )  # fmt: skip
    assert first["reachable_files"] == ["app.py"]
    assert (second["vuln_id"], second["cvss_score"], second["reachability"]) == (
        "CVE-2023-2222", 9.8, "not_imported"
    )  # fmt: skip
    assert second["risk_score"] < first["risk_score"]

    # re-scan: upserts, no duplicate findings
    report = (await client.post("/scans/demo", headers=analyst)).json()
    assert report["new_findings"] == 0
    assert (await client.get("/vulnerabilities", headers=viewer)).json()["total"] == 3
    assert (await client.post("/scans/nope", headers=analyst)).status_code == 404
    targets = (await client.get("/scans/targets", headers=viewer)).json()
    assert targets == [{"name": "demo", "kind": "python", "github_repo": "o/r"}]


async def test_issue_is_created_only_after_approval(
    client: httpx2.AsyncClient, make_user: MakeUser, github: FakeGitHub,
    sessions: async_sessionmaker[AsyncSession],
) -> None:  # fmt: skip
    finding_id, analyst = await scan_and_get_finding(client, make_user)
    admin = await make_user("admin")

    # only anomalies have LLM explanations (regression: this used to raise a 500)
    assert (
        await client.post(f"/findings/{finding_id}/explain", headers=analyst)
    ).status_code == 422
    resp = await client.post(f"/findings/{finding_id}/remediation", headers=analyst)
    assert resp.status_code == 201
    approval = resp.json()
    assert approval["status"] == "pending" and approval["payload"]["repo"] == "o/r"
    assert "CVE-2023-1111" in approval["payload"]["title"]
    assert "upgrade `pillow` to 9.3.0" in approval["payload"]["body"]
    assert github.created == []  # nothing happens on request

    dup = await client.post(f"/findings/{finding_id}/remediation", headers=analyst)
    assert dup.status_code == 409
    # analysts cannot approve, only admins
    path = f"/approvals/{approval['id']}/approve"
    assert (await client.post(path, headers=analyst, json={})).status_code == 403
    assert github.created == []

    done = (await client.post(path, headers=admin, json={"note": "go"})).json()
    assert done["status"] == "executed" and done["result"]["number"] == 1
    assert github.created == [approval["payload"]]  # exactly what was shown to the approver
    again = await client.post(path, headers=admin, json={})
    assert again.status_code == 409 and len(github.created) == 1  # never twice

    async with sessions() as session:
        actions = (await session.scalars(
            select(AuditLog.action).where(AuditLog.target_type == "approval").order_by(AuditLog.id)
        )).all()  # fmt: skip
    assert actions == ["approval.requested", "approval.approved", "approval.executed"]


async def test_rejection_and_failures(
    settings: Settings, sessions: async_sessionmaker[AsyncSession], make_user: MakeUser,
    fake_pip_audit: None,
) -> None:  # fmt: skip
    failing = FakeGitHub(fail=True)
    async with make_client(settings, sessions, failing, four_eyes=True) as client:
        finding_id, analyst = await scan_and_get_finding(client, make_user)
        admin = await make_user("admin")
        first = (await client.post(f"/findings/{finding_id}/remediation", headers=admin)).json()
        # four-eyes: the requester cannot approve their own request
        resp = await client.post(f"/approvals/{first['id']}/approve", headers=admin, json={})
        assert resp.status_code == 403
        rejected = await client.post(f"/approvals/{first['id']}/reject", headers=admin, json={})
        assert rejected.json()["status"] == "rejected"
        assert (
            await client.post(f"/approvals/{first['id']}/approve", headers=admin, json={})
        ).status_code == 409

        # a rejected request can be re-requested; an executor failure is recorded, not retried
        second = (await client.post(f"/findings/{finding_id}/remediation", headers=analyst)).json()
        failed = (
            await client.post(f"/approvals/{second['id']}/approve", headers=admin, json={})
        ).json()
        assert failed["status"] == "failed" and "GitHub is down" in failed["result"]["error"]
        pending = (await client.get("/approvals?status=pending", headers=analyst)).json()
        assert pending == []

        anomaly_like = await client.post("/findings/999/remediation", headers=analyst)
        assert anomaly_like.status_code == 404
    async with sessions() as session:
        count = await session.scalar(select(func.count()).select_from(AuditLog))
    assert count and count >= 6
