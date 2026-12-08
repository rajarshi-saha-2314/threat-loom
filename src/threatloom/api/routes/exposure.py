"""Exposure agent API: ranked vulnerabilities and on-demand scans of configured targets.

Callers can only scan targets named in `SCAN_TARGETS`: the API never accepts a path or an
image reference, so it cannot be used to read arbitrary directories or pull arbitrary images.
"""

from dataclasses import asdict
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request, status
from pydantic import BaseModel

from threatloom.agents.exposure.agent import ExposureAgent
from threatloom.agents.exposure.scanners import ScanError
from threatloom.api.deps import Analyst, SessionDep, SettingsDep, Viewer
from threatloom.db.models import Vulnerability
from threatloom.db.repositories.audit import AuditRepository
from threatloom.db.repositories.vulnerabilities import VulnerabilityRepository

router = APIRouter(tags=["exposure"])

Priority = Literal["P1", "P2", "P3", "P4"]


class VulnerabilityOut(BaseModel):
    id: int
    target: str
    ecosystem: str
    package: str
    installed_version: str
    vuln_id: str
    aliases: list[str]
    summary: str | None
    fixed_versions: list[str]
    cvss_score: float | None
    cvss_vector: str | None
    cvss_source: str | None
    epss: float | None
    epss_percentile: float | None
    kev: bool
    kev_due_date: str | None
    reachability: str
    reachable_files: list[str]
    risk_score: float
    priority: str
    risk_factors: dict[str, Any]
    first_seen: datetime
    last_seen: datetime


class VulnerabilityPage(BaseModel):
    total: int
    items: list[VulnerabilityOut]


class ScanTargetOut(BaseModel):
    name: str
    kind: Literal["python", "image"]
    github_repo: str | None


def _out(v: Vulnerability) -> VulnerabilityOut:
    return VulnerabilityOut.model_validate(v, from_attributes=True)


@router.get("/vulnerabilities", response_model=VulnerabilityPage)
async def list_vulnerabilities(
    _: Viewer,
    session: SessionDep,
    target: str | None = None,
    priority: Priority | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> VulnerabilityPage:
    """Vulnerabilities ranked by risk (highest first)."""
    items, total = await VulnerabilityRepository(session).list(
        target=target, priority=priority, limit=limit, offset=offset
    )
    return VulnerabilityPage(total=total, items=[_out(v) for v in items])


@router.get("/vulnerabilities/{vuln_pk}", response_model=VulnerabilityOut)
async def get_vulnerability(vuln_pk: int, _: Viewer, session: SessionDep) -> VulnerabilityOut:
    vuln = await VulnerabilityRepository(session).get(vuln_pk)
    if vuln is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Vulnerability not found")
    return _out(vuln)


@router.get("/scans/targets", response_model=list[ScanTargetOut])
async def scan_targets(_: Viewer, settings: SettingsDep) -> list[ScanTargetOut]:
    return [
        ScanTargetOut(name=n, kind="python" if t.path else "image", github_repo=t.github_repo)
        for n, t in sorted(settings.scan_targets.items())
    ]


@router.post("/scans/{name}")
async def run_scan(
    name: str, user: Analyst, session: SessionDep, settings: SettingsDep, request: Request
) -> dict[str, Any]:
    """Scan one configured target now (the nightly job scans them all)."""
    target = settings.scan_targets.get(name)
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Unknown scan target")
    await AuditRepository(session).record(
        user.email, "exposure.scan_requested", "scan_target", name
    )
    await session.commit()
    agent: ExposureAgent = request.app.state.exposure_agent
    try:
        report = await agent.scan(name, target)
    except ScanError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"Scanner failed: {exc}") from None
    return asdict(report)
