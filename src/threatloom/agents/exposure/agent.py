"""Exposure agent: which vulnerabilities in our code and images actually matter?

Pipeline: scan (pip-audit / Trivy) -> enrich (OSV, NVD CVSS, EPSS, KEV) -> reachability
(AST import scan) -> risk score -> store. Actionable P1-P3 vulnerabilities also become
findings in the shared queue, where an analyst can request a GitHub issue; the issue is only
opened after a human approves it (guardrails/approval.py).
"""

import asyncio
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from threatloom.agents.exposure.enrichment import EnrichedVuln, Enricher
from threatloom.agents.exposure.prioritizer import (
    SEVERITY_FOR_PRIORITY,
    RiskAssessment,
    assess,
    rank_key,
)
from threatloom.agents.exposure.reachability import ImportIndex, reachability, scan_imports
from threatloom.agents.exposure.scanners import ScanResult, scan_image, scan_python_project
from threatloom.config import ScanTarget
from threatloom.db.models import Vulnerability
from threatloom.db.repositories.audit import AuditRepository
from threatloom.db.repositories.findings import FindingRepository
from threatloom.db.repositories.vulnerabilities import VulnerabilityRepository
from threatloom.logging import get_logger

log = get_logger(__name__)


@dataclass
class ExposureReport:
    target: str
    kind: str
    manifest: str | None = None
    packages_scanned: int = 0
    vulnerabilities: int = 0
    by_priority: dict[str, int] = field(default_factory=dict)
    by_reachability: dict[str, int] = field(default_factory=dict)
    kev: int = 0
    new_findings: int = 0
    files_scanned_for_imports: int = 0
    enrichment_network_calls: int = 0
    top: list[dict[str, Any]] = field(default_factory=list)


def vulnerability_row(
    target: str, v: EnrichedVuln, risk: RiskAssessment, reach_status: str, files: tuple[str, ...]
) -> dict[str, Any]:
    p = v.vuln
    return {
        "target": target,
        "ecosystem": p.ecosystem,
        "package": p.package,
        "installed_version": p.version,
        "vuln_id": p.canonical_id,
        "aliases": sorted(set(p.ids) - {p.canonical_id}),
        "summary": (v.summary or "")[:1000] or None,
        "fixed_versions": list(p.fixed_versions),
        "cvss_score": v.cvss_score,
        "cvss_vector": v.cvss_vector,
        "cvss_source": v.cvss_source,
        "epss": v.epss,
        "epss_percentile": v.epss_percentile,
        "kev": v.kev,
        "kev_due_date": v.kev_due_date,
        "reachability": reach_status,
        "reachable_files": list(files),
        "risk_score": risk.score,
        "priority": risk.priority,
        "risk_factors": risk.factors,
        "scanners": [p.scanner],
    }


FINDING_DETAIL_KEYS = (
    "target", "ecosystem", "package", "installed_version", "vuln_id", "aliases", "summary",
    "fixed_versions", "cvss_score", "cvss_vector", "epss", "epss_percentile", "kev",
    "kev_due_date", "reachability", "reachable_files", "risk_score", "priority", "risk_factors",
)  # fmt: skip


def is_actionable(row: dict[str, Any]) -> bool:
    """Goes to the analyst queue: P1-P3 *and* something can be done (a fixed version exists,
    or it is known exploited, where mitigation is urgent even without a patch). Everything
    else stays visible and ranked under /vulnerabilities. Measured on our API image: 243 OS
    CVEs, only 48 with a fix; queueing the rest would be pure alert fatigue."""
    return row["priority"] != "P4" and bool(row["fixed_versions"] or row["kev"])


def finding_row(row: dict[str, Any]) -> dict[str, Any]:
    fix = f", fixed in {row['fixed_versions'][0]}" if row["fixed_versions"] else ""
    pkg = f"{row['package']}:{row['installed_version']}"
    return {
        "kind": "vulnerability",
        "dedup_key": f"vuln:{row['target']}:{pkg}:{row['vuln_id']}",
        "title": f"{row['vuln_id']} in {pkg.replace(':', ' ')} ({row['target']}{fix})",
        "severity": SEVERITY_FOR_PRIORITY[row["priority"]],
        "score": row["risk_score"] / 100,
        "identity_key": None,
        "window_start": None,
        "window_end": None,
        "details": {k: row[k] for k in FINDING_DETAIL_KEYS},
        "status": "open",
    }


def issue_draft(v: Vulnerability, repo: str) -> dict[str, Any]:
    """The exact GitHub issue that will be created if a human approves it."""
    fix = ", ".join(v.fixed_versions) or "no fixed version published yet"
    upgrade_to = v.fixed_versions[0] if v.fixed_versions else "a patched version"
    epss = f"{v.epss:.2%} (percentile {v.epss_percentile:.0%})" if v.epss is not None else "n/a"
    files = "\n".join(f"- `{f}`" for f in v.reachable_files[:10]) or "- (not imported directly)"
    body = f"""**{v.vuln_id}** in `{v.package}=={v.installed_version}` ({v.ecosystem})

{v.summary or ""}

| | |
|---|---|
| ThreatLoom priority | **{v.priority}** (risk {v.risk_score:.0f}/100) |
| CVSS | {v.cvss_score if v.cvss_score is not None else "n/a"} `{v.cvss_vector or ""}` |
| EPSS | {epss} |
| CISA KEV | {"yes, due " + (v.kev_due_date or "?") if v.kev else "no"} |
| Reachability | {v.reachability} |
| Fixed in | {fix} |

Imported from:
{files}

Suggested fix: upgrade `{v.package}` to {upgrade_to}.

_Opened by ThreatLoom's exposure agent after human approval._"""
    return {
        "repo": repo,
        "title": f"[security] {v.vuln_id}: upgrade {v.package} {v.installed_version}",
        "body": body,
        "labels": ["security", "dependencies"],
    }


class ExposureAgent:
    name = "exposure"

    def __init__(self, enricher: Enricher, sessions: async_sessionmaker[AsyncSession]) -> None:
        self.enricher = enricher
        self.sessions = sessions

    async def scan(self, name: str, target: ScanTarget) -> ExposureReport:
        calls_before = self.enricher.network_calls
        index: ImportIndex | None = None
        if target.path:
            project = Path(target.path)
            result: ScanResult = await asyncio.to_thread(scan_python_project, project, name)
            index = await asyncio.to_thread(scan_imports, project)
            kind = "python"
        elif target.image:
            result = await asyncio.to_thread(scan_image, target.image, name)
            kind = "image"
        else:
            raise ValueError(f"scan target {name} has neither path nor image")

        enriched = await self.enricher.enrich(result.vulns)
        assessed = []
        for v in enriched:
            reach = reachability(v.vuln.package, v.vuln.ecosystem, index)
            assessed.append((v, assess(v, reach), reach))
        assessed.sort(key=lambda t: rank_key((t[0], t[1])))
        rows = [
            vulnerability_row(name, v, r, reach.status, reach.files) for v, r, reach in assessed
        ]

        report = ExposureReport(
            target=name, kind=kind, manifest=result.manifest,
            packages_scanned=result.scanned_packages, vulnerabilities=len(rows),
            by_priority=dict(sorted(Counter(r["priority"] for r in rows).items())),
            by_reachability=dict(Counter(r["reachability"] for r in rows)),
            kev=sum(r["kev"] for r in rows),
            files_scanned_for_imports=index.files_scanned if index else 0,
            enrichment_network_calls=self.enricher.network_calls - calls_before,
            top=[{k: r[k] for k in ("vuln_id", "package", "installed_version", "priority",
                                    "risk_score", "cvss_score", "epss", "kev", "reachability")}
                 for r in rows[:10]],
        )  # fmt: skip
        findings = [finding_row(r) for r in rows if is_actionable(r)]
        async with self.sessions() as session, session.begin():
            for i in range(0, len(rows), 500):
                await VulnerabilityRepository(session).upsert_many(rows[i : i + 500])
            report.new_findings = await FindingRepository(session).add_many(findings)
            await AuditRepository(session).record(
                "system:exposure", "exposure.scan", "scan_target", name,
                {k: v for k, v in report.__dict__.items() if k != "top"},
            )  # fmt: skip
        log.info("exposure scan done", extra={"target": name, "vulns": len(rows)})
        return report
