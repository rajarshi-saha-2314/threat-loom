"""Exposure agent units: scanner parsing, enrichment (fake network), reachability, ranking."""

import json
import urllib.error
from pathlib import Path
from typing import Any

import pytest

from threatloom.agents.exposure.enrichment import (
    EPSS_URL,
    KEV_URL,
    NVD_URL,
    OSV_URL,
    EnrichedVuln,
    Enricher,
    MemoryCache,
    cvss_from_vector,
)
from threatloom.agents.exposure.prioritizer import assess, rank_key
from threatloom.agents.exposure.reachability import Reachability, reachability, scan_imports
from threatloom.agents.exposure.scanners import PackageVuln, parse_pip_audit, parse_trivy

pytestmark = pytest.mark.anyio

V31_CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


# ------------------------------------------------------------------------- scanners


def test_parse_pip_audit_dedupes_and_normalises() -> None:
    report = {
        "dependencies": [
            {"name": "Pillow", "version": "9.0.0", "vulns": [
                {"id": "PYSEC-2023-1", "aliases": ["CVE-2023-1111"], "fix_versions": ["9.3.0"],
                 "description": "Heap overflow"},
                {"id": "PYSEC-2023-1", "aliases": ["CVE-2023-1111"], "fix_versions": ["9.3.0"]},
            ]},
            {"name": "requests", "version": "2.32.3", "vulns": []},
        ]
    }  # fmt: skip
    result = parse_pip_audit(report, "demo")
    assert result.scanned_packages == 2
    assert len(result.vulns) == 1
    v = result.vulns[0]
    assert (v.package, v.version, v.cve, v.canonical_id) == (
        "pillow", "9.0.0", "CVE-2023-1111", "CVE-2023-1111"
    )  # fmt: skip
    assert v.fixed_versions == ("9.3.0",) and v.scanner == "pip-audit"


def test_ghsa_without_cve_keeps_its_own_id() -> None:
    v = PackageVuln("t", "PyPI", "x", "1", "GHSA-aaaa-bbbb-cccc")
    assert v.cve is None and v.canonical_id == "GHSA-aaaa-bbbb-cccc"


def test_parse_trivy() -> None:
    report = {
        "Results": [
            {"Target": "debian 12", "Type": "debian", "Packages": [{}, {}, {}],
             "Vulnerabilities": [
                {"VulnerabilityID": "CVE-2024-2222", "PkgName": "openssl",
                 "InstalledVersion": "3.0.1", "FixedVersion": "3.0.2, 3.1.0", "Title": "bad",
                 "CVSS": {"nvd": {"V3Vector": V31_CRITICAL, "V3Score": 9.8}}},
             ]},
            {"Target": "python-pkg", "Type": "python-pkg", "Vulnerabilities": None},
        ]
    }  # fmt: skip
    result = parse_trivy(report, "image:api")
    assert result.scanned_packages == 3
    (v,) = result.vulns
    assert v.ecosystem == "debian" and v.fixed_versions == ("3.0.2", "3.1.0")
    assert v.cvss_score == 9.8 and v.cvss_vectors == (V31_CRITICAL,)


@pytest.mark.parametrize(
    ("vector", "score"),
    [
        (V31_CRITICAL, 9.8),
        ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.8),  # 1.41 + 0.33, rounded up
        ("AV:N/AC:L/Au:N/C:P/I:P/A:P", 7.5),
        ("not a vector", None),
    ],
)
def test_cvss_from_vector(vector: str, score: float | None) -> None:
    assert cvss_from_vector(vector) == score


# ----------------------------------------------------------------------- enrichment


class FakeNetwork:
    """Stands in for OSV, NVD, EPSS and the KEV feed; counts calls per service."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def __call__(self, url: str, headers: dict[str, str]) -> Any:
        self.calls.append(url)
        if url == KEV_URL:
            return {"vulnerabilities": [{"cveID": "CVE-2023-1111", "dueDate": "2024-01-31"}]}
        if url.startswith(EPSS_URL):
            return {"data": [
                {"cve": "CVE-2023-1111", "epss": "0.91", "percentile": "0.99"},
                {"cve": "CVE-2023-2222", "epss": "0.001", "percentile": "0.20"},
            ]}  # fmt: skip
        if url.startswith(NVD_URL):
            cve = url.split("cveId=")[1]
            if cve == "CVE-2023-2222":
                return {"vulnerabilities": []}  # NVD has not scored it yet
            metric = {"type": "Primary", "cvssData": {"baseScore": 7.5, "vectorString": "V"}}
            return {"vulnerabilities": [{"cve": {"metrics": {"cvssMetricV31": [metric]}}}]}
        if url.startswith(OSV_URL):
            vuln_id = url.removeprefix(OSV_URL)
            if vuln_id == "GHSA-2222":
                return {"aliases": ["CVE-2023-2222"], "summary": "from osv",
                        "severity": [{"type": "CVSS_V3", "score": V31_CRITICAL}]}  # fmt: skip
            return None  # 404
        raise AssertionError(url)


async def test_enricher_combines_sources_and_caches() -> None:
    vulns = [
        PackageVuln("t", "PyPI", "pillow", "9.0.0", "PYSEC-1", aliases=("CVE-2023-1111",)),
        PackageVuln("t", "PyPI", "pillow", "9.0.0", "GHSA-1111", aliases=("CVE-2023-1111",)),
        PackageVuln("t", "PyPI", "urllib3", "1.0", "GHSA-2222"),
    ]
    net, cache = FakeNetwork(), MemoryCache()
    enricher = Enricher(cache, fetch=net, nvd_interval=0)
    out = {e.vuln.canonical_id: e for e in await enricher.enrich(vulns)}

    assert set(out) == {"CVE-2023-1111", "CVE-2023-2222"}  # same CVE twice -> one row
    known = out["CVE-2023-1111"]
    assert (known.cvss_score, known.cvss_source, known.kev, known.kev_due_date) == (
        7.5, "nvd", True, "2024-01-31"
    )  # fmt: skip
    assert known.epss_percentile == pytest.approx(0.99)
    # alias found via OSV; NVD has no score, so the OSV vector is scored locally
    fallback = out["CVE-2023-2222"]
    assert (fallback.cvss_score, fallback.cvss_source, fallback.summary) == (9.8, "osv", "from osv")
    assert not fallback.kev

    first_calls = len(net.calls)
    assert sum(u.startswith(EPSS_URL) for u in net.calls) == 1  # batched
    await Enricher(cache, fetch=net, nvd_interval=0).enrich(vulns)
    assert len(net.calls) == first_calls  # second run: everything from cache


# --------------------------------------------------------------------- reachability


def test_reachability_from_code_tests_and_notebooks(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "main.py").write_text("from PIL import Image\nimport requests.adapters\n")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_x.py").write_text("import yaml\n")
    (tmp_path / "broken.py").write_text("def (:\n")
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "lib.py").write_text("import numpy\n")
    notebook = {"cells": [
        {"cell_type": "code", "source": ["%matplotlib inline\n", "import bs4\n"]},
        {"cell_type": "markdown", "source": "import nothing"},
    ]}  # fmt: skip
    (tmp_path / "eda.ipynb").write_text(json.dumps(notebook))

    index = scan_imports(tmp_path)
    assert index.files_scanned == 4 and index.parse_errors == 1  # .venv skipped
    assert reachability("pillow", "PyPI", index) == Reachability("imported", ("app/main.py",))
    assert reachability("requests", "PyPI", index).status == "imported"
    assert reachability("beautifulsoup4", "PyPI", index).files == ("eda.ipynb",)
    assert reachability("PyYAML", "PyPI", index).status == "test_only"
    assert reachability("numpy", "PyPI", index).status == "not_imported"
    assert reachability("openssl", "debian", index).status == "unknown"
    assert reachability("pillow", "PyPI", None).status == "unknown"


# ---------------------------------------------------------------------- prioritiser


def enriched(
    cvss: float | None, pct: float | None = None, kev: bool = False, vid: str = "CVE-1"
) -> EnrichedVuln:
    return EnrichedVuln(
        PackageVuln("t", "PyPI", "p", "1", vid), cvss_score=cvss, epss=pct, epss_percentile=pct,
        kev=kev,
    )  # fmt: skip


def test_kev_and_reachable_beats_critical_cvss_that_is_not_imported() -> None:
    exploited = assess(enriched(5.3, 0.6, kev=True), Reachability("imported"))
    scary = assess(enriched(9.8, 0.1), Reachability("not_imported"))
    assert exploited.priority == "P1" and exploited.factors["kev_override"] is False
    assert exploited.score > scary.score
    assert scary.priority == "P3"  # 39.2 + 2.5


def test_kev_override_and_its_limits() -> None:
    low = assess(enriched(3.0, 0.1, kev=True), Reachability("unknown"))
    assert low.priority == "P1" and low.factors["kev_override"] is True
    assert assess(enriched(3.0, 0.1, kev=True), Reachability("not_imported")).priority == "P3"


def test_score_formula_and_missing_cvss() -> None:
    full = assess(enriched(10.0, 1.0, kev=True), Reachability("imported"))
    assert full.score == 100.0
    missing = assess(enriched(None), Reachability("test_only"))
    assert missing.score == pytest.approx(20 + 4.5)  # CVSS defaults to 5.0, flagged
    assert missing.factors["inputs"]["cvss_missing"] is True
    assert missing.priority == "P4"


def test_rank_key_breaks_ties_by_epss_then_cvss_then_id() -> None:
    a, b, c = enriched(7.0, 0.5, vid="CVE-B"), enriched(7.0, 0.5, vid="CVE-A"), enriched(9.0, 0.6)
    reach = Reachability("imported")
    items = [(v, assess(v, reach)) for v in (a, b, c)]
    ranked = [v.vuln.vuln_id for v, _ in sorted(items, key=rank_key)]
    assert ranked == ["CVE-1", "CVE-A", "CVE-B"]


async def test_enricher_retries_transient_errors_but_not_client_errors() -> None:
    attempts: list[str] = []

    def flaky(url: str, headers: dict[str, str]) -> Any:
        attempts.append(url)
        if len(attempts) < 3:
            raise urllib.error.URLError("Temporary failure in name resolution")
        return {"vulnerabilities": []}

    enricher = Enricher(MemoryCache(), fetch=flaky, retry_delays=(0, 0))
    assert await enricher.kev_catalog() == {}
    assert len(attempts) == 3

    def forbidden(url: str, headers: dict[str, str]) -> Any:
        raise urllib.error.HTTPError(url, 403, "Forbidden", None, None)  # type: ignore[arg-type]

    with pytest.raises(urllib.error.HTTPError):
        await Enricher(MemoryCache(), fetch=forbidden, retry_delays=(0, 0)).kev_catalog()
