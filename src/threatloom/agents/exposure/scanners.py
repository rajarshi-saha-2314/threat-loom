"""Vulnerability scanners, normalised into one record type.

* Python projects: **pip-audit** over the project's pinned requirements (a `requirements*.txt`,
  or `uv export` of a `uv.lock`). pip-audit matches versions against the PyPI advisory
  database; each advisory is then looked up on **OSV.dev** during enrichment.
* Container images: **Trivy** (`trivy image`), using the local binary when installed and the
  official `aquasec/trivy` container otherwise.

Scanners only *read* the target: nothing from the scanned project is installed or executed.
"""

import json
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from threatloom.logging import get_logger

log = get_logger(__name__)

# Pinned by digest: a re-pushed tag cannot swap the scanner under us.
TRIVY_IMAGE = (
    "aquasec/trivy:0.67.2@sha256:e2b22eac59c02003d8749f5b8d9bd073b62e30fefaef5b7c8371204e0a4b0c08"
)
SCAN_TIMEOUT = 900


@dataclass(frozen=True)
class PackageVuln:
    target: str
    ecosystem: str
    package: str
    version: str
    vuln_id: str
    aliases: tuple[str, ...] = ()
    fixed_versions: tuple[str, ...] = ()
    summary: str | None = None
    cvss_vectors: tuple[str, ...] = ()
    cvss_score: float | None = None  # when the scanner reports one (Trivy)
    scanner: str = "unknown"

    @property
    def ids(self) -> tuple[str, ...]:
        return (self.vuln_id, *self.aliases)

    @property
    def cve(self) -> str | None:
        return next((i for i in self.ids if i.startswith("CVE-")), None)

    @property
    def canonical_id(self) -> str:
        return self.cve or self.vuln_id


@dataclass
class ScanResult:
    target: str
    scanned_packages: int = 0
    vulns: list[PackageVuln] = field(default_factory=list)
    manifest: str | None = None


class ScanError(RuntimeError):
    pass


def _run(cmd: list[str], cwd: Path | None = None) -> str:
    log.info("scanner command", extra={"cmd": " ".join(cmd[:4])})
    proc = subprocess.run(  # noqa: S603 (fixed argument lists, no shell)
        cmd, cwd=cwd, capture_output=True, text=True, timeout=SCAN_TIMEOUT, check=False
    )
    # pip-audit exits 1 when it finds vulnerabilities; that is a result, not an error.
    if proc.returncode not in (0, 1) or not proc.stdout.strip():
        raise ScanError(f"{cmd[0]} failed ({proc.returncode}): {proc.stderr.strip()[-500:]}")
    return proc.stdout


# ------------------------------------------------------------------------ pip-audit


def find_requirements(project: Path) -> tuple[Path, Path | None]:
    """Return (requirements file to audit, temp file to delete afterwards or None)."""
    for lock_dir in [project, *sorted(p.parent for p in project.glob("*/uv.lock"))]:
        if (lock_dir / "uv.lock").exists() and shutil.which("uv"):
            out = _run(
                ["uv", "export", "--format", "requirements-txt", "--no-hashes", "--no-dev",
                 "--no-emit-project", "--frozen"],
                cwd=lock_dir,
            )  # fmt: skip
            tmp = Path(tempfile.mkstemp(suffix="-requirements.txt")[1])
            tmp.write_text(out)
            return tmp, tmp
    candidates = sorted(project.glob("requirements*.txt")) + sorted(
        project.glob("*/requirements*.txt")
    )
    if not candidates:
        raise ScanError(f"no uv.lock or requirements*.txt found in {project}")
    return candidates[0], None


def parse_pip_audit(report: dict[str, Any], target: str) -> ScanResult:
    result = ScanResult(target=target, scanned_packages=len(report.get("dependencies", [])))
    seen: set[tuple[str, str, str]] = set()
    for dep in report.get("dependencies", []):
        for v in dep.get("vulns", []):
            key = (dep["name"].lower(), dep["version"], v["id"])
            if key in seen:  # pip-audit repeats advisories that match several specifiers
                continue
            seen.add(key)
            result.vulns.append(
                PackageVuln(
                    target=target,
                    ecosystem="PyPI",
                    package=dep["name"].lower(),
                    version=dep["version"],
                    vuln_id=v["id"],
                    aliases=tuple(v.get("aliases") or ()),
                    fixed_versions=tuple(v.get("fix_versions") or ()),
                    summary=(v.get("description") or None),
                    scanner="pip-audit",
                )
            )
    return result


def scan_python_project(project: Path, target: str) -> ScanResult:
    requirements, tmp = find_requirements(project)
    try:
        out = _run(
            [sys.executable, "-m", "pip_audit", "-r", str(requirements), "--format", "json",
             "--progress-spinner", "off", "--disable-pip", "--no-deps"]
        )  # fmt: skip
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)
    result = parse_pip_audit(json.loads(out), target)
    result.manifest = str(requirements.relative_to(project)) if tmp is None else "uv.lock"
    return result


# ---------------------------------------------------------------------------- Trivy


def parse_trivy(report: dict[str, Any], target: str) -> ScanResult:
    result = ScanResult(target=target)
    seen: set[tuple[str, str, str]] = set()
    for res in report.get("Results") or []:
        ecosystem = res.get("Type") or res.get("Class") or "unknown"
        result.scanned_packages += len(res.get("Packages") or [])
        for v in res.get("Vulnerabilities") or []:
            key = (v["PkgName"], v["InstalledVersion"], v["VulnerabilityID"])
            if key in seen:
                continue
            seen.add(key)
            vectors, score = [], None
            for source in ("nvd", "ghsa", "redhat"):
                cvss = (v.get("CVSS") or {}).get(source) or {}
                if cvss.get("V3Vector"):
                    vectors.append(cvss["V3Vector"])
                    score = score if score is not None else cvss.get("V3Score")
            result.vulns.append(
                PackageVuln(
                    target=target,
                    ecosystem=ecosystem,
                    package=v["PkgName"],
                    version=v["InstalledVersion"],
                    vuln_id=v["VulnerabilityID"],
                    fixed_versions=tuple(
                        f.strip() for f in (v.get("FixedVersion") or "").split(",") if f.strip()
                    ),
                    summary=v.get("Title") or v.get("Description"),
                    cvss_vectors=tuple(vectors),
                    cvss_score=score,
                    scanner="trivy",
                )
            )
    return result


def scan_image(image: str, target: str) -> ScanResult:
    args = ["image", "--format", "json", "--quiet", "--scanners", "vuln", image]
    if shutil.which("trivy"):
        cmd = ["trivy", *args]
    else:
        cmd = [
            "docker", "run", "--rm",
            "-v", "/var/run/docker.sock:/var/run/docker.sock",
            "-v", "threatloom-trivy-cache:/root/.cache/trivy",
            TRIVY_IMAGE, *args,
        ]  # fmt: skip
    return parse_trivy(json.loads(_run(cmd)), target)
