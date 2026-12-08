"""Scan every configured target with the exposure agent (EventBridge runs this nightly).

python -m threatloom.jobs.nightly_scan                 # all SCAN_TARGETS
python -m threatloom.jobs.nightly_scan deal-drift      # one target
"""

import argparse
import asyncio
import json
import sys
from dataclasses import asdict

from threatloom.agents.exposure.agent import ExposureAgent, ExposureReport
from threatloom.agents.exposure.enrichment import Enricher, PostgresCache
from threatloom.agents.exposure.scanners import ScanError
from threatloom.config import get_settings
from threatloom.db.session import get_sessionmaker
from threatloom.logging import configure_logging, get_logger

log = get_logger(__name__)


async def scan_targets(names: list[str]) -> list[ExposureReport | dict[str, str]]:
    """Scan each target; one failing scanner does not stop the others (it is reported)."""
    settings = get_settings()
    sessions = get_sessionmaker()
    key = settings.nvd_api_key.get_secret_value() if settings.nvd_api_key else None
    agent = ExposureAgent(Enricher(PostgresCache(sessions), nvd_api_key=key), sessions)
    unknown = set(names) - set(settings.scan_targets)
    if unknown:
        raise SystemExit(f"unknown scan targets: {sorted(unknown)}")
    results: list[ExposureReport | dict[str, str]] = []
    for name in names or list(settings.scan_targets):
        try:
            results.append(await agent.scan(name, settings.scan_targets[name]))
        except (ScanError, OSError) as exc:  # scanner failure or network (URLError)
            log.error("scan failed", extra={"target": name, "error": str(exc)[-300:]})
            results.append({"target": name, "error": str(exc)[-300:]})
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("targets", nargs="*")
    args = parser.parse_args(argv)
    configure_logging("INFO", stream=sys.stderr)
    reports = asyncio.run(scan_targets(args.targets))
    out = [asdict(r) if isinstance(r, ExposureReport) else r for r in reports]
    print(json.dumps(out, indent=2, default=str))
    return 1 if any(isinstance(r, dict) for r in reports) else 0


if __name__ == "__main__":
    sys.exit(main())
