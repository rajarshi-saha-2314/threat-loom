"""The nightly job keeps going when one target's scanner fails, and reports the failure."""

import json

import pytest

from threatloom.agents.exposure.agent import ExposureAgent, ExposureReport
from threatloom.agents.exposure.scanners import ScanError
from threatloom.config import ScanTarget, Settings
from threatloom.jobs import nightly_scan


def test_one_failing_target_does_not_stop_the_others(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    settings = Settings(  # type: ignore[call-arg]
        environment="test",
        _env_file=None,
        scan_targets={
            "image:api": ScanTarget(image="api:latest"),
            "app": ScanTarget(path="/x"),
            "offline": ScanTarget(path="/offline"),
        },
    )
    monkeypatch.setattr(nightly_scan, "get_settings", lambda: settings)
    monkeypatch.setattr(nightly_scan, "get_sessionmaker", lambda: None)

    async def scan(self: ExposureAgent, name: str, target: ScanTarget) -> ExposureReport:
        if target.image:
            raise ScanError("trivy failed (1): DB download timed out")
        if target.path == "/offline":
            raise OSError("Temporary failure in name resolution")
        return ExposureReport(target=name, kind="python", vulnerabilities=3)

    monkeypatch.setattr(ExposureAgent, "scan", scan)
    assert nightly_scan.main([]) == 1  # non-zero so the scheduler alarms
    out = json.loads(capsys.readouterr().out)
    assert out[0] == {"target": "image:api", "error": "trivy failed (1): DB download timed out"}
    assert out[1]["target"] == "app" and out[1]["vulnerabilities"] == 3
    assert out[2]["target"] == "offline" and "name resolution" in out[2]["error"]

    with pytest.raises(SystemExit, match="unknown scan targets"):
        nightly_scan.main(["nope"])
