"""Shared MLflow setup so every training script logs to the same server and experiment."""

import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from threatloom.config import get_settings

EXPERIMENT = "threatloom-anomaly-detection"


def _git_commit() -> str:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],  # noqa: S607
            capture_output=True,
            text=True,
            check=True,
        )
        return out.stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def configure_mlflow() -> None:
    """Point the MLflow client at the tracking server (never a stray local ./mlflow.db)."""
    import mlflow

    mlflow.set_tracking_uri(get_settings().mlflow_tracking_uri)
    mlflow.set_registry_uri(get_settings().mlflow_tracking_uri)


@contextmanager
def start_run(run_name: str) -> Iterator[Any]:
    import mlflow

    configure_mlflow()
    mlflow.set_experiment(EXPERIMENT)
    with mlflow.start_run(run_name=run_name, tags={"git_commit": _git_commit()}) as run:
        yield run
