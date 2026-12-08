from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from threatloom.ml.features import FEATURE_COLUMNS
from threatloom.ml.registry import load_production_scorer, register_and_maybe_promote
from threatloom.ml.train_unsupervised import SKOPS_TRUSTED_TYPES, fit_isolation_forest

mlflow = pytest.importorskip("mlflow")

# Warnings raised inside MLflow itself, not by our code: its SQLite store uses a SQLAlchemy
# loader deprecated in 2.1, and its built-in schemas trigger a type-hint inference notice.
pytestmark = [
    pytest.mark.filterwarnings("ignore::sqlalchemy.exc.SADeprecationWarning"),
    pytest.mark.filterwarnings("ignore:.*Any type hint is inferred:UserWarning"),
]


@pytest.fixture
def local_mlflow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    """A throwaway SQLite-backed MLflow, so the test never touches the real server."""
    from threatloom.config import get_settings

    uri = f"sqlite:///{tmp_path / 'mlflow.db'}"
    monkeypatch.setenv("MLFLOW_TRACKING_URI", uri)
    get_settings.cache_clear()
    mlflow.set_tracking_uri(uri)
    mlflow.set_registry_uri(uri)
    yield uri
    get_settings.cache_clear()


def _log_model(features: pd.DataFrame, metric: float) -> str:
    model = fit_isolation_forest(features, n_estimators=5)
    with mlflow.start_run():
        mlflow.log_metric("val_pr_auc", metric)
        info = mlflow.sklearn.log_model(
            model,
            name="model",
            skops_trusted_types=SKOPS_TRUSTED_TYPES,
            pip_requirements=["scikit-learn"],  # skip slow environment inference
        )
    return str(info.model_uri)


def test_registry_promotes_only_better_models(local_mlflow: str) -> None:
    rng = np.random.default_rng(0)
    features = pd.DataFrame(rng.random((64, len(FEATURE_COLUMNS))), columns=FEATURE_COLUMNS)
    name = "threatloom-isoforest"

    first = register_and_maybe_promote(_log_model(features, 0.5), name, 0.5)
    worse = register_and_maybe_promote(_log_model(features, 0.4), name, 0.4)
    better = register_and_maybe_promote(_log_model(features, 0.6), name, 0.6)

    assert (first.promoted, first.reason) == (True, "first model")
    assert not worse.promoted and worse.current_metric == 0.5
    assert better.promoted and better.version == "3"
    alias = mlflow.MlflowClient().get_model_version_by_alias(name, "production")
    assert str(alias.version) == "3"

    scores = load_production_scorer(name)(features)
    assert scores.shape == (64,) and np.isfinite(scores).all()
