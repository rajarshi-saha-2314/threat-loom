"""Shared pytest fixtures.

Later phases add a throwaway Postgres (testcontainers) and a mocked Bedrock client here;
no test may ever call a real LLM.
"""

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from threatloom.api.main import create_app
from threatloom.config import Settings


@pytest.fixture
def settings() -> Settings:
    return Settings(environment="test", log_level="WARNING", _env_file=None)  # type: ignore[call-arg]


@pytest.fixture
def client(settings: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(settings)) as test_client:
        yield test_client
