import json
import logging

import pytest
from fastapi.testclient import TestClient

from threatloom.logging import JsonFormatter


def test_health_ok(client: TestClient) -> None:
    response = client.get("/api/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["version"]


def test_routes_only_exist_under_api_prefix(client: TestClient) -> None:
    """Caddy forwards /api/* unchanged, so nothing should be served outside the prefix."""
    assert client.get("/health").status_code == 404
    assert client.get("/docs").status_code == 404


@pytest.mark.parametrize("path", ["/api/openapi.json", "/api/docs"])
def test_openapi_and_docs_served_under_api_prefix(client: TestClient, path: str) -> None:
    assert client.get(path).status_code == 200


def test_openapi_lists_prefixed_health_route(client: TestClient) -> None:
    assert "/api/health" in client.get("/api/openapi.json").json()["paths"]


def test_json_formatter_emits_extra_fields() -> None:
    record = logging.makeLogRecord(
        {
            "name": "t",
            "levelname": "INFO",
            "msg": "scored %s",
            "args": ("alice",),
            "identity": "alice",
        }
    )
    line = json.loads(JsonFormatter().format(record))
    assert line["msg"] == "scored alice"
    assert line["identity"] == "alice"
    assert line["level"] == "INFO"
