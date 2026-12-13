"""Security regression tests: the controls the project promises, checked in one place.

If one of these fails, a protection was removed or weakened. Read the failure
message before changing the test.
"""

from __future__ import annotations

import ast
import logging
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.api.main import create_app
from app.core.rate_limit import RateLimitSettings
from app.core.storage import AnalysisStore
from app.engines.analyzer import MAX_REPORT_SIZE_BYTES

PROJECT = Path(__file__).resolve().parent.parent
APP_DIR = PROJECT / "app"
ZERO_ID = "0" * 32
PROTECTED_REQUESTS = [
    ("GET", "/analyses"),
    ("GET", f"/analyses/{ZERO_ID}"),
    ("GET", f"/analyses/{ZERO_ID}/report.pdf"),
    ("GET", f"/compare?baseline={ZERO_ID}&current={'1' * 32}"),
    ("GET", f"/reports/combined.pdf?ids={ZERO_ID}&ids={'1' * 32}"),
    ("DELETE", f"/analyses/{ZERO_ID}"),
    ("POST", "/analyze"),
]
PUBLIC_REQUESTS = [
    ("GET", "/health"),
    ("GET", "/dashboard"),
    ("GET", "/dashboard/app.js"),
    ("GET", "/dashboard/style.css"),
]
EXPECTED_HEADERS = {
    "x-content-type-options": "nosniff",
    "cache-control": "no-store",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
}


@pytest.fixture()
def env(tmp_path: Path) -> tuple[TestClient, str]:
    db = tmp_path / "h.db"
    store = AnalysisStore(db)
    key = store.create_user("alice")
    store.close()
    return TestClient(create_app(db_path=db), raise_server_exceptions=False), key


def test_every_protected_route_refuses_requests_without_a_key(env) -> None:
    client, _ = env
    for method, path in PROTECTED_REQUESTS:
        response = client.request(method, path)
        assert response.status_code == 401, f"{method} {path} answered {response.status_code}"


def test_every_protected_route_refuses_wrong_keys(env) -> None:
    client, _ = env
    for method, path in PROTECTED_REQUESTS:
        response = client.request(method, path, headers={"X-API-Key": "vm_wrong-0123456789"})
        assert response.status_code == 401, f"{method} {path} answered {response.status_code}"


def test_unknown_paths_look_like_protected_ones(env) -> None:
    client, _ = env
    assert client.get("/no-such-page").status_code == 401


def test_public_routes_are_the_only_open_ones(env) -> None:
    client, _ = env
    for method, path in PUBLIC_REQUESTS:
        assert client.request(method, path).status_code == 200, f"{method} {path} should be public"


def test_interactive_docs_are_not_exposed(env) -> None:
    client, _ = env
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code != 200, f"{path} must not be served"


def test_every_response_carries_the_security_headers(env) -> None:
    client, _ = env
    for method, path in PUBLIC_REQUESTS + PROTECTED_REQUESTS:
        response = client.request(method, path)
        for name, value in EXPECTED_HEADERS.items():
            assert response.headers.get(name) == value, f"{method} {path} is missing {name}"


def test_keys_never_appear_in_the_logs(env, caplog: pytest.LogCaptureFixture) -> None:
    client, key = env
    with caplog.at_level(logging.INFO):
        client.get("/analyses", headers={"X-API-Key": key})
        client.get("/analyses", headers={"X-API-Key": "vm_leakcheck-0123456789"})
    assert key not in caplog.text
    assert "vm_leakcheck" not in caplog.text


def test_application_code_never_evaluates_strings() -> None:
    offenders = []
    for path in APP_DIR.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
                offenders.append(f"{path.relative_to(PROJECT)}:{node.lineno}")
    assert not offenders, f"eval/exec found: {offenders}"


def test_default_limits_are_in_place() -> None:
    settings = RateLimitSettings()
    assert 0 < settings.uploads_per_minute <= settings.requests_per_minute
    assert settings.failed_logins_per_minute > 0


def test_upload_size_cap_is_five_megabytes() -> None:
    assert MAX_REPORT_SIZE_BYTES == 5 * 1024 * 1024
    