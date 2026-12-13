"""Input-handling tests: malformed, hostile and truncated reports must be refused cleanly.

Each case must end with a 4xx answer and no traceback in the response. A 500
means an unexpected exception escaped the parsers, which is a bug to fix.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.api.main import create_app
from app.core.storage import AnalysisStore

SAMPLES = Path(__file__).resolve().parent.parent / "sample_reports"
REFUSED = {400, 413, 415, 422}
DEEP_NESTING = b"[" * 100_000 + b"]" * 100_000
XXE = (
    b'<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
    b"<nmaprun>&x;</nmaprun>"
)
CASES = [
    pytest.param("r.json", b'{"a": "\xff\xfe"}', id="invalid-utf8"),
    pytest.param("r.json", DEEP_NESTING, id="deeply-nested-json"),
    pytest.param("r.json", b"[]", id="top-level-array"),
    pytest.param("r.json", b"42", id="top-level-number"),
    pytest.param("r.json", b"{}", id="empty-object"),
    pytest.param("r.json", b'{"metadata": {}, "vulnerabilities": "not a list"}', id="wrong-types"),
    pytest.param("scan.xml", XXE, id="xml-external-entity"),
    pytest.param("scan.xml", b"<root/>", id="xml-wrong-root"),
    pytest.param("scan.xml", b"<nmaprun>", id="xml-truncated"),
]


@pytest.fixture()
def env(tmp_path: Path) -> tuple[TestClient, str]:
    db = tmp_path / "h.db"
    store = AnalysisStore(db)
    key = store.create_user("alice")
    store.close()
    return TestClient(create_app(db_path=db), raise_server_exceptions=False), key


@pytest.mark.parametrize("name, content", CASES)
def test_malformed_reports_are_refused_cleanly(env, name: str, content: bytes) -> None:
    client, key = env
    response = client.post(
        "/analyze",
        headers={"X-API-Key": key},
        files={"file": (name, content, "application/octet-stream")},
    )
    assert response.status_code in REFUSED, f"{name} answered {response.status_code}"
    assert "Traceback" not in response.text


def test_server_still_works_after_bad_uploads(env) -> None:
    client, key = env
    headers = {"X-API-Key": key}
    for name, content in [("r.json", b"{}"), ("scan.xml", XXE)]:
        client.post("/analyze", headers=headers, files={"file": (name, content, "application/octet-stream")})
    good = client.post(
        "/analyze",
        headers=headers,
        files={"file": ("s.json", (SAMPLES / "sample_scan.json").read_bytes(), "application/octet-stream")},
    )
    assert good.status_code == 200
    