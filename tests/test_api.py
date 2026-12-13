"""Tests for the web API. No network, no AI, no real server needed."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.api import main as api
from app.api.main import create_app
from app.core.scope import DEFAULT_SCOPE_FILE
from app.core.storage import AnalysisStore
from app.engines.pipeline import run_analysis

SAMPLES = Path(__file__).resolve().parent.parent / "sample_reports"
META_KEYS = ("analysis_id", "created_at", "source_type")


def make_client(db_path: Path, **kwargs: object) -> TestClient:
    return TestClient(create_app(db_path=db_path, **kwargs), raise_server_exceptions=False)  # type: ignore[arg-type]


def new_user(db_path: Path, name: str = "alice") -> str:
    store = AnalysisStore(db_path)
    try:
        return store.create_user(name)
    finally:
        store.close()


def auth(key: str) -> dict[str, str]:
    return {"X-API-Key": key}


def upload(client: TestClient, name: str, content: bytes, headers: dict | None = None):
    return client.post("/analyze", headers=headers or {}, files={"file": (name, content, "application/octet-stream")})


def sample(name: str) -> bytes:
    return (SAMPLES / name).read_bytes()


@pytest.fixture()
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "history.db"


@pytest.fixture()
def key(db_path: Path) -> str:
    return new_user(db_path, "alice")


@pytest.fixture()
def client(db_path: Path, key: str) -> TestClient:
    return make_client(db_path)


@pytest.fixture()
def headers(key: str) -> dict[str, str]:
    return auth(key)


# ---------- health ----------
def test_health_is_open_and_has_safe_headers(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200 and response.json()["status"] == "ok"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["cache-control"] == "no-store"


def test_interactive_docs_are_disabled(client: TestClient, headers: dict) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path, headers=headers).status_code == 404


# ---------- authentication ----------
def test_missing_wrong_or_empty_key_is_401(client: TestClient) -> None:
    assert upload(client, "r.json", b"{}").status_code == 401
    assert upload(client, "r.json", b"{}", headers={"X-API-Key": "vm_wrong-0123456789"}).status_code == 401
    assert upload(client, "r.json", b"{}", headers={"X-API-Key": ""}).status_code == 401


def test_revoked_key_is_401(client: TestClient, db_path: Path, headers: dict) -> None:
    store = AnalysisStore(db_path)
    store.revoke_user("alice")
    store.close()
    assert client.get("/analyses", headers=headers).status_code == 401


def test_no_users_means_protected_routes_refuse(tmp_path: Path) -> None:
    client = make_client(tmp_path / "empty.db")
    assert client.get("/health").status_code == 200
    assert client.get("/analyses", headers=auth("vm_anything-0123456789")).status_code == 401


def test_unknown_paths_do_not_reveal_themselves_without_a_key(client: TestClient, headers: dict) -> None:
    assert client.get("/admin").status_code == 401
    assert client.get("/admin", headers=headers).status_code == 404


def test_failed_login_is_audited(client: TestClient, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO, logger="vulnmind.audit"):
        upload(client, "r.json", b"{}")
    assert "auth failed" in caplog.text


# ---------- successful analysis ----------
@pytest.mark.parametrize(
    "name, score",
    [("sample_scan.json", 15), ("sample_cvss.json", 15), ("sample_nmap.xml", 12), ("sample_zap.json", 12)],
)
def test_sample_reports_are_analyzed_and_saved(client: TestClient, headers: dict, name: str, score: int) -> None:
    response = upload(client, name, sample(name), headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert body["summary"]["total_risk_score"] == score
    assert len(body["analysis_id"]) == 32
    assert "ai_explanations" not in body  # the API never sends data to an AI


def test_api_result_matches_command_line_result(client: TestClient, headers: dict) -> None:
    expected = run_analysis(SAMPLES / "sample_cvss.json", DEFAULT_SCOPE_FILE).to_dict()
    body = upload(client, "sample_cvss.json", sample("sample_cvss.json"), headers=headers).json()
    for key in META_KEYS:
        body.pop(key)
    assert body == expected


def test_client_filename_is_never_used(client: TestClient, headers: dict) -> None:
    response = upload(client, "../../etc/evil.JSON", sample("sample_scan.json"), headers=headers)
    assert response.status_code == 200


def test_success_is_audited_without_the_file_name(client: TestClient, headers: dict, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO, logger="vulnmind.audit"):
        upload(client, "secret-client-name.json", sample("sample_scan.json"), headers=headers)
    assert "api analyze ok" in caplog.text and "user=alice" in caplog.text
    assert "secret-client-name" not in caplog.text


# ---------- bad uploads ----------
@pytest.mark.parametrize("name", ["r.txt", "r.exe", "r.json.exe", "noextension"])
def test_wrong_file_types_are_415(client: TestClient, headers: dict, name: str) -> None:
    assert upload(client, name, b"{}", headers=headers).status_code == 415


def test_empty_file_is_400(client: TestClient, headers: dict) -> None:
    assert upload(client, "r.json", b"", headers=headers).status_code == 400


def test_missing_file_field_is_422(client: TestClient, headers: dict) -> None:
    assert client.post("/analyze", headers=headers, files={"other": ("r.json", b"{}")}).status_code == 422


def test_invalid_report_gives_422_without_server_paths(client: TestClient, headers: dict) -> None:
    response = upload(client, "r.json", b"{not json", headers=headers)
    assert response.status_code == 422
    text = response.text.lower()
    assert "invalid json" in text and "vulnmind_" not in text and "/tmp" not in text and "\\temp" not in text


def test_failed_analysis_is_not_saved(client: TestClient, headers: dict) -> None:
    upload(client, "r.json", b"{not json", headers=headers)
    assert client.get("/analyses", headers=headers).json()["total"] == 0


def test_xml_entity_bomb_is_rejected(client: TestClient, headers: dict) -> None:
    bomb = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]><nmaprun>&b;</nmaprun>'
    assert upload(client, "scan.xml", bomb, headers=headers).status_code == 422


def test_oversized_declared_upload_is_413_before_reading(db_path: Path, headers: dict) -> None:
    client = make_client(db_path, max_upload_bytes=1000)
    assert upload(client, "r.json", b"x" * (1000 + api.MULTIPART_OVERHEAD_BYTES + 10), headers=headers).status_code == 413


def test_oversized_file_inside_the_allowance_is_413_by_the_handler(db_path: Path, headers: dict) -> None:
    client = make_client(db_path, max_upload_bytes=1000)
    assert upload(client, "r.json", b"x" * 1500, headers=headers).status_code == 413


def test_file_exactly_at_the_limit_is_read(db_path: Path, headers: dict) -> None:
    client = make_client(db_path, max_upload_bytes=10)
    assert upload(client, "r.json", b"{}", headers=headers).status_code == 422  # read, rejected as invalid


def test_post_without_content_length_is_411(client: TestClient, headers: dict) -> None:
    def body():
        yield b"--x\r\n"

    response = client.post(
        "/analyze",
        headers={**headers, "Content-Type": "multipart/form-data; boundary=x"},
        content=body(),
    )
    assert response.status_code == 411


# ---------- scope ----------
def test_out_of_scope_nmap_report_is_403(tmp_path: Path, db_path: Path, headers: dict) -> None:
    scope = tmp_path / "scope.json"
    scope.write_text(json.dumps({"authorized_assets": ["10.9.9.9"]}), encoding="utf-8")
    client = make_client(db_path, scope_file=scope)
    response = upload(client, "sample_nmap.xml", sample("sample_nmap.xml"), headers=headers)
    assert response.status_code == 403 and "authorized" in response.text.lower()


def test_out_of_scope_zap_report_is_403_and_audited(
    tmp_path: Path, db_path: Path, headers: dict, caplog: pytest.LogCaptureFixture
) -> None:
    scope = tmp_path / "scope.json"
    scope.write_text(json.dumps({"authorized_assets": ["10.9.9.9"]}), encoding="utf-8")
    client = make_client(db_path, scope_file=scope)
    with caplog.at_level(logging.INFO, logger="vulnmind.audit"):
        response = upload(client, "sample_zap.json", sample("sample_zap.json"), headers=headers)
    assert response.status_code == 403
    assert "out of scope" in caplog.text


def test_broken_scope_file_is_a_generic_500_without_paths(tmp_path: Path, db_path: Path, headers: dict) -> None:
    client = make_client(db_path, scope_file=tmp_path / "missing_scope.json")
    response = upload(client, "sample_nmap.xml", sample("sample_nmap.xml"), headers=headers)
    assert response.status_code == 500
    assert "missing_scope" not in response.text and str(tmp_path) not in response.text


# ---------- unexpected errors ----------
def test_unexpected_error_hides_details(monkeypatch: pytest.MonkeyPatch, client: TestClient, headers: dict) -> None:
    def boom(*args: object, **kwargs: object) -> None:
        raise RuntimeError("secret internal detail /etc/passwd")

    monkeypatch.setattr(api, "run_analysis", boom)
    response = upload(client, "s.json", sample("sample_scan.json"), headers=headers)
    assert response.status_code == 500
    assert response.json() == {"detail": "Internal server error."}


# ---------- saved history (per user) ----------
def test_saved_analysis_is_listed_and_fetched(client: TestClient, headers: dict) -> None:
    saved = upload(client, "sample_cvss.json", sample("sample_cvss.json"), headers=headers).json()
    listing = client.get("/analyses", headers=headers).json()
    assert listing["total"] == 1
    item = listing["items"][0]
    assert item["analysis_id"] == saved["analysis_id"]
    assert item["overall_risk_level"] == "Critical" and item["total_risk_score"] == 15
    fetched = client.get(f"/analyses/{saved['analysis_id']}", headers=headers)
    assert fetched.status_code == 200
    assert fetched.json() == saved


def test_list_is_newest_first(client: TestClient, headers: dict) -> None:
    first = upload(client, "sample_scan.json", sample("sample_scan.json"), headers=headers).json()["analysis_id"]
    second = upload(client, "sample_cvss.json", sample("sample_cvss.json"), headers=headers).json()["analysis_id"]
    items = client.get("/analyses", headers=headers).json()["items"]
    assert [item["analysis_id"] for item in items] == [second, first]


def test_delete_removes_the_analysis(client: TestClient, headers: dict) -> None:
    analysis_id = upload(client, "sample_scan.json", sample("sample_scan.json"), headers=headers).json()["analysis_id"]
    assert client.delete(f"/analyses/{analysis_id}", headers=headers).status_code == 204
    assert client.get(f"/analyses/{analysis_id}", headers=headers).status_code == 404
    assert client.delete(f"/analyses/{analysis_id}", headers=headers).status_code == 404


def test_unknown_or_malformed_ids_are_404(client: TestClient, headers: dict) -> None:
    assert client.get(f"/analyses/{'0' * 32}", headers=headers).status_code == 404
    assert client.get("/analyses/not-an-id", headers=headers).status_code == 404
    assert client.delete("/analyses/not-an-id", headers=headers).status_code == 404


def test_history_endpoints_need_the_key(client: TestClient) -> None:
    assert client.get("/analyses").status_code == 401
    assert client.delete(f"/analyses/{'0' * 32}").status_code == 401


def test_paging_limits_are_validated(client: TestClient, headers: dict) -> None:
    assert client.get("/analyses?limit=0", headers=headers).status_code == 422
    assert client.get("/analyses?limit=101", headers=headers).status_code == 422
    assert client.get("/analyses?offset=-1", headers=headers).status_code == 422


def test_users_only_see_their_own_analyses(client: TestClient, db_path: Path, headers: dict) -> None:
    bob = auth(new_user(db_path, "bob"))
    analysis_id = upload(client, "sample_cvss.json", sample("sample_cvss.json"), headers=headers).json()["analysis_id"]
    assert client.get("/analyses", headers=bob).json()["total"] == 0
    assert client.get(f"/analyses/{analysis_id}", headers=bob).status_code == 404
    assert client.delete(f"/analyses/{analysis_id}", headers=bob).status_code == 404
    assert client.get(f"/analyses/{analysis_id}", headers=headers).status_code == 200


def test_failed_key_check_cannot_reach_another_users_data(client: TestClient, headers: dict) -> None:
    analysis_id = upload(client, "sample_cvss.json", sample("sample_cvss.json"), headers=headers).json()["analysis_id"]
    assert client.get(f"/analyses/{analysis_id}", headers={"X-API-Key": "vm_guess-0123456789"}).status_code == 401


def test_history_persists_across_restart(db_path: Path, headers: dict) -> None:
    first = make_client(db_path)
    analysis_id = upload(first, "sample_scan.json", sample("sample_scan.json"), headers=headers).json()["analysis_id"]
    second = make_client(db_path)
    assert second.get(f"/analyses/{analysis_id}", headers=headers).status_code == 200


# ---------- server entry point ----------
def test_server_entry_point_writes_audit_trail_to_log_file(tmp_path: Path) -> None:
    db_path = tmp_path / "history.db"
    key = new_user(db_path, "alice")
    try:
        client = TestClient(api.create_server_app(log_dir=tmp_path / "logs", db_path=db_path))
        assert upload(client, "s.json", sample("sample_scan.json"), headers=auth(key)).status_code == 200
        upload(client, "s.json", b"{}")
        for handler in logging.getLogger().handlers:
            handler.flush()
        log_text = (tmp_path / "logs" / "vulnmind.log").read_text(encoding="utf-8")
        assert "api analyze ok" in log_text and "api auth failed" in log_text
    finally:  # do not leave a handler pointing at a temporary folder
        for handler in list(logging.getLogger().handlers):
            if getattr(handler, "_vulnmind", False):
                logging.getLogger().removeHandler(handler)
                handler.close()
                