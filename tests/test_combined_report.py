"""Tests for the combined multi-report PDF: the builder and the route."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.api.main import MAX_COMBINED_REPORTS, create_app
from app.core.storage import AnalysisStore
from app.reports.pdf_report import build_combined_pdf

SAMPLES = Path(__file__).resolve().parent.parent / "sample_reports"


def record(level: str = "High", score: int = 7, title: str = "Finding") -> dict:
    return {
        "analysis_id": "a" * 32,
        "created_at": "2026-12-13T08:00:00+00:00",
        "source_type": "json",
        "summary": {
            "overall_risk_level": level,
            "total_risk_score": score,
            "total_findings": 1,
            "needs_manual_review": 0,
            "severity_counts": {level: 1},
        },
        "vulnerabilities": [{"title": title, "severity": level, "affected_asset": "host"}],
    }


# ---------- the builder ----------
def test_builds_a_pdf_from_several_records() -> None:
    pdf = build_combined_pdf([record("Critical", 10), record("Low", 1)])
    assert pdf.startswith(b"%PDF") and b"%%EOF" in pdf[-64:]


def test_markup_in_report_text_is_escaped() -> None:
    hostile = record(title="<b>bold</b> & <font color='red'>red</font>")
    assert build_combined_pdf([hostile, record()]).startswith(b"%PDF")


def test_odd_records_do_not_crash() -> None:
    odd = {"summary": "nonsense", "vulnerabilities": "nonsense"}
    assert build_combined_pdf([odd, {}]).startswith(b"%PDF")


def test_empty_list_is_refused() -> None:
    with pytest.raises(ValueError):
        build_combined_pdf([])


# ---------- the route ----------
@pytest.fixture()
def env(tmp_path: Path):
    db = tmp_path / "h.db"
    store = AnalysisStore(db)
    alice = store.create_user("alice")
    bob = store.create_user("bob")
    store.close()
    return TestClient(create_app(db_path=db), raise_server_exceptions=False), alice, bob


def upload(client: TestClient, key: str, name: str) -> str:
    response = client.post(
        "/analyze",
        headers={"X-API-Key": key},
        files={"file": (name, (SAMPLES / name).read_bytes(), "application/octet-stream")},
    )
    assert response.status_code == 200
    return response.json()["analysis_id"]


def test_combined_report_for_two_analyses(env) -> None:
    client, alice, _ = env
    first, second = upload(client, alice, "sample_scan.json"), upload(client, alice, "sample_cvss.json")
    response = client.get(f"/reports/combined.pdf?ids={first}&ids={second}", headers={"X-API-Key": alice})
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert response.content.startswith(b"%PDF")
    assert "vulnmind-combined-report.pdf" in response.headers["content-disposition"]


def test_wrong_number_of_ids_is_422(env) -> None:
    client, alice, _ = env
    headers = {"X-API-Key": alice}
    one = upload(client, alice, "sample_scan.json")
    assert client.get(f"/reports/combined.pdf?ids={one}", headers=headers).status_code == 422
    assert client.get(f"/reports/combined.pdf?ids={one}&ids={one}", headers=headers).status_code == 422
    assert client.get("/reports/combined.pdf", headers=headers).status_code == 422
    too_many = "&".join(f"ids={i:032x}" for i in range(MAX_COMBINED_REPORTS + 1))
    assert client.get(f"/reports/combined.pdf?{too_many}", headers=headers).status_code == 422


def test_malformed_id_is_422_and_unknown_id_is_404(env) -> None:
    client, alice, _ = env
    headers = {"X-API-Key": alice}
    one = upload(client, alice, "sample_scan.json")
    assert client.get(f"/reports/combined.pdf?ids={one}&ids=not-an-id", headers=headers).status_code == 422
    assert client.get(f"/reports/combined.pdf?ids={one}&ids={'0' * 32}", headers=headers).status_code == 404


def test_other_users_analyses_look_missing(env) -> None:
    client, alice, bob = env
    first, second = upload(client, alice, "sample_scan.json"), upload(client, alice, "sample_cvss.json")
    response = client.get(f"/reports/combined.pdf?ids={first}&ids={second}", headers={"X-API-Key": bob})
    assert response.status_code == 404


def test_combined_report_needs_a_key(env) -> None:
    client, _, _ = env
    assert client.get(f"/reports/combined.pdf?ids={'0' * 32}&ids={'1' * 32}").status_code == 401
    