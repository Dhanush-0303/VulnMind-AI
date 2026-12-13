"""Tests for the PDF report: the builder, escaping, and the API route."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.api.main import create_app
from app.core.storage import AnalysisStore
from app.reports.pdf_report import build_pdf

SAMPLE = (Path(__file__).resolve().parent.parent / "sample_reports" / "sample_cvss.json").read_bytes()


def record(**overrides) -> dict:
    base = {
        "analysis_id": "a" * 32,
        "created_at": "2026-12-13T08:00:00+00:00",
        "source_type": "json",
        "summary": {
            "overall_risk_level": "Critical",
            "total_risk_score": 15,
            "total_findings": 1,
            "needs_manual_review": 0,
            "severity_counts": {"Critical": 1, "High": 0, "Medium": 0, "Low": 0, "Info": 0},
        },
        "vulnerabilities": [
            {
                "title": "SQL Injection in login form",
                "severity": {"name": "Critical"},
                "affected_asset": "demo.example.local/login",
                "confidence": "High",
                "risk_score": 10,
                "cvss_score": 9.8,
                "cwe_id": "CWE-89",
                "description": "The username parameter appears to be injectable.",
                "evidence": "Single quote caused a database error.",
                "recommendation": "Use parameterized queries.",
            }
        ],
    }
    base.update(overrides)
    return base


def test_builds_a_pdf() -> None:
    pdf = build_pdf(record())
    assert pdf.startswith(b"%PDF")
    assert b"%%EOF" in pdf[-64:]


def test_empty_findings_still_build() -> None:
    assert build_pdf(record(vulnerabilities=[])).startswith(b"%PDF")


def test_markup_in_report_text_is_escaped() -> None:
    hostile = [
        {
            "title": "<b>bold</b> & <font color='red'>red</font>",
            "severity": "High",
            "description": "word " * 600,
        }
    ]
    assert build_pdf(record(vulnerabilities=hostile)).startswith(b"%PDF")


def test_report_route_returns_a_pdf_for_the_owner(tmp_path: Path) -> None:
    db = tmp_path / "h.db"
    store = AnalysisStore(db)
    key = store.create_user("alice")
    store.close()
    client = TestClient(create_app(db_path=db))
    analysis_id = client.post(
        "/analyze",
        headers={"X-API-Key": key},
        files={"file": ("s.json", SAMPLE, "application/octet-stream")},
    ).json()["analysis_id"]

    response = client.get(f"/analyses/{analysis_id}/report.pdf", headers={"X-API-Key": key})
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert response.content.startswith(b"%PDF")
    assert f"analysis-{analysis_id}.pdf" in response.headers["content-disposition"]


def test_other_users_bad_ids_and_missing_keys_are_refused(tmp_path: Path) -> None:
    db = tmp_path / "h.db"
    store = AnalysisStore(db)
    alice = store.create_user("alice")
    bob = store.create_user("bob")
    store.close()
    client = TestClient(create_app(db_path=db))
    analysis_id = client.post(
        "/analyze",
        headers={"X-API-Key": alice},
        files={"file": ("s.json", SAMPLE, "application/octet-stream")},
    ).json()["analysis_id"]

    assert client.get(f"/analyses/{analysis_id}/report.pdf", headers={"X-API-Key": bob}).status_code == 404
    assert client.get("/analyses/not-an-id/report.pdf", headers={"X-API-Key": alice}).status_code == 404
    assert client.get(f"/analyses/{analysis_id}/report.pdf").status_code == 401
    