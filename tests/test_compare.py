"""Tests for report comparison: the matching logic and the /compare route."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.api.main import create_app
from app.core.storage import AnalysisStore
from app.engines.compare import compare_analyses

SAMPLES = Path(__file__).resolve().parent.parent / "sample_reports"


def f(title: str, asset: str = "host", severity: object = "High") -> dict:
    return {"title": title, "affected_asset": asset, "severity": severity}


def rec(*findings: dict, score: int | None = 0) -> dict:
    summary = {"overall_risk_level": "High"}
    if score is not None:
        summary["total_risk_score"] = score
    return {"analysis_id": "a" * 32, "created_at": "t", "summary": summary, "vulnerabilities": list(findings)}


# ---------- matching logic ----------
def test_new_fixed_and_unchanged() -> None:
    result = compare_analyses(rec(f("A"), f("B")), rec(f("B"), f("C")))
    assert [x["title"] for x in result["new"]] == ["C"]
    assert [x["title"] for x in result["fixed"]] == ["A"]
    assert [x["title"] for x in result["unchanged"]] == ["B"]
    assert result["severity_changed"] == []


def test_severity_change_is_reported_separately() -> None:
    result = compare_analyses(rec(f("A", severity="High")), rec(f("A", severity="Critical")))
    assert result["summary"]["unchanged"] == 0
    assert result["severity_changed"] == [
        {"title": "A", "affected_asset": "host", "severity_before": "High", "severity_after": "Critical"}
    ]


def test_case_and_spacing_do_not_matter() -> None:
    result = compare_analyses(rec(f("SQL  Injection", "Host")), rec(f("sql injection", "host ")))
    assert result["summary"]["unchanged"] == 1 and result["summary"]["new"] == 0


def test_same_title_on_another_asset_is_a_different_finding() -> None:
    result = compare_analyses(rec(f("A", "one")), rec(f("A", "two")))
    assert result["summary"]["new"] == 1 and result["summary"]["fixed"] == 1


def test_repeated_pairs_match_in_order() -> None:
    result = compare_analyses(rec(f("A"), f("A")), rec(f("A")))
    assert result["summary"]["unchanged"] == 1 and result["summary"]["fixed"] == 1


def test_severity_object_equals_severity_text() -> None:
    result = compare_analyses(rec(f("A", severity={"name": "High"})), rec(f("A", severity="High")))
    assert result["summary"]["unchanged"] == 1


def test_empty_or_odd_records_do_not_crash() -> None:
    result = compare_analyses({}, {"vulnerabilities": "not a list", "summary": "odd"})
    assert result["summary"]["new"] == 0 and result["summary"]["risk_score_change"] is None


def test_risk_score_change() -> None:
    assert compare_analyses(rec(score=15), rec(score=7))["summary"]["risk_score_change"] == -8
    assert compare_analyses(rec(score=None), rec(score=7))["summary"]["risk_score_change"] is None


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


def test_same_report_twice_is_all_unchanged(env) -> None:
    client, alice, _ = env
    first, second = upload(client, alice, "sample_cvss.json"), upload(client, alice, "sample_cvss.json")
    body = client.get(f"/compare?baseline={first}&current={second}", headers={"X-API-Key": alice}).json()
    assert body["summary"]["unchanged"] == 3
    assert body["summary"]["new"] == body["summary"]["fixed"] == body["summary"]["severity_changed"] == 0
    assert body["summary"]["risk_score_change"] == 0


def test_totals_add_up_for_different_reports(env) -> None:
    client, alice, _ = env
    first, second = upload(client, alice, "sample_scan.json"), upload(client, alice, "sample_nmap.xml")
    summary = client.get(f"/compare?baseline={first}&current={second}", headers={"X-API-Key": alice}).json()["summary"]
    assert summary["new"] + summary["unchanged"] + summary["severity_changed"] == summary["current_total"]
    assert summary["fixed"] + summary["unchanged"] + summary["severity_changed"] == summary["baseline_total"]


def test_comparison_includes_the_matching_rule(env) -> None:
    client, alice, _ = env
    first, second = upload(client, alice, "sample_scan.json"), upload(client, alice, "sample_cvss.json")
    body = client.get(f"/compare?baseline={first}&current={second}", headers={"X-API-Key": alice}).json()
    assert "title and affected asset" in body["matching_rule"]


def test_other_users_analyses_look_missing(env) -> None:
    client, alice, bob = env
    first, second = upload(client, alice, "sample_scan.json"), upload(client, alice, "sample_cvss.json")
    response = client.get(f"/compare?baseline={first}&current={second}", headers={"X-API-Key": bob})
    assert response.status_code == 404


def test_bad_requests_are_refused(env) -> None:
    client, alice, _ = env
    headers = {"X-API-Key": alice}
    one = upload(client, alice, "sample_scan.json")
    assert client.get(f"/compare?baseline={one}&current={one}", headers=headers).status_code == 422
    assert client.get(f"/compare?baseline=not-an-id&current={one}", headers=headers).status_code == 422
    assert client.get(f"/compare?baseline={one}", headers=headers).status_code == 422
    assert client.get(f"/compare?baseline={one}&current={'0' * 32}", headers=headers).status_code == 404


def test_compare_needs_a_key(env) -> None:
    client, _, _ = env
    assert client.get(f"/compare?baseline={'0' * 32}&current={'1' * 32}").status_code == 401
    