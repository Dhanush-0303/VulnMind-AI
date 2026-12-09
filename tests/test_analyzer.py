"""Tests for app/engines/analyzer.py. Run with: python -m pytest -v"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.engines.analyzer import (
    ReportLoadError,
    ReportValidationError,
    Severity,
    Vulnerability,
    analyze_report,
    generate_summary,
    load_report,
    prioritize,
    validate_report,
)

SAMPLE = Path(__file__).resolve().parent.parent / "sample_reports" / "sample_scan.json"


def make_vuln(vuln_id: str, title: str, severity: str) -> dict:
    """Helper that builds a valid raw vulnerability dictionary."""
    return {
        "id": vuln_id,
        "title": title,
        "severity": severity,
        "description": "test description",
        "affected_asset": "host",
    }


def write_json(tmp_path: Path, data: object, name: str = "report.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


# ---------- severity scoring ----------
@pytest.mark.parametrize(
    "text, score",
    [("Critical", 10), ("high", 7), (" MEDIUM ", 4), ("Low", 1), ("info", 0)],
)
def test_severity_scores(text: str, score: int) -> None:
    assert Severity.from_string(text).value == score


def test_unknown_severity_rejected() -> None:
    with pytest.raises(ReportValidationError):
        Severity.from_string("Catastrophic")


# ---------- loading ----------
def test_load_sample_report() -> None:
    data = load_report(SAMPLE)
    assert len(data["vulnerabilities"]) == 3


def test_load_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ReportLoadError):
        load_report(tmp_path / "nope.json")


def test_load_wrong_extension(tmp_path: Path) -> None:
    path = tmp_path / "report.txt"
    path.write_text("{}", encoding="utf-8")
    with pytest.raises(ReportLoadError):
        load_report(path)


def test_load_invalid_json(tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(ReportLoadError):
        load_report(path)


# ---------- validation ----------
def test_root_must_be_object() -> None:
    with pytest.raises(ReportValidationError):
        validate_report([1, 2, 3])


def test_missing_vulnerabilities_key() -> None:
    with pytest.raises(ReportValidationError):
        validate_report({"scan_metadata": {}})


def test_vulnerabilities_must_be_list() -> None:
    with pytest.raises(ReportValidationError):
        validate_report({"vulnerabilities": "oops"})


def test_missing_field_rejected() -> None:
    item = make_vuln("A1", "Title", "High")
    del item["description"]
    with pytest.raises(ReportValidationError, match="description"):
        validate_report({"vulnerabilities": [item]})


def test_empty_title_rejected() -> None:
    with pytest.raises(ReportValidationError):
        validate_report({"vulnerabilities": [make_vuln("A1", "   ", "High")]})


def test_non_text_field_rejected() -> None:
    item = make_vuln("A1", "Title", "High")
    item["id"] = 123
    with pytest.raises(ReportValidationError):
        validate_report({"vulnerabilities": [item]})


def test_duplicate_ids_rejected() -> None:
    items = [make_vuln("A1", "One", "High"), make_vuln("A1", "Two", "Low")]
    with pytest.raises(ReportValidationError, match="Duplicate"):
        validate_report({"vulnerabilities": items})


# ---------- prioritization and summary ----------
def test_prioritize_orders_by_severity() -> None:
    _, vulns = validate_report(
        {
            "vulnerabilities": [
                make_vuln("1", "Low one", "Low"),
                make_vuln("2", "Critical one", "Critical"),
                make_vuln("3", "Medium one", "Medium"),
            ]
        }
    )
    ordered = prioritize(vulns)
    assert [v.severity for v in ordered] == [
        Severity.CRITICAL,
        Severity.MEDIUM,
        Severity.LOW,
    ]


def test_prioritize_does_not_mutate_input() -> None:
    vulns = [
        Vulnerability("1", "A", Severity.LOW, "d", "h"),
        Vulnerability("2", "B", Severity.HIGH, "d", "h"),
    ]
    prioritize(vulns)
    assert vulns[0].severity is Severity.LOW


def test_summary_counts_and_score() -> None:
    result = analyze_report(SAMPLE)
    summary = result.summary
    assert summary["total_findings"] == 3
    assert summary["total_risk_score"] == 15  # 10 + 4 + 1
    assert summary["overall_risk_level"] == "Critical"
    assert summary["severity_counts"]["Critical"] == 1
    assert summary["severity_counts"]["High"] == 0


def test_summary_empty_report() -> None:
    summary = generate_summary([])
    assert summary["total_findings"] == 0
    assert summary["overall_risk_level"] == "None"


def test_full_pipeline_order() -> None:
    result = analyze_report(SAMPLE)
    titles = [v.title for v in result.vulnerabilities]
    assert titles == ["SQL Injection", "Missing Security Headers", "Information Disclosure"]