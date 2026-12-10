"""Tests for the optional finding fields: evidence, confidence, cwe_id, recommendation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import main as cli
from app.engines.analyzer import ReportValidationError, analyze_data, validate_report


def raw(**extra: object) -> dict:
    item = {
        "id": "A1",
        "title": "Test finding",
        "severity": "High",
        "description": "desc",
        "affected_asset": "host",
    }
    item.update(extra)
    return item


def parse_one(**extra: object):
    _, vulns = validate_report({"vulnerabilities": [raw(**extra)]})
    return vulns[0]


# ---------- optional means optional ----------
def test_old_style_finding_still_valid() -> None:
    vuln = parse_one()
    assert vuln.evidence == vuln.confidence == vuln.cwe_id == vuln.recommendation == ""


def test_null_and_blank_values_mean_not_provided() -> None:
    vuln = parse_one(evidence=None, confidence="  ", cwe_id="", recommendation=None)
    assert vuln.evidence == vuln.confidence == vuln.cwe_id == vuln.recommendation == ""


def test_all_fields_accepted() -> None:
    vuln = parse_one(
        evidence=" echoed payload ",
        confidence="high",
        cwe_id="cwe-79",
        recommendation="Encode output.",
    )
    assert vuln.evidence == "echoed payload"
    assert vuln.confidence == "High"
    assert vuln.cwe_id == "CWE-79"
    assert vuln.recommendation == "Encode output."


# ---------- normalization ----------
@pytest.mark.parametrize("given", ["79", "CWE-79", "cwe-79", " Cwe-79 ", "0079"])
def test_cwe_forms_normalized(given: str) -> None:
    assert parse_one(cwe_id=given).cwe_id == "CWE-79"


@pytest.mark.parametrize("given", ["low", "MEDIUM", "High", "confirmed"])
def test_confidence_normalized(given: str) -> None:
    assert parse_one(confidence=given).confidence == given.title()


# ---------- rejection ----------
@pytest.mark.parametrize("bad", ["CWE-", "CWE-abc", "0", "CWE-0", "79; DROP", "1234567", "-5"])
def test_bad_cwe_rejected(bad: str) -> None:
    with pytest.raises(ReportValidationError, match="CWE"):
        parse_one(cwe_id=bad)


def test_bad_confidence_rejected() -> None:
    with pytest.raises(ReportValidationError, match="confidence"):
        parse_one(confidence="certain")


@pytest.mark.parametrize("name", ["evidence", "confidence", "cwe_id", "recommendation"])
def test_non_text_optional_field_rejected(name: str) -> None:
    with pytest.raises(ReportValidationError, match="must be text"):
        parse_one(**{name: 123})


def test_overlong_optional_field_rejected() -> None:
    with pytest.raises(ReportValidationError, match="longer"):
        parse_one(evidence="x" * 6000)


# ---------- output ----------
def test_to_dict_includes_only_provided_fields() -> None:
    plain = parse_one().to_dict()
    assert "evidence" not in plain and "cwe_id" not in plain
    full = parse_one(evidence="e", confidence="Low", cwe_id="22", recommendation="r").to_dict()
    assert full["evidence"] == "e"
    assert full["confidence"] == "Low"
    assert full["cwe_id"] == "CWE-22"
    assert full["recommendation"] == "r"
    json.dumps(full)  # must be serializable


def test_terminal_output_shows_fields(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    report = {
        "vulnerabilities": [
            raw(evidence="payload", confidence="High", cwe_id="79", recommendation="Encode output.")
        ]
    }
    path = tmp_path / "r.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    assert cli.main([str(path)], log_dir=tmp_path / "logs") == 0
    out = capsys.readouterr().out
    assert "Confidence: High | CWE-79" in out
    assert "Evidence: payload" in out
    assert "Fix: Encode output." in out


def test_terminal_output_unchanged_without_fields(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    path = tmp_path / "r.json"
    path.write_text(json.dumps({"vulnerabilities": [raw()]}), encoding="utf-8")
    cli.main([str(path)], log_dir=tmp_path / "logs")
    out = capsys.readouterr().out
    assert "Confidence:" not in out and "Evidence:" not in out and "Fix:" not in out


def test_fields_do_not_change_scoring() -> None:
    plain = analyze_data({"vulnerabilities": [raw()]})
    rich = analyze_data({"vulnerabilities": [raw(confidence="Low", cwe_id="79")]})
    assert plain.summary["total_risk_score"] == rich.summary["total_risk_score"] == 7
    