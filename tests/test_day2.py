"""Day 2 tests: JSON output, logging and extra edge cases."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import main as cli
from app.core.logging_config import LOG_FILE_NAME, setup_logging
from app.engines.analyzer import (
    MAX_REPORT_SIZE_BYTES,
    MAX_TEXT_LENGTH,
    ReportLoadError,
    ReportValidationError,
    analyze_report,
    validate_report,
)

SAMPLE = Path(__file__).resolve().parent.parent / "sample_reports" / "sample_scan.json"


def raw(vuln_id: str, severity: str, title: str = "T") -> dict:
    return {
        "id": vuln_id,
        "title": title,
        "severity": severity,
        "description": "d",
        "affected_asset": "h",
    }


def write_report(tmp_path: Path, vulns: list, name: str = "r.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps({"vulnerabilities": vulns}), encoding="utf-8")
    return path


# ---------- serialization ----------
def test_to_dict_is_json_serializable() -> None:
    result = analyze_report(SAMPLE)
    text = json.dumps(result.to_dict())
    data = json.loads(text)
    assert data["summary"]["total_risk_score"] == 15
    assert data["vulnerabilities"][0]["severity"] == "Critical"
    assert data["vulnerabilities"][0]["risk_score"] == 10


# ---------- edge cases ----------
def test_info_only_report(tmp_path: Path) -> None:
    result = analyze_report(write_report(tmp_path, [raw("1", "Info")]))
    assert result.summary["total_risk_score"] == 0
    assert result.summary["overall_risk_level"] == "Info"


def test_empty_vulnerability_list(tmp_path: Path) -> None:
    result = analyze_report(write_report(tmp_path, []))
    assert result.summary["total_findings"] == 0
    assert result.summary["overall_risk_level"] == "None"


def test_same_severity_sorted_by_title(tmp_path: Path) -> None:
    vulns = [raw("1", "High", "Zebra"), raw("2", "High", "apple")]
    result = analyze_report(write_report(tmp_path, vulns))
    assert [v.title for v in result.vulnerabilities] == ["apple", "Zebra"]


def test_overlong_text_rejected() -> None:
    item = raw("1", "Low")
    item["description"] = "x" * (MAX_TEXT_LENGTH + 1)
    with pytest.raises(ReportValidationError, match="longer"):
        validate_report({"vulnerabilities": [item]})


def test_vulnerability_entry_must_be_object() -> None:
    with pytest.raises(ReportValidationError):
        validate_report({"vulnerabilities": ["just a string"]})


def test_metadata_must_be_object() -> None:
    with pytest.raises(ReportValidationError):
        validate_report({"scan_metadata": "bad", "vulnerabilities": []})


def test_oversized_report_rejected(tmp_path: Path) -> None:
    path = tmp_path / "big.json"
    path.write_text(" " * (MAX_REPORT_SIZE_BYTES + 1), encoding="utf-8")
    with pytest.raises(ReportLoadError, match="larger"):
        analyze_report(path)


# ---------- logging ----------
def test_setup_logging_creates_file(tmp_path: Path) -> None:
    log_file = setup_logging(tmp_path / "logs")
    assert log_file.name == LOG_FILE_NAME
    assert log_file.parent.is_dir()


# ---------- command line ----------
def test_cli_normal_output(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    code = cli.main([str(SAMPLE)], log_dir=tmp_path / "logs")
    out = capsys.readouterr().out
    assert code == 0
    assert "SQL Injection" in out
    assert "Total risk score   : 15" in out


def test_cli_json_output(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    code = cli.main([str(SAMPLE), "--json"], log_dir=tmp_path / "logs")
    data = json.loads(capsys.readouterr().out)  # must be pure JSON
    assert code == 0
    assert data["summary"]["total_findings"] == 3


def test_cli_missing_file_returns_error(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    code = cli.main([str(tmp_path / "nope.json")], log_dir=tmp_path / "logs")
    captured = capsys.readouterr()
    assert code == 1
    assert "ERROR" in captured.err


def test_cli_writes_log_file(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    cli.main([str(SAMPLE)], log_dir=log_dir)
    content = (log_dir / LOG_FILE_NAME).read_text(encoding="utf-8")
    assert "Analysis finished" in content