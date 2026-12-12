"""Make sure the sample files shipped with the project keep working."""

from __future__ import annotations

from pathlib import Path

from app.core.scope import AuthorizedScope
from app.engines.analyzer import analyze_data, analyze_report
from app.parsers.nmap_parser import parse_nmap_xml

SAMPLES = Path(__file__).resolve().parent.parent / "sample_reports"


def test_sample_json_report() -> None:
    result = analyze_report(SAMPLES / "sample_scan.json")
    assert result.summary["overall_risk_level"] == "Critical"


def test_sample_nmap_report() -> None:
    scope = AuthorizedScope(["127.0.0.1"])
    result = analyze_data(parse_nmap_xml(SAMPLES / "sample_nmap.xml", scope))
    assert [v.title for v in result.vulnerabilities][0] == "Open port 23/tcp (telnet)"
    assert result.summary["overall_risk_level"] == "High"
    assert result.summary["total_risk_score"] == 7 + 4 + 1


def test_sample_cvss_report() -> None:
    result = analyze_report(SAMPLES / "sample_cvss.json")
    first, second, third = result.vulnerabilities
    assert (first.cvss_score, first.cvss_rating) == (9.8, "Critical")
    assert (second.cvss_score, second.cvss_rating) == (6.1, "Medium")
    assert third.cvss_score is None
    assert first.cwe_entry is not None and "SQL Injection" in first.cwe_entry.name
    assert result.summary["total_risk_score"] == 10 + 4 + 1
    