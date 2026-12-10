"""Tests for app/core/cwe.py and CWE enrichment of findings."""

from __future__ import annotations

import json
import unicodedata
from pathlib import Path

import pytest

import main as cli
from app.core.cwe import CWE_NAMES, lookup
from app.engines.analyzer import analyze_data, validate_report

SAMPLE_ZAP = Path(__file__).resolve().parent.parent / "sample_reports" / "sample_zap.json"


def finding(**extra: object) -> dict:
    item = {
        "id": "A1",
        "title": "T",
        "severity": "High",
        "description": "d",
        "affected_asset": "h",
    }
    item.update(extra)
    return item


# ---------- lookup ----------
@pytest.mark.parametrize("given", ["79", "CWE-79", "cwe-79", " CWE-79 ", "0079"])
def test_lookup_normalizes(given: str) -> None:
    entry = lookup(given)
    assert entry is not None
    assert entry.cwe_id == "CWE-79"
    assert "Cross-site Scripting" in entry.name
    assert entry.url == "https://cwe.mitre.org/data/definitions/79.html"


@pytest.mark.parametrize("given", ["", "CWE-", "abc", "99999", "-1", "79; rm", "CWE-79 CWE-89"])
def test_lookup_unknown_or_invalid_returns_none(given: str) -> None:
    assert lookup(given) is None


def test_table_is_well_formed() -> None:
    assert len(CWE_NAMES) >= 25
    for number, name in CWE_NAMES.items():
        assert 0 < number < 100000
        assert name.strip() == name and len(name) > 5
        assert not any(unicodedata.category(c).startswith("C") for c in name)


def test_cwes_used_by_zap_demo_are_known() -> None:
    for number in (79, 693, 1275, 1004, 1021, 497):
        assert lookup(str(number)) is not None


# ---------- enrichment ----------
def test_known_cwe_adds_name_and_url_to_output() -> None:
    _, vulns = validate_report({"vulnerabilities": [finding(cwe_id="79")]})
    data = vulns[0].to_dict()
    assert data["cwe_id"] == "CWE-79"
    assert "Cross-site Scripting" in data["cwe_name"]
    assert data["cwe_url"].endswith("/79.html")


def test_unknown_cwe_is_kept_but_not_explained() -> None:
    _, vulns = validate_report({"vulnerabilities": [finding(cwe_id="31337")]})
    data = vulns[0].to_dict()
    assert data["cwe_id"] == "CWE-31337"
    assert "cwe_name" not in data and "cwe_url" not in data


def test_no_cwe_means_no_cwe_keys() -> None:
    _, vulns = validate_report({"vulnerabilities": [finding()]})
    assert not any(key.startswith("cwe") for key in vulns[0].to_dict())


def test_report_cannot_supply_its_own_cwe_name() -> None:
    """A malicious file may include 'cwe_name'; we ignore it and use our table."""
    _, vulns = validate_report(
        {"vulnerabilities": [finding(cwe_id="79", cwe_name="Totally harmless", cwe_url="http://evil")]}
    )
    data = vulns[0].to_dict()
    assert "Cross-site Scripting" in data["cwe_name"]
    assert data["cwe_url"].startswith("https://cwe.mitre.org/")


def test_scoring_unaffected_by_cwe() -> None:
    plain = analyze_data({"vulnerabilities": [finding()]})
    with_cwe = analyze_data({"vulnerabilities": [finding(cwe_id="79")]})
    assert plain.summary["total_risk_score"] == with_cwe.summary["total_risk_score"]


# ---------- terminal ----------
def test_terminal_shows_cwe_name_and_reference(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    scope_file = tmp_path / "assets.json"
    scope_file.write_text(json.dumps({"authorized_assets": ["127.0.0.1"]}), encoding="utf-8")
    assert cli.main([str(SAMPLE_ZAP)], log_dir=tmp_path / "logs", scope_file=scope_file) == 0
    out = capsys.readouterr().out
    assert "CWE-79: Improper Neutralization of Input During Web Page Generation" in out
    assert "Reference: https://cwe.mitre.org/data/definitions/79.html" in out


def test_terminal_unknown_cwe_shows_id_only(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    path = tmp_path / "r.json"
    path.write_text(json.dumps({"vulnerabilities": [finding(cwe_id="31337")]}), encoding="utf-8")
    cli.main([str(path)], log_dir=tmp_path / "logs")
    out = capsys.readouterr().out
    assert "CWE-31337" in out
    assert "Reference:" not in out
    