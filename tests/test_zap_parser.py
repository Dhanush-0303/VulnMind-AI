"""Tests for app/parsers/zap_parser.py. Run with: python -m pytest -v"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

import main as cli
from app.core.scope import AuthorizedScope
from app.engines.analyzer import analyze_data
from app.parsers.zap_parser import (
    ZapParseError,
    is_zap_report,
    parse_zap_data,
    parse_zap_json,
)

SAMPLE = Path(__file__).resolve().parent.parent / "sample_reports" / "sample_zap.json"


@pytest.fixture()
def scope() -> AuthorizedScope:
    return AuthorizedScope(["127.0.0.1"])


@pytest.fixture()
def data() -> dict[str, Any]:
    return json.loads(SAMPLE.read_text(encoding="utf-8"))


def alerts_of(report: dict[str, Any]) -> list[dict[str, Any]]:
    return report["site"][0]["alerts"]


# ---------- normal parsing ----------
def test_one_finding_per_alert_type(data: dict, scope: AuthorizedScope) -> None:
    result = parse_zap_data(data, scope)
    assert [v["id"] for v in result["vulnerabilities"]] == [
        "ZAP-40012-127.0.0.1-8000",
        "ZAP-10038-1-127.0.0.1-8000",
        "ZAP-10054-1-127.0.0.1-8000",
    ]
    # CSP alert has 3 URLs but still ONE finding
    assert sum("CSP" in v["title"] for v in result["vulnerabilities"]) == 1


def test_metadata(data: dict, scope: AuthorizedScope) -> None:
    meta = parse_zap_data(data, scope)["scan_metadata"]
    assert meta == {
        "target": "http://127.0.0.1:8000",
        "scanner": "OWASP ZAP 2.17.1",
        "scan_date": "2026-12-10",
    }


def test_severity_mapping(data: dict, scope: AuthorizedScope) -> None:
    severities = [v["severity"] for v in parse_zap_data(data, scope)["vulnerabilities"]]
    assert severities == ["High", "Medium", "Low"]


def test_structured_fields_populated(data: dict, scope: AuthorizedScope) -> None:
    xss = parse_zap_data(data, scope)["vulnerabilities"][0]
    assert xss["confidence"] == "Medium"
    assert xss["evidence"] == '"><script>alert(1);</script>'  # kept exactly as ZAP saw it
    assert "encode output" in xss["recommendation"]
    assert xss["cwe_id"] == "CWE-79"
    assert "<p>" not in xss["description"]  # HTML removed from ZAP's description text
    assert "Evidence" not in xss["description"]  # now a separate field


def test_fields_missing_in_zap_are_blank(data: dict, scope: AuthorizedScope) -> None:
    csp = parse_zap_data(data, scope)["vulnerabilities"][1]
    assert csp["evidence"] == ""
    assert csp["confidence"] == "High"


def test_cwe_zero_or_missing_is_blank(data: dict, scope: AuthorizedScope) -> None:
    alerts_of(data)[0]["cweid"] = "0"
    alerts_of(data)[1].pop("cweid")
    result = parse_zap_data(data, scope)["vulnerabilities"]
    assert result[0]["cwe_id"] == "" and result[1]["cwe_id"] == ""


def test_user_confirmed_maps_to_confirmed(data: dict, scope: AuthorizedScope) -> None:
    alerts_of(data)[0]["confidence"] = "4"
    assert parse_zap_data(data, scope)["vulnerabilities"][0]["confidence"] == "Confirmed"


def test_multiple_urls_listed_and_asset_is_site(data: dict, scope: AuthorizedScope) -> None:
    csp = parse_zap_data(data, scope)["vulnerabilities"][1]
    assert "Seen at 3 URL(s)" in csp["description"]
    assert csp["affected_asset"] == "http://127.0.0.1:8000"


def test_single_url_is_used_as_asset(data: dict, scope: AuthorizedScope) -> None:
    cookie = parse_zap_data(data, scope)["vulnerabilities"][2]
    assert cookie["affected_asset"] == "http://127.0.0.1:8000"


def test_result_passes_analyzer(data: dict, scope: AuthorizedScope) -> None:
    result = analyze_data(parse_zap_data(data, scope))
    assert result.summary["overall_risk_level"] == "High"
    assert result.summary["total_risk_score"] == 7 + 4 + 1


def test_parse_from_file(scope: AuthorizedScope) -> None:
    assert len(parse_zap_json(SAMPLE, scope)["vulnerabilities"]) == 3


def test_is_zap_report(data: dict) -> None:
    assert is_zap_report(data)
    assert not is_zap_report({"vulnerabilities": []})
    assert not is_zap_report([1, 2])


# ---------- duplicates and filtering ----------
def test_duplicate_alerts_are_merged(data: dict, scope: AuthorizedScope) -> None:
    alerts_of(data).append(copy.deepcopy(alerts_of(data)[1]))  # same CSP alert twice
    result = parse_zap_data(data, scope)["vulnerabilities"]
    assert len(result) == 3
    assert "Seen at 3 URL(s)" in result[1]["description"]  # instances not doubled


def test_new_instances_of_duplicate_are_added(data: dict, scope: AuthorizedScope) -> None:
    extra = copy.deepcopy(alerts_of(data)[1])
    extra["instances"] = [{"uri": "http://127.0.0.1:8000/new", "method": "GET", "param": ""}]
    alerts_of(data).append(extra)
    result = parse_zap_data(data, scope)["vulnerabilities"]
    assert "Seen at 4 URL(s)" in result[1]["description"]


def test_false_positives_skipped(data: dict, scope: AuthorizedScope) -> None:
    alerts_of(data)[0]["confidence"] = "0"
    titles = [v["title"] for v in parse_zap_data(data, scope)["vulnerabilities"]]
    assert "Cross Site Scripting (Reflected)" not in titles


def test_many_urls_are_summarized(data: dict, scope: AuthorizedScope) -> None:
    alerts_of(data)[1]["instances"] = [
        {"uri": f"http://127.0.0.1:8000/p{i}", "method": "GET", "param": ""} for i in range(20)
    ]
    text = parse_zap_data(data, scope)["vulnerabilities"][1]["description"]
    assert "Seen at 20 URL(s)" in text and "(+15 more)" in text


def test_numeric_codes_accepted(data: dict, scope: AuthorizedScope) -> None:
    alerts_of(data)[0]["riskcode"] = 3
    alerts_of(data)[0]["confidence"] = 2
    assert parse_zap_data(data, scope)["vulnerabilities"][0]["severity"] == "High"


def test_no_alerts(data: dict, scope: AuthorizedScope) -> None:
    data["site"][0]["alerts"] = []
    assert parse_zap_data(data, scope)["vulnerabilities"] == []


# ---------- scope ----------
def test_out_of_scope_site_refuses_report(data: dict) -> None:
    other = AuthorizedScope(["192.168.56.0/24"])
    with pytest.raises(ZapParseError, match="not in the authorized scope"):
        parse_zap_data(data, other)


# ---------- malformed / hostile ----------
def test_unknown_risk_code_rejected(data: dict, scope: AuthorizedScope) -> None:
    alerts_of(data)[0]["riskcode"] = "9"
    with pytest.raises(ZapParseError, match="risk code"):
        parse_zap_data(data, scope)


def test_alert_without_name_rejected(data: dict, scope: AuthorizedScope) -> None:
    alerts_of(data)[0]["name"] = ""
    alerts_of(data)[0]["alert"] = ""
    with pytest.raises(ZapParseError, match="no name"):
        parse_zap_data(data, scope)


def test_not_a_zap_report(scope: AuthorizedScope) -> None:
    with pytest.raises(ZapParseError):
        parse_zap_data({"hello": "world"}, scope)


def test_site_must_be_list(scope: AuthorizedScope) -> None:
    with pytest.raises(ZapParseError):
        parse_zap_data({"site": "oops"}, scope)


def test_alerts_must_be_list(data: dict, scope: AuthorizedScope) -> None:
    data["site"][0]["alerts"] = "oops"
    with pytest.raises(ZapParseError):
        parse_zap_data(data, scope)


def test_instances_must_be_list(data: dict, scope: AuthorizedScope) -> None:
    alerts_of(data)[0]["instances"] = "oops"
    with pytest.raises(ZapParseError):
        parse_zap_data(data, scope)


def test_text_is_sanitized(data: dict, scope: AuthorizedScope) -> None:
    alerts_of(data)[0]["name"] = "XSS\n\x1b[31mFAKE‮ LINE<script>x</script>"
    title = parse_zap_data(data, scope)["vulnerabilities"][0]["title"]
    assert "\n" not in title and "\x1b" not in title and "‮" not in title
    assert "<script>" not in title


def test_ids_contain_only_safe_characters(data: dict, scope: AuthorizedScope) -> None:
    alerts_of(data)[0]["alertRef"] = "../../etc passwd;rm"
    finding_id = parse_zap_data(data, scope)["vulnerabilities"][0]["id"]
    assert all(c.isalnum() or c in "._-" for c in finding_id)


# ---------- command line ----------
def test_cli_with_zap_report(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    scope_file = tmp_path / "assets.json"
    scope_file.write_text(json.dumps({"authorized_assets": ["127.0.0.1"]}), encoding="utf-8")
    code = cli.main([str(SAMPLE), "--json"], log_dir=tmp_path / "logs", scope_file=scope_file)
    out = json.loads(capsys.readouterr().out)
    assert code == 0
    assert out["summary"]["total_findings"] == 3
    assert out["summary"]["overall_risk_level"] == "High"


def test_cli_refuses_out_of_scope_zap(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    scope_file = tmp_path / "assets.json"
    scope_file.write_text(json.dumps({"authorized_assets": ["192.168.56.0/24"]}), encoding="utf-8")
    code = cli.main([str(SAMPLE)], log_dir=tmp_path / "logs", scope_file=scope_file)
    assert code == 1
    assert "authorized scope" in capsys.readouterr().err


def test_cli_still_handles_plain_json_report(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    sample = Path(__file__).resolve().parent.parent / "sample_reports" / "sample_scan.json"
    assert cli.main([str(sample)], log_dir=tmp_path / "logs") == 0
    assert "SQL Injection" in capsys.readouterr().out


def test_evidence_control_characters_removed(data: dict, scope: AuthorizedScope) -> None:
    alerts_of(data)[0]["instances"][0]["evidence"] = "line1\nFAKE\x1b[31m\u202eend"
    evidence = parse_zap_data(data, scope)["vulnerabilities"][0]["evidence"]
    assert evidence == "line1 FAKE [31m end"
    