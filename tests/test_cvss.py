"""Tests for app/core/cvss.py and the cvss fields on findings."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import main as cli
from app.core.cvss import CvssError, calculate_base_score, parse_vector, rating_from_score
from app.engines.analyzer import ReportValidationError, analyze_data, validate_report

XSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"


def finding(**extra: object) -> dict:
    item = {"id": "A1", "title": "T", "severity": "High", "description": "d", "affected_asset": "h"}
    item.update(extra)
    return item


def one(**extra: object):
    _, vulns = validate_report({"vulnerabilities": [finding(**extra)]})
    return vulns[0]


# ---------- calculator: published reference values ----------
@pytest.mark.parametrize(
    "vector, expected",
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        (XSS, 6.1),  # classic reflected XSS
        ("CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),  # Log4Shell
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),  # Heartbleed
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_known_scores(vector: str, expected: float) -> None:
    assert calculate_base_score(vector) == expected


def test_metric_order_does_not_matter() -> None:
    shuffled = "CVSS:3.1/A:N/I:L/C:L/S:C/UI:R/PR:N/AC:L/AV:N"
    assert calculate_base_score(shuffled) == 6.1


# ---------- rating bands ----------
@pytest.mark.parametrize(
    "score, band",
    [(0.0, "None"), (0.1, "Low"), (3.9, "Low"), (4.0, "Medium"), (6.9, "Medium"),
     (7.0, "High"), (8.9, "High"), (9.0, "Critical"), (10.0, "Critical")],
)
def test_rating_bands(score: float, band: str) -> None:
    assert rating_from_score(score) == band


@pytest.mark.parametrize("bad", [-0.1, 10.1, 99])
def test_rating_out_of_range(bad: float) -> None:
    with pytest.raises(CvssError):
        rating_from_score(bad)


# ---------- bad vectors ----------
@pytest.mark.parametrize(
    "bad",
    [
        "",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # no prefix
        "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # unsupported version
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",  # missing A
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # bad value
        "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # duplicate
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:F",  # temporal metric
        "CVSS:3.1/" + "A" * 500,
    ],
)
def test_bad_vectors_rejected(bad: str) -> None:
    with pytest.raises(CvssError):
        parse_vector(bad)


# ---------- findings ----------
def test_score_only() -> None:
    vuln = one(cvss_score=7.5)
    assert vuln.cvss_score == 7.5 and vuln.cvss_rating == "High" and vuln.cvss_vector == ""


def test_vector_only_calculates_score() -> None:
    vuln = one(cvss_vector=XSS)
    assert vuln.cvss_score == 6.1 and vuln.cvss_rating == "Medium"


def test_matching_score_and_vector_accepted() -> None:
    assert one(cvss_score="6.1", cvss_vector=XSS).cvss_score == 6.1


def test_mismatching_score_and_vector_rejected() -> None:
    with pytest.raises(ReportValidationError, match="does not match"):
        one(cvss_score=9.9, cvss_vector=XSS)


@pytest.mark.parametrize("bad", [-1, 10.5, "abc", True, [7], "nan", "inf", float("nan")])
def test_bad_scores_rejected(bad: object) -> None:
    with pytest.raises(ReportValidationError, match="cvss_score"):
        one(cvss_score=bad)


def test_bad_vector_in_finding_rejected() -> None:
    with pytest.raises(ReportValidationError, match="CVSS"):
        one(cvss_vector="CVSS:3.1/nonsense")


def test_no_cvss_means_none() -> None:
    vuln = one()
    assert vuln.cvss_score is None and vuln.cvss_rating == ""
    assert not any(k.startswith("cvss") for k in vuln.to_dict())


def test_zero_score_is_kept() -> None:
    assert one(cvss_score=0).to_dict()["cvss_score"] == 0.0


def test_to_dict_has_derived_rating() -> None:
    data = one(cvss_vector=XSS).to_dict()
    assert data["cvss_score"] == 6.1
    assert data["cvss_rating"] == "Medium"
    assert data["cvss_vector"] == XSS
    json.dumps(data)


def test_report_cannot_supply_its_own_rating() -> None:
    data = one(cvss_score=2.0, cvss_rating="Critical").to_dict()
    assert data["cvss_rating"] == "Low"


def test_internal_severity_and_scoring_unaffected() -> None:
    plain = analyze_data({"vulnerabilities": [finding()]})
    scored = analyze_data({"vulnerabilities": [finding(cvss_score=2.0)]})
    assert plain.summary["total_risk_score"] == scored.summary["total_risk_score"] == 7
    assert scored.vulnerabilities[0].severity.name == "HIGH"  # not changed by a Low CVSS


def test_terminal_shows_cvss(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    path = tmp_path / "r.json"
    path.write_text(json.dumps({"vulnerabilities": [finding(cvss_vector=XSS)]}), encoding="utf-8")
    assert cli.main([str(path)], log_dir=tmp_path / "logs") == 0
    assert "CVSS: 6.1 (Medium)" in capsys.readouterr().out
    