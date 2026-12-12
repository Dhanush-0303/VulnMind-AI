"""Tests for finding order, the manual-review flag and shortened terminal text."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import main as cli
from app.engines.analyzer import analyze_data, prioritize, validate_report


def f(vuln_id: str, severity: str = "High", **extra: object) -> dict:
    item = {
        "id": vuln_id,
        "title": f"Finding {vuln_id}",
        "severity": severity,
        "description": "d",
        "affected_asset": "h",
    }
    item.update(extra)
    return item


def ordered_ids(*items: dict) -> list[str]:
    _, vulns = validate_report({"vulnerabilities": list(items)})
    return [v.id for v in prioritize(vulns)]


# ---------- ordering rules ----------
def test_confidence_breaks_ties_within_same_severity() -> None:
    assert ordered_ids(
        f("low", confidence="Low"),
        f("conf", confidence="Confirmed"),
        f("high", confidence="High"),
        f("med", confidence="Medium"),
    ) == ["conf", "high", "med", "low"]


def test_unstated_confidence_ranks_below_low() -> None:
    assert ordered_ids(f("none"), f("low", confidence="Low")) == ["low", "none"]


def test_cvss_breaks_ties_after_confidence() -> None:
    assert ordered_ids(
        f("c5", confidence="High", cvss_score=5.0),
        f("c9", confidence="High", cvss_score=9.0),
        f("nocvss", confidence="High"),
    ) == ["c9", "c5", "nocvss"]


def test_confidence_beats_cvss() -> None:
    assert ordered_ids(
        f("hiconf", confidence="High", cvss_score=2.0),
        f("loconf", confidence="Low", cvss_score=9.9),
    ) == ["hiconf", "loconf"]


def test_severity_always_beats_confidence_and_cvss() -> None:
    assert ordered_ids(
        f("high", "High", confidence="Confirmed", cvss_score=9.9),
        f("crit", "Critical", confidence="Low", cvss_score=1.0),
    ) == ["crit", "high"]


def test_title_is_final_tiebreaker() -> None:
    items = [f("b"), f("a")]
    items[0]["title"], items[1]["title"] = "Zebra", "apple"
    assert ordered_ids(*items) == ["a", "b"]


def test_order_does_not_change_scores() -> None:
    plain = analyze_data({"vulnerabilities": [f("1"), f("2", "Low")]})
    rich = analyze_data(
        {"vulnerabilities": [f("1", confidence="Low", cvss_score=1.0), f("2", "Low", confidence="High")]}
    )
    assert plain.summary["total_risk_score"] == rich.summary["total_risk_score"] == 8


# ---------- manual review flag ----------
@pytest.mark.parametrize(
    "severity, confidence, expected",
    [
        ("High", "Low", True),
        ("Critical", "Low", True),
        ("Medium", "Low", False),
        ("High", "Medium", False),
        ("High", "High", False),
        ("High", "", False),
    ],
)
def test_needs_review(severity: str, confidence: str, expected: bool) -> None:
    _, vulns = validate_report({"vulnerabilities": [f("1", severity, confidence=confidence)]})
    assert vulns[0].needs_review is expected


def test_flag_in_json_only_when_true() -> None:
    _, flagged = validate_report({"vulnerabilities": [f("1", confidence="Low")]})
    _, normal = validate_report({"vulnerabilities": [f("1", confidence="High")]})
    assert flagged[0].to_dict()["needs_manual_review"] is True
    assert "needs_manual_review" not in normal[0].to_dict()


def test_summary_counts_review_items() -> None:
    result = analyze_data(
        {"vulnerabilities": [f("1", confidence="Low"), f("2", "Critical", confidence="Low"), f("3")]}
    )
    assert result.summary["needs_manual_review"] == 2


def test_summary_review_count_zero_for_normal_report() -> None:
    assert analyze_data({"vulnerabilities": [f("1")]}).summary["needs_manual_review"] == 0


# ---------- terminal output ----------
def write(tmp_path: Path, *items: dict) -> Path:
    path = tmp_path / "r.json"
    path.write_text(json.dumps({"vulnerabilities": list(items)}), encoding="utf-8")
    return path


def test_terminal_shows_review_notice(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    cli.main([str(write(tmp_path, f("1", confidence="Low")))], log_dir=tmp_path / "logs")
    out = capsys.readouterr().out
    assert "MANUAL REVIEW RECOMMENDED: High severity but Low confidence" in out
    assert "Needs manual review: 1" in out


def test_terminal_has_no_review_lines_when_not_needed(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    cli.main([str(write(tmp_path, f("1", confidence="High")))], log_dir=tmp_path / "logs")
    out = capsys.readouterr().out
    assert "MANUAL REVIEW" not in out and "Needs manual review" not in out


def test_long_text_shortened_in_terminal_but_not_in_json(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    long_text = "word " * 200  # 1000 characters
    path = write(tmp_path, f("1", description=long_text, evidence=long_text))

    cli.main([str(path)], log_dir=tmp_path / "logs")
    short_out = capsys.readouterr().out
    assert " ..." in short_out
    assert len(short_out) < 2500

    cli.main([str(path), "--full"], log_dir=tmp_path / "logs")
    assert capsys.readouterr().out.count("word ") >= 390

    cli.main([str(path), "--json"], log_dir=tmp_path / "logs")
    data = json.loads(capsys.readouterr().out)
    assert len(data["vulnerabilities"][0]["description"]) >= 900  # JSON keeps everything


def test_short_text_is_untouched(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    cli.main([str(write(tmp_path, f("1", description="Short text.")))], log_dir=tmp_path / "logs")
    out = capsys.readouterr().out
    assert "Short text." in out and "Short text. ..." not in out


def test_shorten_cuts_at_word_boundary() -> None:
    assert cli.shorten("alpha beta gamma delta", 12) == "alpha beta ..."
    assert cli.shorten("tiny", 12) == "tiny"
    