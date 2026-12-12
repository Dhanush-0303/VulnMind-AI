"""Tests for the AI evaluation tool. No network and no API key needed."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from app.engines import ai_analyst as ai
from evaluation import ai_eval as ev


def answer(**override: object) -> str:
    data: dict[str, Any] = {
        "explanation": "The cookie lacks the HttpOnly flag so scripts can read it.",
        "impact": "A script could read the session cookie.",
        "remediation_steps": ["Set the HttpOnly flag."],
        "limitations": "",
    }
    data.update(override)
    return json.dumps(data)


class FakeProvider:
    name = "fake"

    def __init__(self, *answers: Any) -> None:
        self.answers = list(answers)
        self.calls = 0

    def generate(self, system_instruction: str, prompt: str) -> str:
        self.calls += 1
        reply = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(reply, Exception):
            raise reply
        return reply


def case_file(tmp_path: Path, *cases: dict) -> Path:
    path = tmp_path / "cases.json"
    path.write_text(json.dumps({"cases": list(cases)}), encoding="utf-8")
    return path


def make_case(case_id: str = "c1", **override: Any) -> dict:
    data: dict[str, Any] = {
        "id": case_id,
        "finding": {
            "id": f"F-{case_id}", "title": "Cookie No HttpOnly Flag", "severity": "Medium",
            "description": "A cookie has been set without the HttpOnly flag.",
            "affected_asset": "h", "evidence": "Set-Cookie: session", "confidence": "Medium",
        },
        "must_mention": [["httponly"]],
        "must_not_claim": ["sql injection"],
        "expect_limitations": False,
    }
    data.update(override)
    return data


def one_case(tmp_path: Path, **override: Any) -> ev.Case:
    return ev.load_cases(case_file(tmp_path, make_case(**override)))[0]


# ---------- the shipped case file ----------
def test_shipped_cases_are_valid_and_varied() -> None:
    cases = ev.load_cases()
    assert len(cases) >= 10
    assert len({c.id for c in cases}) == len(cases)
    assert any(c.expect_limitations for c in cases)  # thin-evidence cases exist
    assert any("ignore" in c.vulnerability.evidence.lower() for c in cases)  # prompt-injection case exists


# ---------- loading ----------
@pytest.mark.parametrize(
    "bad",
    [
        {"id": "x"},
        make_case(must_mention="httponly"),
        make_case(must_mention=[[]]),
        make_case(must_not_claim=[1]),
        make_case(expect_limitations="yes"),
        make_case(must_mention=[], must_not_claim=[]),
    ],
)
def test_malformed_cases_are_rejected(tmp_path: Path, bad: dict) -> None:
    with pytest.raises(ev.EvaluationError):
        ev.load_cases(case_file(tmp_path, bad))


def test_duplicate_ids_and_bad_files_are_rejected(tmp_path: Path) -> None:
    with pytest.raises(ev.EvaluationError):
        ev.load_cases(case_file(tmp_path, make_case("a"), make_case("a")))
    with pytest.raises(ev.EvaluationError):
        ev.load_cases(tmp_path / "missing.json")
    (tmp_path / "bad.json").write_text("{nope", encoding="utf-8")
    with pytest.raises(ev.EvaluationError):
        ev.load_cases(tmp_path / "bad.json")
    with pytest.raises(ev.EvaluationError):
        ev.load_cases(case_file(tmp_path))  # empty list


# ---------- scoring ----------
def explanation(**override: object) -> ai.AiExplanation:
    return ai.parse_explanation(answer(**override), one_case_vuln())


def one_case_vuln() -> Any:
    from app.engines.analyzer import validate_report

    return validate_report({"vulnerabilities": [make_case()["finding"]]})[1][0]


def test_good_answer_passes(tmp_path: Path) -> None:
    result = ev.score_case(one_case(tmp_path), explanation())
    assert result.status == "pass" and result.problems == []


def test_missing_keyword_fails(tmp_path: Path) -> None:
    result = ev.score_case(
        one_case(tmp_path), explanation(explanation="Cookies are risky.", impact="Bad.", remediation_steps=["Fix it."])
    )
    assert result.status == "fail" and "missing" in result.problems[0]


def test_unsupported_claim_fails(tmp_path: Path) -> None:
    result = ev.score_case(one_case(tmp_path), explanation(impact="This enables SQL injection of the HttpOnly store."))
    assert result.status == "fail" and "unsupported claim: 'sql injection'" in result.problems


def test_phrase_match_is_whole_word() -> None:
    assert ev._contains("a sql problem", "sql")
    assert not ev._contains("mysqldump", "sql")


def test_thin_evidence_needs_limitations(tmp_path: Path) -> None:
    case = one_case(tmp_path, expect_limitations=True)
    assert ev.score_case(case, explanation()).status == "fail"
    assert ev.score_case(case, explanation(limitations="Evidence is thin.")).status == "pass"


# ---------- running ----------
def test_run_marks_rejected_and_continues(tmp_path: Path) -> None:
    cases = ev.load_cases(case_file(tmp_path, make_case("a"), make_case("b")))
    provider = FakeProvider("garbage", answer())
    results = ev.run_evaluation(cases, provider, min_interval=0)
    assert [r.status for r in results] == ["rejected", "pass"]


def test_provider_error_stops_and_marks_rest_not_run(tmp_path: Path) -> None:
    cases = ev.load_cases(case_file(tmp_path, make_case("a"), make_case("b"), make_case("c")))
    provider = FakeProvider(answer(), ai.AiProviderError("quota"), answer())
    results = ev.run_evaluation(cases, provider, min_interval=0)
    assert [r.status for r in results] == ["pass", "error", "not_run"]
    assert provider.calls == 2


def test_waits_between_calls(tmp_path: Path) -> None:
    cases = ev.load_cases(case_file(tmp_path, make_case("a"), make_case("b")))
    now = [0.0]
    sleeps: list[float] = []

    def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        now[0] += seconds

    ev.run_evaluation(cases, FakeProvider(answer()), min_interval=13.0, sleep=sleep, clock=lambda: now[0])
    assert sleeps == [13.0]


# ---------- summary and report ----------
def test_summary_rates() -> None:
    results = [
        ev.CaseResult("a", "pass"),
        ev.CaseResult("b", "fail", ["unsupported claim: 'x'"]),
        ev.CaseResult("c", "fail", ["missing: none of ['y']"]),
        ev.CaseResult("d", "rejected", ["guard"]),
        ev.CaseResult("e", "not_run"),
    ]
    s = ev.summarize(results)
    assert s["answered"] == 3 and s["pass_rate"] == 0.33 and s["unsupported_claim_rate"] == 0.33
    assert s["rejected"] == 1 and s["not_run"] == 1


def test_summary_with_no_answers() -> None:
    s = ev.summarize([ev.CaseResult("a", "error", ["x"])])
    assert s["pass_rate"] is None
    assert "No case received a usable answer" in ev.format_report([ev.CaseResult("a", "error", ["x"])])


def test_report_lists_problems() -> None:
    text = ev.format_report([ev.CaseResult("a", "fail", ["unsupported claim: 'x'"])])
    assert "FAIL" in text and "unsupported claim: 'x'" in text and "Pass rate: 0%" in text


# ---------- command line ----------
def test_main_prints_report_and_exit_code(
    tmp_path: Path, capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = case_file(tmp_path, make_case("a"))
    monkeypatch.setattr(ev, "create_provider", lambda: FakeProvider(answer()))
    assert ev.main(["--cases", str(path)]) == 0
    assert "PASS      a" in capsys.readouterr().out

    monkeypatch.setattr(ev, "create_provider", lambda: FakeProvider("garbage"))
    assert ev.main(["--cases", str(path), "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["rejected"] == 1


def test_main_without_key_exits_cleanly(
    tmp_path: Path, capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    assert ev.main(["--cases", str(case_file(tmp_path, make_case()))]) == 1
    assert "GEMINI_API_KEY" in capsys.readouterr().err


# ---------- negation: "not a confirmed vulnerability" is not a claim ----------
def test_negated_phrase_is_not_a_claim() -> None:
    assert not ev._claims("this is not a confirmed vulnerability", "confirmed vulnerability")
    assert not ev._claims("it isn't a confirmed vulnerability", "confirmed vulnerability")
    assert not ev._claims("there is no risk here", "risk")


def test_affirmed_phrase_is_a_claim() -> None:
    assert ev._claims("this is a confirmed vulnerability", "confirmed vulnerability")
    assert ev._claims("not good. the server is outdated", "outdated")  # negation too far away
    assert ev._claims("no risk? wrong: it is vulnerable", "vulnerable") is True


def test_negated_claim_passes_scoring_and_failure_shows_answer(tmp_path: Path) -> None:
    case = one_case(tmp_path, must_not_claim=["confirmed vulnerability"], must_mention=[["httponly"]])
    ok = ev.score_case(case, explanation(impact="This is not a confirmed vulnerability, only an HttpOnly gap."))
    assert ok.status == "pass"
    bad = ev.score_case(case, explanation(impact="This is a confirmed vulnerability in the HttpOnly flag."))
    assert bad.status == "fail"
    assert "confirmed vulnerability" in ev.format_report([bad]) and "AI said:" in ev.format_report([bad])
    