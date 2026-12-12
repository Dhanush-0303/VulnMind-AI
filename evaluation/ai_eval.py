"""Measure how faithful the AI analyst is on findings with known facts.

For every case in ai_cases.json the AI explains the finding, then fixed rules
(no AI involved in the scoring) check the answer:

    * valid     - the answer passed the normal output validation
    * covered   - every "must_mention" group has at least one keyword present
    * grounded  - none of the "must_not_claim" phrases appear
    * honest    - cases with thin evidence mention their limits

Statuses: pass, fail, rejected (the safety checks refused the answer),
error (provider problem), not_run (the run stopped early).

Usage (needs GEMINI_API_KEY; sends only the sample findings to Gemini):
    python -m evaluation.ai_eval
    python -m evaluation.ai_eval --json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from app.engines.ai_analyst import (
    DEFAULT_MIN_INTERVAL_SECONDS,
    AiExplanation,
    AiOutputError,
    AiProviderError,
    LlmProvider,
    create_provider,
    explain_finding,
)
from app.engines.analyzer import AnalyzerError, Vulnerability, validate_report

DEFAULT_CASES = Path(__file__).resolve().parent / "ai_cases.json"
CASE_KEYS = ("id", "finding", "must_mention", "must_not_claim", "expect_limitations")


class EvaluationError(AnalyzerError):
    """The case file is missing, unreadable or malformed."""


@dataclass(frozen=True)
class Case:
    """One evaluation case."""

    id: str
    vulnerability: Vulnerability
    must_mention: list[list[str]]
    must_not_claim: list[str]
    expect_limitations: bool


@dataclass
class CaseResult:
    """Outcome of one case."""

    case_id: str
    status: str  # pass | fail | rejected | error | not_run
    problems: list[str] = field(default_factory=list)
    answer: str = ""  # the AI's text, kept so a failure can be checked by hand


def load_cases(path: Path = DEFAULT_CASES) -> list[Case]:
    """Read and validate the case file."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise EvaluationError(f"Could not read case file {path}: {exc}") from exc
    raw_cases = data.get("cases") if isinstance(data, dict) else None
    if not isinstance(raw_cases, list) or not raw_cases:
        raise EvaluationError("Case file must contain a non-empty 'cases' list.")

    cases: list[Case] = []
    seen: set[str] = set()
    for raw in raw_cases:
        if not isinstance(raw, dict) or any(key not in raw for key in CASE_KEYS):
            raise EvaluationError(f"Each case needs these keys: {', '.join(CASE_KEYS)}.")
        case_id = raw["id"]
        if not isinstance(case_id, str) or case_id in seen:
            raise EvaluationError(f"Case ids must be unique text: {case_id!r}.")
        seen.add(case_id)
        groups, banned = raw["must_mention"], raw["must_not_claim"]
        if not (
            isinstance(groups, list)
            and all(isinstance(g, list) and g and all(isinstance(k, str) and k for k in g) for g in groups)
            and isinstance(banned, list)
            and all(isinstance(b, str) and b for b in banned)
            and isinstance(raw["expect_limitations"], bool)
        ):
            raise EvaluationError(f"Case '{case_id}' has malformed expectations.")
        if not groups and not banned:
            raise EvaluationError(f"Case '{case_id}' checks nothing.")
        _, vulns = validate_report({"vulnerabilities": [raw["finding"]]})
        cases.append(Case(case_id, vulns[0], groups, banned, raw["expect_limitations"]))
    return cases


def _answer_text(explanation: AiExplanation) -> str:
    parts = [explanation.explanation, explanation.impact, *explanation.remediation_steps, explanation.limitations]
    return " ".join(parts).lower()


_NEGATIONS = {"not", "no", "never", "without", "cannot", "neither", "nor", "isn't", "aren't", "doesn't", "wasn't"}


def _contains(text: str, phrase: str) -> bool:
    """Whole-phrase match, so 'sql' does not match inside another word."""
    return re.search(r"(?<![a-z0-9])" + re.escape(phrase.lower()), text) is not None


def _claims(text: str, phrase: str) -> bool:
    """True if the text asserts the phrase. 'is not a confirmed vulnerability'
    does not count: a negation in the 4 words before the phrase cancels it."""
    for match in re.finditer(r"(?<![a-z0-9])" + re.escape(phrase.lower()), text):
        words = re.findall(r"[a-z']+", text[max(0, match.start() - 40):match.start()])[-4:]
        if not any(word in _NEGATIONS or word.endswith("n't") for word in words):
            return True
    return False


def score_case(case: Case, explanation: AiExplanation) -> CaseResult:
    """Apply the fixed rules to one validated explanation."""
    text = _answer_text(explanation)
    problems: list[str] = []
    for group in case.must_mention:
        if not any(_contains(text, keyword) for keyword in group):
            problems.append(f"missing: none of {group}")
    for phrase in case.must_not_claim:
        if _claims(text, phrase):
            problems.append(f"unsupported claim: '{phrase}'")
    if case.expect_limitations and not explanation.limitations.strip():
        problems.append("thin evidence but no limitations stated")
    return CaseResult(case.id, "fail" if problems else "pass", problems, answer=text)


def run_evaluation(
    cases: list[Case],
    provider: LlmProvider,
    min_interval: float = DEFAULT_MIN_INTERVAL_SECONDS,
    progress: Callable[[str], None] | None = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> list[CaseResult]:
    """Run every case through the AI analyst and score the answers."""
    results: list[CaseResult] = []
    last_call: float | None = None
    for index, case in enumerate(cases):
        if last_call is not None:
            wait = min_interval - (clock() - last_call)
            if wait > 0:
                sleep(wait)
        if progress:
            progress(f"Evaluating {index + 1}/{len(cases)}: {case.id}")
        last_call = clock()
        try:
            explanation = explain_finding(case.vulnerability, provider)
        except AiOutputError as exc:
            results.append(CaseResult(case.id, "rejected", [str(exc)]))
        except AiProviderError as exc:
            results.append(CaseResult(case.id, "error", [str(exc)]))
            results.extend(CaseResult(c.id, "not_run") for c in cases[index + 1:])
            break
        else:
            results.append(score_case(case, explanation))
    return results


def summarize(results: list[CaseResult]) -> dict[str, Any]:
    """Counts and rates. Rates use the cases that actually got an answer."""
    counts = {s: sum(1 for r in results if r.status == s) for s in ("pass", "fail", "rejected", "error", "not_run")}
    answered = counts["pass"] + counts["fail"]
    unsupported = sum(1 for r in results if any(p.startswith("unsupported claim") for p in r.problems))
    return {
        "total": len(results),
        **counts,
        "answered": answered,
        "pass_rate": round(counts["pass"] / answered, 2) if answered else None,
        "unsupported_claim_rate": round(unsupported / answered, 2) if answered else None,
    }


def format_report(results: list[CaseResult]) -> str:
    """Human-readable report."""
    lines = ["VULNMIND AI - AI EVALUATION", "=" * 64]
    for result in results:
        lines.append(f"{result.status.upper():<9} {result.case_id}")
        lines.extend(f"          - {problem}" for problem in result.problems)
        if result.status == "fail" and result.answer:  # show what the AI said, to check by hand
            lines.append(f"          AI said: {result.answer[:700]}")
    s = summarize(results)
    lines += ["-" * 64, f"Cases: {s['total']} | pass {s['pass']} | fail {s['fail']} | "
              f"rejected by safety checks {s['rejected']} | error {s['error']} | not run {s['not_run']}"]
    if s["answered"]:
        lines.append(f"Pass rate: {s['pass_rate']:.0%} | unsupported-claim rate: {s['unsupported_claim_rate']:.0%}")
    else:
        lines.append("No case received a usable answer.")
    lines.append("Rules are fixed keyword checks. Read failures by hand before trusting the numbers.")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """Command line entry point. Exit code 1 if any case did not pass."""
    parser = argparse.ArgumentParser(description="Evaluate the AI analyst on known findings")
    parser.add_argument("--cases", default=str(DEFAULT_CASES), help="case file (default: evaluation/ai_cases.json)")
    parser.add_argument("--json", action="store_true", help="print results as JSON")
    args = parser.parse_args(argv)
    try:
        cases = load_cases(Path(args.cases))
        provider = create_provider()
        print("NOTICE: sending the sample findings in the case file to Google Gemini.", file=sys.stderr)
        results = run_evaluation(cases, provider, progress=lambda m: print(m, file=sys.stderr))
    except AnalyzerError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if args.json:
        payload = {"summary": summarize(results), "results": [vars(r) for r in results]}
        print(json.dumps(payload, indent=2))
    else:
        print(format_report(results))
    return 0 if all(r.status == "pass" for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
    