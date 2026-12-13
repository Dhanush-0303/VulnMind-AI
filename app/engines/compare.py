"""Compare two saved analyses (Phase 10, Day 27).

Pure functions: no database, no network. A finding in both analyses means the
same title and affected asset, ignoring capital letters and extra spaces.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

MATCHING_RULE = (
    "Findings match when title and affected asset are the same, ignoring capital letters "
    "and extra spaces. Repeated pairs match in order. A match with a different severity "
    "is reported as severity_changed."
)


def _severity_name(value: Any) -> str:
    if isinstance(value, dict):
        return str(value.get("name", ""))
    return str(value or "")


def _text(value: Any) -> str:
    return " ".join(str(value or "").lower().split())


def _index(record: dict[str, Any]) -> dict[tuple[str, str, int], dict[str, Any]]:
    """Findings keyed by (title, asset, occurrence number), in report order."""
    findings = record.get("vulnerabilities")
    if not isinstance(findings, list):
        findings = []
    seen: Counter[tuple[str, str]] = Counter()
    indexed: dict[tuple[str, str, int], dict[str, Any]] = {}
    for item in findings:
        if not isinstance(item, dict):
            continue
        base = (_text(item.get("title")), _text(item.get("affected_asset")))
        seen[base] += 1
        indexed[(base[0], base[1], seen[base])] = item
    return indexed


def _brief(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "title": str(item.get("title") or ""),
        "affected_asset": str(item.get("affected_asset") or ""),
        "severity": _severity_name(item.get("severity")),
        "cwe_id": item.get("cwe_id"),
    }


def _score(record: dict[str, Any]) -> int | None:
    summary = record.get("summary")
    if isinstance(summary, dict):
        value = summary.get("total_risk_score")
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    return None


def _meta(record: dict[str, Any]) -> dict[str, Any]:
    summary = record.get("summary") if isinstance(record.get("summary"), dict) else {}
    return {
        "analysis_id": record.get("analysis_id"),
        "created_at": record.get("created_at"),
        "overall_risk_level": summary.get("overall_risk_level"),
    }


def compare_analyses(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """What changed from the baseline (older) analysis to the current (newer) one."""
    before, after = _index(baseline), _index(current)

    new = [_brief(item) for key, item in after.items() if key not in before]
    fixed = [_brief(item) for key, item in before.items() if key not in after]
    unchanged: list[dict[str, Any]] = []
    severity_changed: list[dict[str, Any]] = []
    for key, item in after.items():
        if key not in before:
            continue
        was, now = _severity_name(before[key].get("severity")), _severity_name(item.get("severity"))
        if was == now:
            unchanged.append(_brief(item))
        else:
            brief = _brief(item)
            severity_changed.append(
                {
                    "title": brief["title"],
                    "affected_asset": brief["affected_asset"],
                    "severity_before": was,
                    "severity_after": now,
                }
            )

    base_score, current_score = _score(baseline), _score(current)
    return {
        "baseline": _meta(baseline),
        "current": _meta(current),
        "matching_rule": MATCHING_RULE,
        "summary": {
            "baseline_total": len(before),
            "current_total": len(after),
            "new": len(new),
            "fixed": len(fixed),
            "unchanged": len(unchanged),
            "severity_changed": len(severity_changed),
            "risk_score_change": (
                current_score - base_score if base_score is not None and current_score is not None else None
            ),
        },
        "new": new,
        "fixed": fixed,
        "unchanged": unchanged,
        "severity_changed": severity_changed,
    }
