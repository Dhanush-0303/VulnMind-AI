"""OWASP ZAP JSON parser for VulnMind AI.

Converts a ZAP "Traditional JSON Report" into the common report format used by
app/engines/analyzer.py:

    {"scan_metadata": {...}, "vulnerabilities": [ {...}, ... ]}

Design rules:
    * ZAP groups every alert type with all the URLs it affects. We create ONE
      finding per alert type per site (so 50 URLs missing the same header give
      one finding, not 50) and list a few example URLs.
    * Duplicate alerts (same alert type + site) are merged; identical
      instances are counted once.
    * ZAP alerts marked "False Positive" are skipped.
    * All text is untrusted: HTML tags are removed, control and invisible
      characters are stripped, lengths are capped. The result is PLAIN TEXT;
      anything that displays it in a web page must escape it.
    * Every scanned site must be inside the authorized scope, otherwise the
      whole report is refused.
    * ZAP has no "Critical" level; its High maps to our High.
"""

from __future__ import annotations

import html
import logging
import re
import unicodedata
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from app.core.scope import AuthorizedScope, ScopeError
from app.engines.analyzer import MAX_TEXT_LENGTH, AnalyzerError, load_report

logger = logging.getLogger(__name__)

MAX_SITES = 100
MAX_ALERTS = 5000
MAX_EXAMPLE_URLS = 5

RISK_TO_SEVERITY = {"3": "High", "2": "Medium", "1": "Low", "0": "Info"}
CONFIDENCE_NAMES = {
    "0": "False Positive",
    "1": "Low",
    "2": "Medium",
    "3": "High",
    "4": "User Confirmed",
}

_TAG_RE = re.compile(r"<[^>]*>")
_ID_UNSAFE = re.compile(r"[^A-Za-z0-9._-]")


class ZapParseError(AnalyzerError):
    """The ZAP report is malformed or out of scope."""


def is_zap_report(data: Any) -> bool:
    """True if a loaded JSON document looks like a ZAP report."""
    return isinstance(data, dict) and "site" in data and "vulnerabilities" not in data


def _plain(value: Any, limit: int) -> str:
    """Single-line printable text, cut to `limit`. Nothing else is changed.

    Used for URLs and evidence, which are raw strings and must not be altered
    (an XSS payload such as '<script>' is exactly what the evidence shows).
    """
    if value is None:
        return ""
    # Control (Cc), format/invisible (Cf, e.g. right-to-left override) and
    # other 'C' category characters become spaces; then whitespace collapses.
    text = "".join(
        " " if unicodedata.category(ch).startswith("C") else ch for ch in str(value)
    )
    return " ".join(text.split())[:limit]


def _clean_text(value: Any, limit: int) -> str:
    """Like _plain, but first removes HTML tags and entities.

    Used for ZAP's name, description and solution, which are HTML snippets.
    """
    if value is None:
        return ""
    return _plain(html.unescape(_TAG_RE.sub(" ", str(value))), limit)


def _code(value: Any) -> str:
    """ZAP writes codes as text ('3') or numbers (3); normalize to text."""
    return str(value).strip() if value is not None else ""


def _site_host(site: dict[str, Any]) -> str:
    host = _clean_text(site.get("@host"), 253)
    if not host:
        host = urlparse(_clean_text(site.get("@name"), 2000)).hostname or ""
    if not host:
        raise ZapParseError("A site in the report has no host.")
    return host


def _collect_alert(alert: Any, site_key: str, store: dict[str, dict[str, Any]]) -> None:
    """Add one raw alert to `store`, merging duplicates."""
    if not isinstance(alert, dict):
        raise ZapParseError("Each alert must be an object.")

    risk = _code(alert.get("riskcode"))
    if risk not in RISK_TO_SEVERITY:
        raise ZapParseError(f"Unknown ZAP risk code: {risk!r}.")

    confidence = _code(alert.get("confidence"))
    if confidence == "0":
        logger.info("Skipping false-positive alert %r", alert.get("name"))
        return

    name = _clean_text(alert.get("name") or alert.get("alert"), 200)
    if not name:
        raise ZapParseError("An alert has no name.")
    ref = _ID_UNSAFE.sub("_", _clean_text(alert.get("alertRef") or alert.get("pluginid") or name, 60))
    finding_id = f"ZAP-{ref}-{site_key}"

    entry = store.setdefault(
        finding_id,
        {
            "name": name,
            "severity": RISK_TO_SEVERITY[risk],
            "confidence": CONFIDENCE_NAMES.get(confidence, "Unknown"),
            "desc": _clean_text(alert.get("desc"), 1500),
            "solution": _clean_text(alert.get("solution"), 600),
            "cwe": _code(alert.get("cweid")),
            "instances": {},
        },
    )

    instances = alert.get("instances", [])
    if not isinstance(instances, list):
        raise ZapParseError("Alert 'instances' must be a list.")
    for instance in instances:
        if not isinstance(instance, dict):
            raise ZapParseError("Each alert instance must be an object.")
        uri = _plain(instance.get("uri"), 300)
        method = _plain(instance.get("method"), 10)
        param = _plain(instance.get("param"), 100)
        key = (method, uri, param)  # identical instances are stored once
        if key not in entry["instances"]:
            entry["instances"][key] = _plain(instance.get("evidence"), 200)


def _build_finding(finding_id: str, entry: dict[str, Any], site_name: str) -> dict[str, str]:
    """Turn merged alert data into a finding dictionary."""
    instances: dict[tuple[str, str, str], str] = entry["instances"]
    uris = sorted({uri for (_, uri, _) in instances if uri})

    parts = [entry["desc"] or entry["name"] + "."]
    parts.append(f"ZAP confidence: {entry['confidence']}.")
    evidence = next((ev for ev in instances.values() if ev), "")
    if evidence:
        parts.append(f'Evidence: "{evidence}".')
    if uris:
        shown = ", ".join(uris[:MAX_EXAMPLE_URLS])
        more = f" (+{len(uris) - MAX_EXAMPLE_URLS} more)" if len(uris) > MAX_EXAMPLE_URLS else ""
        parts.append(f"Seen at {len(uris)} URL(s): {shown}{more}.")
    if entry["solution"]:
        parts.append(f"Recommended fix: {entry['solution']}")
    if entry["cwe"].isdigit() and int(entry["cwe"]) > 0:
        parts.append(f"CWE-{entry['cwe']}.")

    return {
        "id": finding_id,
        "title": entry["name"],
        "severity": entry["severity"],
        "description": " ".join(parts)[: MAX_TEXT_LENGTH - 500],
        "affected_asset": uris[0] if len(uris) == 1 else site_name,
    }


def _scan_date(data: dict[str, Any]) -> str | None:
    try:
        return parsedate_to_datetime(str(data.get("@generated", ""))).date().isoformat()
    except (TypeError, ValueError):
        return None


def parse_zap_data(data: Any, scope: AuthorizedScope | None = None) -> dict[str, Any]:
    """Convert an already-loaded ZAP report dictionary to the common format.

    Raises:
        ZapParseError: for malformed or out-of-scope reports.
    """
    if not is_zap_report(data):
        raise ZapParseError("Not a ZAP report (no 'site' list found).")

    sites = data["site"]
    if isinstance(sites, dict):
        sites = [sites]
    if not isinstance(sites, list):
        raise ZapParseError("'site' must be a list.")
    if len(sites) > MAX_SITES:
        raise ZapParseError(f"Report has more than {MAX_SITES} sites.")

    findings: list[dict[str, str]] = []
    site_names: list[str] = []

    for site in sites:
        if not isinstance(site, dict):
            raise ZapParseError("Each site must be an object.")
        host = _site_host(site)
        if scope is not None:
            try:
                scope.check_target(host)
            except ScopeError as exc:
                raise ZapParseError(
                    f"Site {host!r} is not in the authorized scope. Report refused."
                ) from exc

        site_name = _clean_text(site.get("@name"), 300) or host
        site_key = _ID_UNSAFE.sub("_", f"{host}-{_code(site.get('@port')) or '0'}")
        site_names.append(site_name)

        alerts = site.get("alerts", [])
        if not isinstance(alerts, list):
            raise ZapParseError("Site 'alerts' must be a list.")
        if len(alerts) > MAX_ALERTS:
            raise ZapParseError(f"Site has more than {MAX_ALERTS} alerts.")

        store: dict[str, dict[str, Any]] = {}
        for alert in alerts:
            _collect_alert(alert, site_key, store)
        findings.extend(_build_finding(fid, entry, site_name) for fid, entry in store.items())
        if len(findings) > MAX_ALERTS:
            raise ZapParseError(f"Report has more than {MAX_ALERTS} findings.")

    metadata = {
        "target": ", ".join(site_names[:5]),
        "scanner": "OWASP ZAP " + _clean_text(data.get("@version"), 20),
    }
    scan_date = _scan_date(data)
    if scan_date:
        metadata["scan_date"] = scan_date

    logger.info("Parsed ZAP report: %d site(s), %d finding(s)", len(site_names), len(findings))
    return {"scan_metadata": metadata, "vulnerabilities": findings}


def parse_zap_json(path: str | Path, scope: AuthorizedScope | None = None) -> dict[str, Any]:
    """Load a ZAP JSON file (size and type checked) and convert it."""
    return parse_zap_data(load_report(path), scope)
