"""Vulnerability analysis engine for VulnMind AI.

Responsibilities (all deterministic, no AI involved):
    1. Load a JSON vulnerability report from disk.
    2. Validate the report structure and every vulnerability field.
    3. Classify severity and assign an internal risk score.
    4. Prioritize (sort) findings.
    5. Generate a security summary.

NOTE: The scores below are internal prioritization values.
They are NOT official CVSS scores.
"""

from __future__ import annotations

import json
import logging
import math
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from app.core.cvss import CvssError, calculate_base_score, rating_from_score
from app.core.cwe import CweEntry, lookup as lookup_cwe

logger = logging.getLogger(__name__)

# Reports from untrusted sources can be huge; refuse anything above this size.
MAX_REPORT_SIZE_BYTES: int = 5 * 1024 * 1024  # 5 MB
MAX_TEXT_LENGTH: int = 5000
# Optional fields: a finding is valid without them.
CONFIDENCE_LEVELS: tuple[str, ...] = ("Low", "Medium", "High", "Confirmed")
# Used only to order findings of the same severity. A finding with no stated
# confidence ranks below one explicitly rated Low: evidenced findings come first.
CONFIDENCE_RANK: dict[str, int] = {"": 0, "Low": 1, "Medium": 2, "High": 3, "Confirmed": 4}
_CWE_RE = re.compile(r"^(?:CWE-)?(\d{1,5})$", re.IGNORECASE)
REQUIRED_FIELDS: tuple[str, ...] = (
    "id",
    "title",
    "severity",
    "description",
    "affected_asset",
)


# --------------------------------------------------------------------------
# Custom exceptions
# --------------------------------------------------------------------------
class AnalyzerError(Exception):
    """Base class for all analyzer errors."""


class ReportLoadError(AnalyzerError):
    """The report file could not be found, read or parsed."""


class ReportValidationError(AnalyzerError):
    """The report was loaded, but its structure or contents are invalid."""


# --------------------------------------------------------------------------
# Severity model
# --------------------------------------------------------------------------
class Severity(Enum):
    """Severity levels. The value is the internal risk score."""

    CRITICAL = 10
    HIGH = 7
    MEDIUM = 4
    LOW = 1
    INFO = 0

    @classmethod
    def from_string(cls, raw: str) -> "Severity":
        """Convert text such as 'critical' or ' High ' into a Severity.

        Raises:
            ReportValidationError: if the text is not a known severity.
        """
        key = raw.strip().upper()
        try:
            return cls[key]
        except KeyError:
            valid = ", ".join(member.name.title() for member in cls)
            raise ReportValidationError(
                f"Unknown severity '{raw}'. Valid values: {valid}."
            ) from None


@dataclass(frozen=True)
class Vulnerability:
    """A single validated vulnerability finding."""

    id: str
    title: str
    severity: Severity
    description: str
    affected_asset: str
    # Optional details (empty string = not provided by the source).
    evidence: str = ""
    confidence: str = ""  # Low, Medium, High or Confirmed
    cwe_id: str = ""  # normalized, for example "CWE-79"
    recommendation: str = ""
    # Optional CVSS data. Kept separate from the internal severity scale.
    cvss_score: float | None = None  # 0.0 - 10.0
    cvss_vector: str = ""  # CVSS v3.1 base vector

    @property
    def cvss_rating(self) -> str:
        """Official CVSS band (None/Low/Medium/High/Critical); '' if no score."""
        return rating_from_score(self.cvss_score) if self.cvss_score is not None else ""

    @property
    def needs_review(self) -> bool:
        """True for a Critical/High finding whose confidence is explicitly Low.

        A serious claim with weak evidence is exactly where a false positive
        costs the most time, so a human should check it first.
        """
        return self.severity in (Severity.CRITICAL, Severity.HIGH) and self.confidence == "Low"

    @property
    def risk_score(self) -> int:
        """Deterministic internal risk score derived from severity."""
        return self.severity.value

    @property
    def cwe_entry(self) -> CweEntry | None:
        """Official CWE name and link from our local table (None if unknown).

        Derived from `cwe_id`, never read from the input file, so a report
        cannot supply its own (possibly misleading) CWE description.
        """
        return lookup_cwe(self.cwe_id) if self.cwe_id else None

    def to_dict(self) -> dict[str, Any]:
        """Convert to a plain dictionary that can be written as JSON.

        Optional fields are included only when they have a value.
        """
        data: dict[str, Any] = {
            "id": self.id,
            "title": self.title,
            "severity": self.severity.name.title(),
            "risk_score": self.risk_score,
            "description": self.description,
            "affected_asset": self.affected_asset,
        }
        for name in ("evidence", "confidence", "cwe_id", "recommendation"):
            value = getattr(self, name)
            if value:
                data[name] = value
        if self.needs_review:
            data["needs_manual_review"] = True
        entry = self.cwe_entry
        if entry:
            data["cwe_name"] = entry.name
            data["cwe_url"] = entry.url
        if self.cvss_score is not None:
            data["cvss_score"] = self.cvss_score
            data["cvss_rating"] = self.cvss_rating
            if self.cvss_vector:
                data["cvss_vector"] = self.cvss_vector
        return data


@dataclass
class AnalysisResult:
    """Everything the analyzer produces for one report."""

    metadata: dict[str, str]
    vulnerabilities: list[Vulnerability]
    summary: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert the whole result to a JSON-friendly dictionary."""
        return {
            "metadata": self.metadata,
            "summary": self.summary,
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
        }


# --------------------------------------------------------------------------
# Step 1: loading
# --------------------------------------------------------------------------
def load_report(path: str | Path) -> dict[str, Any]:
    """Load a JSON report from disk and return it as a dictionary.

    Raises:
        ReportLoadError: for missing file, wrong type, too large, bad JSON.
    """
    file_path = Path(path)

    if not file_path.is_file():
        raise ReportLoadError(f"Report file not found: {file_path}")
    if file_path.suffix.lower() != ".json":
        raise ReportLoadError(f"Report must be a .json file: {file_path.name}")
    if file_path.stat().st_size > MAX_REPORT_SIZE_BYTES:
        raise ReportLoadError(
            f"Report is larger than {MAX_REPORT_SIZE_BYTES // (1024 * 1024)} MB."
        )

    try:
        with file_path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
    except json.JSONDecodeError as exc:
        raise ReportLoadError(f"Invalid JSON in {file_path.name}: {exc}") from exc
    except (OSError, UnicodeDecodeError) as exc:
        raise ReportLoadError(f"Could not read {file_path.name}: {exc}") from exc

    logger.info("Loaded report %s", file_path.name)
    return data


# --------------------------------------------------------------------------
# Step 2: validation
# --------------------------------------------------------------------------
def _clean_text(value: Any, field_name: str, index: int) -> str:
    """Return a stripped string or raise if the value is not usable text."""
    if not isinstance(value, str):
        raise ReportValidationError(
            f"Vulnerability #{index}: '{field_name}' must be text."
        )
    cleaned = value.strip()
    if not cleaned:
        raise ReportValidationError(
            f"Vulnerability #{index}: '{field_name}' must not be empty."
        )
    if len(cleaned) > MAX_TEXT_LENGTH:
        raise ReportValidationError(
            f"Vulnerability #{index}: '{field_name}' is longer than "
            f"{MAX_TEXT_LENGTH} characters."
        )
    return cleaned


def _optional_text(item: dict[str, Any], field_name: str, index: int) -> str:
    """Read an optional text field: missing, null or blank means 'not provided'."""
    value = item.get(field_name)
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ReportValidationError(
            f"Vulnerability #{index}: '{field_name}' must be text."
        )
    cleaned = value.strip()
    if len(cleaned) > MAX_TEXT_LENGTH:
        raise ReportValidationError(
            f"Vulnerability #{index}: '{field_name}' is longer than "
            f"{MAX_TEXT_LENGTH} characters."
        )
    return cleaned


def _normalize_confidence(raw: str, index: int) -> str:
    """'high' -> 'High'. Blank stays blank. Unknown values are rejected."""
    if not raw:
        return ""
    for level in CONFIDENCE_LEVELS:
        if raw.lower() == level.lower():
            return level
    raise ReportValidationError(
        f"Vulnerability #{index}: unknown confidence '{raw}'. "
        f"Valid values: {', '.join(CONFIDENCE_LEVELS)}."
    )


def _normalize_cwe(raw: str, index: int) -> str:
    """'79', 'cwe-79' and 'CWE-79' all become 'CWE-79'."""
    if not raw:
        return ""
    match = _CWE_RE.match(raw)
    if not match or int(match.group(1)) == 0:
        raise ReportValidationError(
            f"Vulnerability #{index}: invalid CWE id '{raw}' (expected like 'CWE-79')."
        )
    return f"CWE-{int(match.group(1))}"


def _parse_cvss(item: dict[str, Any], index: int) -> tuple[float | None, str]:
    """Validate the optional cvss_score / cvss_vector pair.

    * score only  -> used as given (0.0-10.0)
    * vector only -> score is calculated from the vector
    * both        -> must agree, otherwise the report is rejected
    """
    prefix = f"Vulnerability #{index}:"
    raw_score = item.get("cvss_score")
    vector = _optional_text(item, "cvss_vector", index)

    score: float | None = None
    if raw_score is not None and raw_score != "":
        if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float, str)):
            raise ReportValidationError(f"{prefix} 'cvss_score' must be a number.")
        try:
            score = float(raw_score)
        except ValueError:
            raise ReportValidationError(f"{prefix} 'cvss_score' must be a number.") from None
        if not math.isfinite(score) or not 0.0 <= score <= 10.0:
            raise ReportValidationError(f"{prefix} 'cvss_score' must be between 0.0 and 10.0.")
        score = round(score, 1)

    if vector:
        try:
            calculated = calculate_base_score(vector)
        except CvssError as exc:
            raise ReportValidationError(f"{prefix} {exc}") from exc
        if score is None:
            score = calculated
        elif score != calculated:
            raise ReportValidationError(
                f"{prefix} cvss_score {score} does not match its vector (calculated {calculated})."
            )
    return score, vector.strip()


def validate_vulnerability(item: Any, index: int) -> Vulnerability:
    """Validate one raw vulnerability entry and convert it to a dataclass."""
    if not isinstance(item, dict):
        raise ReportValidationError(f"Vulnerability #{index} must be an object.")

    missing = [name for name in REQUIRED_FIELDS if name not in item]
    if missing:
        raise ReportValidationError(
            f"Vulnerability #{index} is missing field(s): {', '.join(missing)}."
        )

    severity_raw = _clean_text(item["severity"], "severity", index)
    cvss_score, cvss_vector = _parse_cvss(item, index)
    return Vulnerability(
        id=_clean_text(item["id"], "id", index),
        title=_clean_text(item["title"], "title", index),
        severity=Severity.from_string(severity_raw),
        description=_clean_text(item["description"], "description", index),
        affected_asset=_clean_text(item["affected_asset"], "affected_asset", index),
        evidence=_optional_text(item, "evidence", index),
        confidence=_normalize_confidence(_optional_text(item, "confidence", index), index),
        cwe_id=_normalize_cwe(_optional_text(item, "cwe_id", index), index),
        recommendation=_optional_text(item, "recommendation", index),
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
    )


def validate_report(data: Any) -> tuple[dict[str, str], list[Vulnerability]]:
    """Validate the whole report.

    Expected shape:
        {
          "scan_metadata": {"target": "...", "scan_date": "...", "scanner": "..."},
          "vulnerabilities": [ {id, title, severity, description, affected_asset,
                                  optional: evidence, confidence, cwe_id,
                                  recommendation, cvss_score, cvss_vector} ]
        }

    Returns:
        (metadata, list of validated Vulnerability objects)
    """
    if not isinstance(data, dict):
        raise ReportValidationError("Report root must be a JSON object.")

    metadata_raw = data.get("scan_metadata", {})
    if not isinstance(metadata_raw, dict):
        raise ReportValidationError("'scan_metadata' must be an object.")
    # Keep only simple text values; ignore anything unexpected.
    metadata = {
        str(key): str(value)
        for key, value in metadata_raw.items()
        if isinstance(value, (str, int, float))
    }

    if "vulnerabilities" not in data:
        raise ReportValidationError("Report is missing the 'vulnerabilities' list.")
    raw_items = data["vulnerabilities"]
    if not isinstance(raw_items, list):
        raise ReportValidationError("'vulnerabilities' must be a list.")

    vulnerabilities: list[Vulnerability] = []
    seen_ids: set[str] = set()
    for index, item in enumerate(raw_items, start=1):
        vuln = validate_vulnerability(item, index)
        if vuln.id in seen_ids:
            raise ReportValidationError(f"Duplicate vulnerability id: '{vuln.id}'.")
        seen_ids.add(vuln.id)
        vulnerabilities.append(vuln)

    return metadata, vulnerabilities


# --------------------------------------------------------------------------
# Step 3: prioritization
# --------------------------------------------------------------------------
def prioritize(vulnerabilities: list[Vulnerability]) -> list[Vulnerability]:
    """Sort findings, most important first.

    Order of rules (each one only breaks ties left by the previous one):
        1. Internal severity score (Critical ... Info). This always wins.
        2. Confidence (Confirmed, High, Medium, Low, not stated).
        3. CVSS score, highest first (findings without CVSS come last).
        4. Title, alphabetically, so the order is always repeatable.

    Returns a new list; the input list is not modified.
    """
    return sorted(
        vulnerabilities,
        key=lambda v: (
            -v.risk_score,
            -CONFIDENCE_RANK[v.confidence],
            -(v.cvss_score if v.cvss_score is not None else -1.0),
            v.title.lower(),
        ),
    )


# --------------------------------------------------------------------------
# Step 4: summary
# --------------------------------------------------------------------------
def overall_risk_level(vulnerabilities: list[Vulnerability]) -> str:
    """Overall rating = the worst severity present ('None' if no findings)."""
    if not vulnerabilities:
        return "None"
    worst = max(vulnerabilities, key=lambda v: v.risk_score)
    return worst.severity.name.title()


def generate_summary(vulnerabilities: list[Vulnerability]) -> dict[str, Any]:
    """Build a deterministic security summary dictionary."""
    counts = {severity.name.title(): 0 for severity in Severity}
    for vuln in vulnerabilities:
        counts[vuln.severity.name.title()] += 1

    total_score = sum(v.risk_score for v in vulnerabilities)
    level = overall_risk_level(vulnerabilities)
    total = len(vulnerabilities)
    review_count = sum(1 for v in vulnerabilities if v.needs_review)

    if total == 0:
        text = "No vulnerabilities were reported."
    else:
        text = (
            f"{total} finding(s) reported. Overall risk level: {level}. "
            f"Critical: {counts['Critical']}, High: {counts['High']}, "
            f"Medium: {counts['Medium']}, Low: {counts['Low']}, "
            f"Info: {counts['Info']}."
        )

    return {
        "total_findings": total,
        "severity_counts": counts,
        "total_risk_score": total_score,
        "overall_risk_level": level,
        "needs_manual_review": review_count,
        "text": text,
    }


# --------------------------------------------------------------------------
# Public entry point
# --------------------------------------------------------------------------
def analyze_report(path: str | Path) -> AnalysisResult:
    """Run the full pipeline: load -> validate -> prioritize -> summarize."""
    logger.info("Analysis started for %r", str(path))
    return analyze_data(load_report(path))


def analyze_data(data: Any) -> AnalysisResult:
    """Validate, prioritize and summarize an already-loaded report dictionary.

    Both JSON reports and parsed scanner output (such as Nmap) go through here,
    so there is exactly one validation path for every data source.
    """
    metadata, vulnerabilities = validate_report(data)
    ordered = prioritize(vulnerabilities)
    summary = generate_summary(ordered)
    logger.info(
        "Analysis finished: %d finding(s), overall risk %s",
        summary["total_findings"],
        summary["overall_risk_level"],
    )
    return AnalysisResult(metadata=metadata, vulnerabilities=ordered, summary=summary)
