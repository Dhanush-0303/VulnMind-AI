"""CVSS v3.1 base-score support for VulnMind AI.

CVSS (Common Vulnerability Scoring System) rates how severe a specific
vulnerability is, from 0.0 to 10.0, using eight "base metrics" written as a
vector string, for example::

    CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N      ->  6.1 (Medium)

This module can:
    * turn a score into the official rating band (None/Low/Medium/High/Critical)
    * calculate the base score from a v3.1 vector (formulas from the FIRST
      CVSS v3.1 specification)

It does NOT replace VulnMind's internal severity scale; the two are kept apart.
Only base metrics are supported (no temporal/environmental metrics, no v4.0).
"""

from __future__ import annotations

import math

MAX_VECTOR_LENGTH = 200
PREFIX = "CVSS:3.1/"


class CvssError(ValueError):
    """The CVSS vector or score is invalid."""


# Metric weights from the CVSS v3.1 specification.
_ATTACK_VECTOR = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_ATTACK_COMPLEXITY = {"L": 0.77, "H": 0.44}
_PRIVILEGES_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PRIVILEGES_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_USER_INTERACTION = {"N": 0.85, "R": 0.62}
_SCOPE = {"U", "C"}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

_ALLOWED = {
    "AV": set(_ATTACK_VECTOR),
    "AC": set(_ATTACK_COMPLEXITY),
    "PR": set(_PRIVILEGES_UNCHANGED),
    "UI": set(_USER_INTERACTION),
    "S": _SCOPE,
    "C": set(_CIA),
    "I": set(_CIA),
    "A": set(_CIA),
}


def rating_from_score(score: float) -> str:
    """Official CVSS rating band for a 0.0-10.0 score."""
    if not 0.0 <= score <= 10.0:
        raise CvssError("CVSS score must be between 0.0 and 10.0.")
    if score == 0.0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def _roundup(value: float) -> float:
    """CVSS 'Roundup': smallest number with one decimal that is >= value."""
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def parse_vector(vector: str) -> dict[str, str]:
    """Check a CVSS v3.1 base vector and return its metrics as a dictionary."""
    if not isinstance(vector, str):
        raise CvssError("CVSS vector must be text.")
    text = vector.strip()
    if len(text) > MAX_VECTOR_LENGTH:
        raise CvssError("CVSS vector is too long.")
    if not text.startswith(PREFIX):
        raise CvssError("Only CVSS v3.1 vectors are supported (start with 'CVSS:3.1/').")

    metrics: dict[str, str] = {}
    for part in text[len(PREFIX):].split("/"):
        name, _, value = part.partition(":")
        if name not in _ALLOWED:
            raise CvssError(f"Unsupported or unknown CVSS metric: {name!r}.")
        if name in metrics:
            raise CvssError(f"CVSS metric {name} appears more than once.")
        if value not in _ALLOWED[name]:
            raise CvssError(f"Invalid value {value!r} for CVSS metric {name}.")
        metrics[name] = value

    missing = [name for name in _ALLOWED if name not in metrics]
    if missing:
        raise CvssError(f"CVSS vector is missing metric(s): {', '.join(missing)}.")
    return metrics


def calculate_base_score(vector: str) -> float:
    """Calculate the CVSS v3.1 base score (0.0-10.0) for a vector string."""
    m = parse_vector(vector)
    scope_changed = m["S"] == "C"

    iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss

    privileges = _PRIVILEGES_CHANGED if scope_changed else _PRIVILEGES_UNCHANGED
    exploitability = (
        8.22
        * _ATTACK_VECTOR[m["AV"]]
        * _ATTACK_COMPLEXITY[m["AC"]]
        * privileges[m["PR"]]
        * _USER_INTERACTION[m["UI"]]
    )

    if impact <= 0:
        return 0.0
    if scope_changed:
        return _roundup(min(1.08 * (impact + exploitability), 10.0))
    return _roundup(min(impact + exploitability, 10.0))
