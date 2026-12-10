"""Local CWE (Common Weakness Enumeration) reference data.

A CWE id such as ``CWE-79`` names a *category of weakness* (here: cross-site
scripting). It is NOT a CVE (a specific flaw in a specific product) and it is
NOT a severity score.

This table is deliberately small, local and deterministic: VulnMind AI never
asks an AI model what a CWE means. Unknown ids are simply left unexplained.
Names follow the official MITRE CWE list (https://cwe.mitre.org). Names are
occasionally reworded between CWE releases, so check cwe.mitre.org when you
add or update an entry.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_CWE_RE = re.compile(r"^(?:CWE-)?(\d{1,5})$", re.IGNORECASE)
URL_TEMPLATE = "https://cwe.mitre.org/data/definitions/{number}.html"

# number -> official name. Covers what ZAP and common web scans report.
CWE_NAMES: dict[int, str] = {
    16: "Configuration",
    22: "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
    77: "Improper Neutralization of Special Elements used in a Command ('Command Injection')",
    78: "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
    79: "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    89: "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
    94: "Improper Control of Generation of Code ('Code Injection')",
    200: "Exposure of Sensitive Information to an Unauthorized Actor",
    209: "Generation of Error Message Containing Sensitive Information",
    287: "Improper Authentication",
    319: "Cleartext Transmission of Sensitive Information",
    326: "Inadequate Encryption Strength",
    327: "Use of a Broken or Risky Cryptographic Algorithm",
    346: "Origin Validation Error",
    352: "Cross-Site Request Forgery (CSRF)",
    434: "Unrestricted Upload of File with Dangerous Type",
    497: "Exposure of Sensitive System Information to an Unauthorized Control Sphere",
    502: "Deserialization of Untrusted Data",
    521: "Weak Password Requirements",
    525: "Use of Web Browser Cache Containing Sensitive Information",
    532: "Insertion of Sensitive Information into Log File",
    548: "Exposure of Information Through Directory Listing",
    601: "URL Redirection to Untrusted Site ('Open Redirect')",
    611: "Improper Restriction of XML External Entity Reference",
    614: "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute",
    693: "Protection Mechanism Failure",
    798: "Use of Hard-coded Credentials",
    918: "Server-Side Request Forgery (SSRF)",
    1004: "Sensitive Cookie Without 'HttpOnly' Flag",
    1021: "Improper Restriction of Rendered UI Layers or Frames",
    1275: "Sensitive Cookie with Improper SameSite Attribute",
}


@dataclass(frozen=True)
class CweEntry:
    """A known CWE: normalized id, official name and reference link."""

    cwe_id: str
    name: str
    url: str


def lookup(cwe_id: str) -> CweEntry | None:
    """Return the entry for '79', 'cwe-79' or 'CWE-79'; None if unknown or invalid."""
    match = _CWE_RE.match(str(cwe_id).strip())
    if not match:
        return None
    number = int(match.group(1))
    name = CWE_NAMES.get(number)
    if name is None:
        return None
    return CweEntry(
        cwe_id=f"CWE-{number}",
        name=name,
        url=URL_TEMPLATE.format(number=number),
    )
