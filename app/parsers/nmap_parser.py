"""Nmap XML parser for VulnMind AI.

Turns an Nmap XML scan (``nmap ... -oX file.xml``) into the common report
format that app/engines/analyzer.py understands:

    {"scan_metadata": {...}, "vulnerabilities": [ {...}, ... ]}

Security notes:
    * XML files are untrusted input. We parse with `defusedxml`, which blocks
      entity-expansion ("billion laughs") and external-entity (XXE) attacks.
    * Text such as service banners comes from remote machines, so it is
      sanitized (printable ASCII only, length-limited) before use.
    * Every scanned host must be inside the authorized scope, otherwise the
      whole report is refused.
    * An open port is an *exposure to review*, NOT a confirmed vulnerability.
      We never claim more than the scan evidence shows.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from defusedxml import DefusedXmlException
from defusedxml import ElementTree as SafeET

from app.core.scope import AuthorizedScope, ScopeError
from app.engines.analyzer import MAX_REPORT_SIZE_BYTES, AnalyzerError

logger = logging.getLogger(__name__)

MAX_HOSTS = 1024
MAX_FINDINGS = 5000
MAX_BANNER_LENGTH = 100

# Internal exposure-review priorities for ports that are commonly risky when
# reachable (legacy, clear-text or administrative protocols). These are NOT
# CVSS scores and they ignore context such as firewalls. Phase 4 refines this.
# Any open port not listed here is rated "Info".
EXPOSURE_SEVERITY: dict[tuple[str, int], str] = {
    ("tcp", 21): "Medium",    # FTP (clear text)
    ("tcp", 23): "High",      # Telnet (clear text remote login)
    ("tcp", 110): "Low",      # POP3 (clear text mail unless TLS)
    ("tcp", 135): "Low",      # Microsoft RPC
    ("tcp", 139): "Medium",   # NetBIOS session
    ("tcp", 143): "Low",      # IMAP
    ("tcp", 445): "Medium",   # SMB file sharing
    ("tcp", 1433): "Medium",  # Microsoft SQL Server
    ("tcp", 3306): "Medium",  # MySQL
    ("tcp", 3389): "Medium",  # Remote Desktop
    ("tcp", 5432): "Medium",  # PostgreSQL
    ("tcp", 5900): "Medium",  # VNC
}

_NON_PRINTABLE = re.compile(r"[^\x20-\x7E]")


class NmapParseError(AnalyzerError):
    """The Nmap XML file is missing, malformed, unsafe or out of scope."""


def _clean_banner(value: str | None) -> str:
    """Make text from a scan safe to store and print."""
    if not value:
        return ""
    return _NON_PRINTABLE.sub("", value).strip()[:MAX_BANNER_LENGTH]


def _load_xml_root(path: str | Path) -> ET.Element:
    """Safely read the XML file and return its root element."""
    file_path = Path(path)
    if not file_path.is_file():
        raise NmapParseError(f"Nmap XML file not found: {file_path}")
    if file_path.suffix.lower() != ".xml":
        raise NmapParseError(f"Nmap report must be an .xml file: {file_path.name}")
    if file_path.stat().st_size > MAX_REPORT_SIZE_BYTES:
        raise NmapParseError("Nmap XML file is too large.")

    try:
        root = SafeET.parse(str(file_path)).getroot()
    except DefusedXmlException as exc:
        raise NmapParseError(f"Unsafe XML rejected: {exc}") from exc
    except (ET.ParseError, OSError, UnicodeDecodeError) as exc:
        raise NmapParseError(f"Invalid XML in {file_path.name}: {exc}") from exc

    if root.tag != "nmaprun":
        raise NmapParseError("Not an Nmap XML report (root element is not 'nmaprun').")
    return root


def _host_ip(host: ET.Element) -> str | None:
    """Return the host's IP address text, or None if it has none."""
    for address in host.findall("address"):
        if address.get("addrtype") in ("ipv4", "ipv6"):
            raw = address.get("addr", "")
            try:
                return str(ipaddress.ip_address(raw))
            except ValueError as exc:
                raise NmapParseError(f"Invalid IP address in report: {raw!r}") from exc
    return None


def _build_finding(ip: str, port: ET.Element) -> dict[str, str] | None:
    """Convert one <port> element into a finding, or None if it is not open."""
    state = port.find("state")
    if state is None or state.get("state") != "open":
        return None

    protocol = (port.get("protocol") or "").lower()
    if protocol not in ("tcp", "udp", "sctp"):
        raise NmapParseError(f"Unknown protocol {protocol!r} on host {ip}.")
    try:
        port_number = int(port.get("portid", ""))
    except ValueError as exc:
        raise NmapParseError(f"Invalid port number on host {ip}.") from exc
    if not 1 <= port_number <= 65535:
        raise NmapParseError(f"Port {port_number} out of range on host {ip}.")

    service = port.find("service")
    name = _clean_banner(service.get("name")) if service is not None else ""
    product = _clean_banner(service.get("product")) if service is not None else ""
    version = _clean_banner(service.get("version")) if service is not None else ""
    method = service.get("method") if service is not None else None

    service_text = name or "unknown"
    detail = " ".join(part for part in (product, version) if part)
    if detail:
        service_text += f" ({detail})"

    if method == "probed":
        confidence = "The service was identified by probing it."
    else:
        confidence = "The service name is a guess based on the port number only and is not verified."

    reason = _clean_banner(state.get("reason")) or "unknown"
    return {
        "id": f"NMAP-{ip}-{protocol}-{port_number}",
        "title": f"Open port {port_number}/{protocol}" + (f" ({name})" if name else ""),
        "severity": EXPOSURE_SEVERITY.get((protocol, port_number), "Info"),
        "description": (
            f"Nmap found {protocol.upper()} port {port_number} open on {ip}. "
            f"Service reported: {service_text}. {confidence} "
            "An open port is an exposure to review, not a confirmed vulnerability."
        ),
        "affected_asset": f"{ip}:{port_number}/{protocol}",
        # The connection really succeeded, so "this port is open" is certain.
        "confidence": "High",
        "evidence": (
            f"Port state: open (reason: {reason}). "
            f"Service detection method: {method or 'none'}."
        ),
        "recommendation": (
            "Confirm this service is needed. If it is not, disable it, "
            "or restrict access with a firewall."
        ),
    }


def _scan_date(root: ET.Element) -> str | None:
    """Read the scan start time (Unix seconds) as an ISO date."""
    try:
        return datetime.fromtimestamp(int(root.get("start", "")), tz=timezone.utc).date().isoformat()
    except (ValueError, OverflowError, OSError):
        return None


def parse_nmap_xml(path: str | Path, scope: AuthorizedScope | None = None) -> dict[str, Any]:
    """Parse an Nmap XML file into the common report format.

    Args:
        path: Path to the Nmap ``-oX`` XML file.
        scope: If given, every host in the file must be authorized, otherwise
            the whole report is refused.

    Raises:
        NmapParseError: for unsafe, malformed, oversized or out-of-scope files.
    """
    root = _load_xml_root(path)
    hosts = root.findall("host")
    if len(hosts) > MAX_HOSTS:
        raise NmapParseError(f"Report has more than {MAX_HOSTS} hosts.")

    findings: list[dict[str, str]] = []
    scanned_ips: list[str] = []

    for host in hosts:
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue

        ip = _host_ip(host)
        if ip is None:
            continue

        if scope is not None:
            try:
                scope.check_target(ip)
            except ScopeError as exc:
                raise NmapParseError(
                    f"Host {ip} is not in the authorized scope. Report refused."
                ) from exc

        scanned_ips.append(ip)
        for port in host.findall("./ports/port"):
            finding = _build_finding(ip, port)
            if finding is not None:
                findings.append(finding)
                if len(findings) > MAX_FINDINGS:
                    raise NmapParseError(f"Report has more than {MAX_FINDINGS} findings.")

    metadata = {
        "target": ", ".join(scanned_ips[:5]) + (" ..." if len(scanned_ips) > 5 else ""),
        "scanner": "Nmap " + _clean_banner(root.get("version")),
    }
    scan_date = _scan_date(root)
    if scan_date:
        metadata["scan_date"] = scan_date

    logger.info("Parsed Nmap report: %d host(s), %d open port(s)", len(scanned_ips), len(findings))
    return {"scan_metadata": metadata, "vulnerabilities": findings}
