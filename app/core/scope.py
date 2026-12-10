"""Target scope validation for VulnMind AI.

VulnMind AI may only scan assets that the owner has explicitly authorized.
This module is the gatekeeper: every scan target must pass check_target()
BEFORE any scanner (such as Nmap) is started.

Design rules:
    * Deny by default - a target is refused unless it matches the allowlist.
    * Targets are strictly parsed; anything odd is rejected, never "fixed".
    * Hostnames are matched by exact name. We do NOT resolve DNS here,
      because DNS answers can change (and can be manipulated).
    * Every decision is written to the audit log.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import sys
from pathlib import Path
from typing import Union

audit_logger = logging.getLogger("vulnmind.audit")

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SCOPE_FILE = PROJECT_ROOT / "authorized_assets.json"

MAX_TARGET_LENGTH = 253
MAX_SCOPE_FILE_BYTES = 64 * 1024
# An allowlist entry broader than this is refused, so a typo like
# "10.0.0.0/8" or "0.0.0.0/0" cannot silently authorize half the internet.
MIN_PREFIX_V4 = 16
MIN_PREFIX_V6 = 48

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOSTNAME_RE = re.compile(rf"^{_LABEL}(?:\.{_LABEL})*$")

Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
ParsedTarget = Union[Network, str]


class ScopeError(Exception):
    """Base class for all scope errors."""


class ScopeConfigError(ScopeError):
    """The authorized-assets file is missing or invalid."""


class InvalidTargetError(ScopeError):
    """The target text is not a valid IP, CIDR range or hostname."""


class TargetNotAuthorizedError(ScopeError):
    """The target is valid but is NOT on the authorized list."""


def parse_target(raw: object) -> ParsedTarget:
    """Strictly parse a target into an IP network or a lowercase hostname.

    Accepts: '127.0.0.1', '192.168.1.0/24', '::1', 'server.example.com'.
    A single IP becomes a /32 (IPv4) or /128 (IPv6) network.

    Raises:
        InvalidTargetError: for anything else.
    """
    if not isinstance(raw, str):
        raise InvalidTargetError("Target must be text.")
    text = raw.strip()
    if not text:
        raise InvalidTargetError("Target must not be empty.")
    if len(text) > MAX_TARGET_LENGTH:
        raise InvalidTargetError("Target is too long.")
    if text.startswith("-"):
        # Would be read as a command-line option by scanners (option injection).
        raise InvalidTargetError("Target must not start with '-'.")

    if "%" in text:
        # IPv6 zone IDs ('fe80::1%eth0') are not part of a routable target.
        raise InvalidTargetError("Target must not contain '%'.")

    try:
        # strict=True rejects '192.168.1.5/24' (host bits set) as ambiguous.
        return ipaddress.ip_network(text, strict=True)
    except ValueError:
        pass

    if "/" in text or ":" in text:
        raise InvalidTargetError(f"Not a valid IP address or CIDR range: {text!r}")

    hostname = text.lower()
    # Digits-and-dots such as '999.1.1.1' or '1.2.3' are bad IPs, not hostnames.
    if hostname.split(".")[-1].isdigit() or not _HOSTNAME_RE.match(hostname):
        raise InvalidTargetError(f"Not a valid hostname or IP address: {text!r}")
    return hostname


def _normalize(parsed: ParsedTarget) -> str:
    """Text form used in results and logs ('127.0.0.1', not '127.0.0.1/32')."""
    if isinstance(parsed, str):
        return parsed
    if parsed.prefixlen == parsed.max_prefixlen:
        return str(parsed.network_address)
    return str(parsed)


class AuthorizedScope:
    """The set of assets VulnMind AI is allowed to scan."""

    def __init__(self, entries: list[str]) -> None:
        self._networks: list[Network] = []
        self._hostnames: set[str] = set()

        if not entries:
            raise ScopeConfigError("No authorized assets are configured.")

        for entry in entries:
            try:
                parsed = parse_target(entry)
            except InvalidTargetError as exc:
                raise ScopeConfigError(f"Bad authorized asset {entry!r}: {exc}") from exc

            if isinstance(parsed, str):
                self._hostnames.add(parsed)
                continue

            minimum = MIN_PREFIX_V4 if parsed.version == 4 else MIN_PREFIX_V6
            if parsed.prefixlen < minimum:
                raise ScopeConfigError(
                    f"Authorized range {entry!r} is too broad "
                    f"(smallest allowed prefix is /{minimum})."
                )
            self._networks.append(parsed)

    @classmethod
    def from_file(cls, path: str | Path = DEFAULT_SCOPE_FILE) -> "AuthorizedScope":
        """Load the allowlist from a JSON file.

        Expected format:  {"authorized_assets": ["127.0.0.1", "192.168.56.0/24"]}
        """
        file_path = Path(path)
        if not file_path.is_file():
            raise ScopeConfigError(f"Authorized assets file not found: {file_path}")
        if file_path.stat().st_size > MAX_SCOPE_FILE_BYTES:
            raise ScopeConfigError("Authorized assets file is too large.")
        try:
            data = json.loads(file_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ScopeConfigError(f"Cannot read {file_path.name}: {exc}") from exc

        if not isinstance(data, dict) or not isinstance(data.get("authorized_assets"), list):
            raise ScopeConfigError("File must contain an 'authorized_assets' list.")
        return cls(data["authorized_assets"])

    def _is_authorized(self, parsed: ParsedTarget) -> bool:
        if isinstance(parsed, str):
            return parsed in self._hostnames
        return any(
            parsed.version == allowed.version and parsed.subnet_of(allowed)
            for allowed in self._networks
        )

    def check_target(self, target: object) -> str:
        """Return the normalized target if authorized; otherwise raise.

        Raises:
            InvalidTargetError: target text is malformed.
            TargetNotAuthorizedError: target is not on the allowlist.
        """
        try:
            parsed = parse_target(target)
        except InvalidTargetError as exc:
            audit_logger.warning("SCOPE DENIED (invalid) target=%r reason=%s", target, exc)
            raise

        normalized = _normalize(parsed)
        if not self._is_authorized(parsed):
            audit_logger.warning("SCOPE DENIED (not authorized) target=%r", normalized)
            raise TargetNotAuthorizedError(
                f"Target {normalized!r} is not on the authorized assets list."
            )

        audit_logger.info("SCOPE ALLOWED target=%r", normalized)
        return normalized


def main(argv: list[str] | None = None) -> int:
    """Tiny command-line check:  python -m app.core.scope 127.0.0.1"""
    from app.core.logging_config import setup_logging

    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("Usage: python -m app.core.scope <target>", file=sys.stderr)
        return 2

    setup_logging(PROJECT_ROOT / "logs")
    try:
        scope = AuthorizedScope.from_file()
        normalized = scope.check_target(args[0])
    except ScopeError as exc:
        print(f"DENIED: {exc}", file=sys.stderr)
        return 1
    print(f"ALLOWED: {normalized}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
    