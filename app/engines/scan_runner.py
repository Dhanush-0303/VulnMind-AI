"""Safe scan runner for VulnMind AI.

Starts Nmap against ONE approved target and feeds the result into the normal
analysis pipeline.

Safety rules:
    * Callers choose a profile NAME. The Nmap arguments are fixed in PROFILES;
      no caller-supplied option ever reaches the command line.
    * The command is a list run without a shell. Targets are IP addresses that
      were validated with the ipaddress module (so they can never start with '-').
    * A hostname may only be scanned if THIS user verified ownership of it, it
      resolves to at most MAX_ADDRESSES public addresses, and we scan those
      resolved IPs directly (so DNS cannot change between the check and the scan).
    * A bare IP may only be scanned if it is in authorized_assets.json (lab use);
      this can be switched off for a public service.
    * Each user: one scan at a time and a limited number per hour. Each scan has a
      hard timeout and a cap on output size.
    * The XML goes through the existing parser, against a temporary scope file that
      allows only the approved addresses, so anything else in the output is refused.
    * Every decision is written to the audit log.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import math
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from app.core.ownership import TargetRegistry
from app.core.rate_limit import SlidingWindowLimiter
from app.core.scope import (
    DEFAULT_SCOPE_FILE,
    AuthorizedScope,
    ScopeError,
    parse_target,
)
from app.engines.analyzer import AnalysisResult
from app.engines.pipeline import run_analysis

audit_logger = logging.getLogger("vulnmind.audit")
logger = logging.getLogger(__name__)

MAX_ADDRESSES = 2
MAX_OUTPUT_BYTES = 5 * 1024 * 1024
HOUR_SECONDS = 3600
WINDOWS_NMAP_PATHS = (
    r"C:\Program Files (x86)\Nmap\nmap.exe",
    r"C:\Program Files\Nmap\nmap.exe",
)


class ScanError(Exception):
    """The scan could not be run or did not finish."""


class ScanBusyError(ScanError):
    """The user already has a scan running, or has used up the hourly limit."""


class ScanTimeoutError(ScanError):
    """The scan took longer than its profile allows."""


class ScanRefusedError(ScopeError):
    """The target may not be scanned (not public, too many addresses, and so on)."""


@dataclass(frozen=True)
class ScanProfile:
    """A fixed, reviewed set of Nmap options."""

    name: str
    description: str
    nmap_args: tuple[str, ...]
    timeout_seconds: int


# -sT = plain TCP connect scan, -n = no reverse DNS. No scripts, no OS detection.
PROFILES: dict[str, ScanProfile] = {
    "quick": ScanProfile(
        name="quick",
        description="Checks the 100 most common ports and lists the open ones.",
        nmap_args=(
            "-sT", "-n", "-T3", "--top-ports", "100", "--open",
            "--max-retries", "2", "--host-timeout", "100s",
        ),
        timeout_seconds=120,
    ),
    "services": ScanProfile(
        name="services",
        description="Like quick, and also identifies service versions with light probing.",
        nmap_args=(
            "-sT", "-n", "-T3", "--top-ports", "100", "-sV", "--version-light", "--open",
            "--max-retries", "2", "--host-timeout", "240s",
        ),
        timeout_seconds=300,
    ),
}

Executor = Callable[[list[str], int], str]
Resolver = Callable[..., list]


@dataclass(frozen=True)
class ScanApproval:
    """Why a target may be scanned, and which addresses will be scanned."""

    target: str
    addresses: tuple[str, ...]
    basis: str  # "verified-domain" or "authorized-asset"


@dataclass(frozen=True)
class ScanOutcome:
    """The result of one scan."""

    result: AnalysisResult
    addresses: tuple[str, ...]
    profile: str
    basis: str
    duration_seconds: float


def list_profiles() -> list[dict[str, str]]:
    """The menu of scan profiles (name and description only)."""
    return [{"name": p.name, "description": p.description} for p in PROFILES.values()]


def run_command(command: list[str], timeout: int) -> str:
    """Run a command (no shell) and return its output text.

    Raises:
        ScanTimeoutError: if it runs longer than ``timeout`` seconds (it is killed).
        ScanError: if it cannot start, fails, or prints too much.
    """
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            timeout=timeout,
            shell=False,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ScanTimeoutError(f"The scan took longer than {timeout} seconds and was stopped.") from exc
    except OSError as exc:
        raise ScanError("Could not start Nmap.") from exc

    if completed.returncode != 0:
        logger.error(
            "Nmap exited with code %s: %s",
            completed.returncode,
            completed.stderr[:500].decode("utf-8", errors="replace"),
        )
        raise ScanError("The scan did not finish successfully.")
    if len(completed.stdout) > MAX_OUTPUT_BYTES:
        raise ScanError("The scan produced too much output.")
    return completed.stdout.decode("utf-8", errors="replace")


def resolve_public_addresses(hostname: str, resolver: Resolver = socket.getaddrinfo) -> tuple[str, ...]:
    """Resolve a hostname to its IPv4 addresses, all of which must be public.

    Raises:
        ScanRefusedError: if it cannot be resolved, resolves to a non-public
            address, or resolves to more than MAX_ADDRESSES addresses.
    """
    try:
        infos = resolver(hostname, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ScanRefusedError(f"Could not look up {hostname}.") from exc

    addresses = sorted({info[4][0] for info in infos})
    if not addresses:
        raise ScanRefusedError(f"No address found for {hostname}.")
    for text in addresses:
        try:
            address = ipaddress.ip_address(text)
        except ValueError as exc:
            raise ScanRefusedError("Unreadable address from DNS.") from exc
        if not address.is_global:
            raise ScanRefusedError(f"{hostname} resolves to a non-public address; refusing to scan.")
    if len(addresses) > MAX_ADDRESSES:
        raise ScanRefusedError(
            f"{hostname} resolves to more than {MAX_ADDRESSES} addresses. "
            "That usually means shared or CDN hosting, which you do not own."
        )
    return tuple(addresses)


class ScanRunner:
    """Approves targets and runs fixed-profile scans."""

    def __init__(
        self,
        registry: TargetRegistry,
        scope_file: Path = DEFAULT_SCOPE_FILE,
        executor: Executor = run_command,
        resolver: Resolver = socket.getaddrinfo,
        scans_per_hour: int = 6,
        clock: Callable[[], float] = time.monotonic,
        nmap_path: Optional[str] = None,
        allow_authorized_assets: bool = True,
    ) -> None:
        self._registry = registry
        self._scope_file = Path(scope_file)
        self._executor = executor
        self._resolver = resolver
        self._nmap_path = nmap_path
        self._allow_authorized_assets = allow_authorized_assets
        self._hourly = SlidingWindowLimiter(scans_per_hour, HOUR_SECONDS, clock)
        self._active: set[int] = set()
        self._lock = threading.Lock()

    def _nmap_executable(self) -> str:
        if self._nmap_path:
            return self._nmap_path
        found = shutil.which("nmap")
        if found:
            return found
        for candidate in WINDOWS_NMAP_PATHS:
            if Path(candidate).is_file():
                return candidate
        raise ScanError("Nmap is not installed or is not on the PATH.")

    def approve(self, owner_id: int, target: str) -> ScanApproval:
        """Decide whether this user may scan this target, and which addresses to scan.

        Raises:
            ScopeError: (or a subclass) if the target is not allowed.
        """
        parsed = parse_target(target)  # strict parsing; raises InvalidTargetError

        if isinstance(parsed, str):  # a hostname: the user must have verified it
            hostname = self._registry.require_verified(owner_id, parsed)
            return ScanApproval(hostname, resolve_public_addresses(hostname, self._resolver), "verified-domain")

        # An IP address or range: lab use only.
        if not self._allow_authorized_assets:
            raise ScanRefusedError("Scanning IP addresses is not enabled. Use a verified domain name.")
        if parsed.prefixlen != parsed.max_prefixlen:
            raise ScanRefusedError("Scan one address at a time, not a range.")
        address = str(parsed.network_address)
        AuthorizedScope.from_file(self._scope_file).check_target(address)  # raises if not listed
        return ScanApproval(address, (address,), "authorized-asset")

    def run(self, owner_id: int, target: str, profile_name: str) -> ScanOutcome:
        """Approve the target, run the scan, and analyze the result.

        Raises:
            ScanError: for an unknown profile, a busy user, a timeout or a failed scan.
            ScopeError: if the target is not allowed.
            AnalyzerError: if the scan output cannot be parsed or leaves the approved addresses.
        """
        profile = PROFILES.get(profile_name) if isinstance(profile_name, str) else None
        if profile is None:
            raise ScanError(f"Unknown scan profile. Choose one of: {', '.join(PROFILES)}.")

        try:
            approval = self.approve(owner_id, target)
        except ScopeError as exc:
            audit_logger.warning("scan_refused owner=%s target=%r reason=%s", owner_id, target, exc)
            raise

        with self._lock:
            if owner_id in self._active:
                raise ScanBusyError("You already have a scan running. Wait for it to finish.")
            wait = self._hourly.take(str(owner_id))
            if wait is not None:
                minutes = max(1, math.ceil(wait / 60))
                raise ScanBusyError(f"Scan limit reached. Try again in about {minutes} minute(s).")
            self._active.add(owner_id)

        try:
            command = [
                self._nmap_executable(),
                *profile.nmap_args,
                "-oX", "-",
                *approval.addresses,
            ]
            audit_logger.info(
                "scan_started owner=%s target=%s profile=%s basis=%s addresses=%s",
                owner_id, approval.target, profile.name, approval.basis, ",".join(approval.addresses),
            )
            started = time.monotonic()
            try:
                xml_text = self._executor(command, profile.timeout_seconds)
            except ScanError as exc:
                audit_logger.warning(
                    "scan_failed owner=%s target=%s profile=%s reason=%s",
                    owner_id, approval.target, profile.name, exc,
                )
                raise
            duration = round(time.monotonic() - started, 1)

            with tempfile.TemporaryDirectory(prefix="vulnmind_scan_") as folder:
                xml_path = Path(folder) / "scan.xml"
                scope_path = Path(folder) / "scope.json"
                xml_path.write_text(xml_text, encoding="utf-8")
                scope_path.write_text(
                    json.dumps({"authorized_assets": list(approval.addresses)}), encoding="utf-8"
                )
                result = run_analysis(xml_path, scope_path)

            audit_logger.info(
                "scan_finished owner=%s target=%s profile=%s seconds=%s findings=%s",
                owner_id, approval.target, profile.name, duration, result.summary["total_findings"],
            )
            return ScanOutcome(result, approval.addresses, profile.name, approval.basis, duration)
        finally:
            with self._lock:
                self._active.discard(owner_id)
                