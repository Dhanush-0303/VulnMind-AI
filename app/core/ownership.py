"""Target ownership verification for VulnMind AI.

A user must PROVE they control a domain before it can be scanned.
Flow:
    1. register()  -> the user gets a secret token for the hostname.
    2. The user publishes the token at
       https://<host>/.well-known/vulnmind-verify.txt
    3. verify()    -> we fetch that file over HTTPS and compare.

Design rules:
    * Verification is per user: one user's proof never covers another.
    * Only public hostnames can be verified (no IPs, no local names).
    * The fetch is HTTPS-only, never follows redirects, reads at most
      MAX_BODY_BYTES, and refuses hosts that resolve to non-public IPs.
    * Every decision is written to the audit log.

Known limit: DNS is checked before connecting, so a hostile DNS server
could change its answer in between (DNS rebinding). Later stages run
scans from an isolated worker to limit this.
"""

from __future__ import annotations

import hmac
import http.client
import ipaddress
import logging
import secrets
import socket
import sqlite3
import ssl
import threading
from contextlib import closing
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

from app.core.scope import (
    PROJECT_ROOT,
    InvalidTargetError,
    ScopeError,
    TargetNotAuthorizedError,
    parse_target,
)

audit_logger = logging.getLogger("vulnmind.audit")

DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "targets.db"
VERIFY_PATH = "/.well-known/vulnmind-verify.txt"
MAX_BODY_BYTES = 512
FETCH_TIMEOUT_SECONDS = 5
MAX_TARGETS_PER_USER = 20
BLOCKED_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home.arpa")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS target_claims (
    owner_id    INTEGER NOT NULL,
    hostname    TEXT    NOT NULL,
    token       TEXT    NOT NULL,
    created_at  TEXT    NOT NULL,
    verified_at TEXT,
    PRIMARY KEY (owner_id, hostname)
)
"""


class OwnershipError(ScopeError):
    """Base class for ownership problems."""


class VerificationFailedError(OwnershipError):
    """The proof could not be found, fetched or matched."""


@dataclass(frozen=True)
class TargetClaim:
    """A user's claim to a hostname, verified or not."""

    owner_id: int
    hostname: str
    token: str
    created_at: str
    verified_at: Optional[str] = None

    @property
    def verified(self) -> bool:
        return self.verified_at is not None


Fetcher = Callable[[str], str]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _check_owner(owner_id: object) -> int:
    if isinstance(owner_id, bool) or not isinstance(owner_id, int):
        raise OwnershipError("Owner id must be an integer.")
    return owner_id


def normalize_hostname(raw: object) -> str:
    """Return a lowercase public-looking hostname or raise InvalidTargetError."""
    parsed = parse_target(raw)
    if not isinstance(parsed, str):
        raise InvalidTargetError(
            "Ownership verification needs a hostname, not an IP address or range."
        )
    if "." not in parsed or parsed.endswith(BLOCKED_SUFFIXES):
        raise InvalidTargetError(
            "Use a public domain name such as app.example.com."
        )
    return parsed


def fetch_verification_file(hostname: str) -> str:
    """Fetch the verification file over HTTPS, safely.

    Raises:
        VerificationFailedError: on any problem.
    """
    try:
        infos = socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise VerificationFailedError(f"Could not look up {hostname}.") from exc
    if not infos:
        raise VerificationFailedError(f"No address found for {hostname}.")
    for info in infos:
        try:
            address = ipaddress.ip_address(info[4][0])
        except ValueError as exc:
            raise VerificationFailedError("Unreadable address from DNS.") from exc
        if not address.is_global:
            raise VerificationFailedError(
                f"{hostname} resolves to a non-public address; refusing to connect."
            )

    connection = http.client.HTTPSConnection(
        hostname,
        443,
        timeout=FETCH_TIMEOUT_SECONDS,
        context=ssl.create_default_context(),
    )
    try:
        connection.request(
            "GET",
            VERIFY_PATH,
            headers={"Host": hostname, "User-Agent": "VulnMind-Verifier/1.0"},
        )
        response = connection.getresponse()
        if response.status != 200:  # redirects (3xx) count as failure
            raise VerificationFailedError(
                f"Verification file returned HTTP {response.status}."
            )
        body = response.read(MAX_BODY_BYTES + 1)
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        raise VerificationFailedError(f"Could not fetch from {hostname}.") from exc
    finally:
        connection.close()

    if len(body) > MAX_BODY_BYTES:
        raise VerificationFailedError("Verification file is too large.")
    return body.decode("utf-8", errors="replace")


class TargetRegistry:
    """Stores ownership claims and verifies them."""

    def __init__(
        self,
        db_path: str | Path = DEFAULT_DB_PATH,
        fetcher: Fetcher = fetch_verification_file,
    ) -> None:
        self._path = Path(db_path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._fetcher = fetcher
        self._lock = threading.Lock()
        with closing(self._connect()) as conn, conn:
            conn.execute(_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._path, timeout=10)

    @staticmethod
    def _row_to_claim(row: tuple) -> TargetClaim:
        return TargetClaim(
            owner_id=row[0],
            hostname=row[1],
            token=row[2],
            created_at=row[3],
            verified_at=row[4],
        )

    def _get(self, conn: sqlite3.Connection, owner_id: int, host: str) -> Optional[TargetClaim]:
        row = conn.execute(
            "SELECT owner_id, hostname, token, created_at, verified_at "
            "FROM target_claims WHERE owner_id = ? AND hostname = ?",
            (owner_id, host),
        ).fetchone()
        return self._row_to_claim(row) if row else None

    def get(self, owner_id: int, raw_hostname: str) -> Optional[TargetClaim]:
        """Return this user's claim for the hostname, or None."""
        owner = _check_owner(owner_id)
        host = normalize_hostname(raw_hostname)
        with closing(self._connect()) as conn:
            return self._get(conn, owner, host)

    def register(self, owner_id: int, raw_hostname: str) -> TargetClaim:
        """Create (or return the existing) claim and its secret token."""
        owner = _check_owner(owner_id)
        host = normalize_hostname(raw_hostname)
        with self._lock, closing(self._connect()) as conn, conn:
            existing = self._get(conn, owner, host)
            if existing is not None:
                return existing
            count = conn.execute(
                "SELECT COUNT(*) FROM target_claims WHERE owner_id = ?", (owner,)
            ).fetchone()[0]
            if count >= MAX_TARGETS_PER_USER:
                raise OwnershipError(
                    f"You can register at most {MAX_TARGETS_PER_USER} targets."
                )
            claim = TargetClaim(
                owner_id=owner,
                hostname=host,
                token=f"vulnmind-verify-{secrets.token_hex(16)}",
                created_at=_now(),
            )
            conn.execute(
                "INSERT INTO target_claims (owner_id, hostname, token, created_at) "
                "VALUES (?, ?, ?, ?)",
                (claim.owner_id, claim.hostname, claim.token, claim.created_at),
            )
        audit_logger.info("target_registered owner=%s host=%s", owner, host)
        return claim

    def verify(self, owner_id: int, raw_hostname: str) -> TargetClaim:
        """Check the published proof; mark the claim verified on success."""
        owner = _check_owner(owner_id)
        host = normalize_hostname(raw_hostname)
        claim = self.get(owner, host)
        if claim is None:
            raise OwnershipError("Register the target before verifying it.")
        if claim.verified:
            return claim

        try:
            body = self._fetcher(host)
        except VerificationFailedError:
            audit_logger.warning("target_verification_failed owner=%s host=%s", owner, host)
            raise
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError) as exc:
            audit_logger.warning("target_verification_failed owner=%s host=%s", owner, host)
            raise VerificationFailedError(f"Could not fetch proof from {host}.") from exc

        if not hmac.compare_digest(body.strip().encode("utf-8"), claim.token.encode("utf-8")):
            audit_logger.warning("target_verification_mismatch owner=%s host=%s", owner, host)
            raise VerificationFailedError(
                "The file was found but does not contain your token."
            )

        verified_at = _now()
        with self._lock, closing(self._connect()) as conn, conn:
            conn.execute(
                "UPDATE target_claims SET verified_at = ? "
                "WHERE owner_id = ? AND hostname = ?",
                (verified_at, owner, host),
            )
        audit_logger.info("target_verified owner=%s host=%s method=file", owner, host)
        return replace(claim, verified_at=verified_at)

    def is_verified(self, owner_id: int, raw_hostname: str) -> bool:
        """True only if THIS user has verified the hostname."""
        try:
            claim = self.get(owner_id, raw_hostname)
        except ScopeError:
            return False
        return claim is not None and claim.verified

    def require_verified(self, owner_id: int, raw_hostname: str) -> str:
        """Return the normalized hostname, or raise TargetNotAuthorizedError."""
        if not self.is_verified(owner_id, raw_hostname):
            audit_logger.warning("target_refused_unverified owner=%s", owner_id)
            raise TargetNotAuthorizedError(
                "This target has not been verified as yours."
            )
        return normalize_hostname(raw_hostname)

    def list_targets(self, owner_id: int) -> list[TargetClaim]:
        """All claims belonging to this user, oldest first."""
        owner = _check_owner(owner_id)
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT owner_id, hostname, token, created_at, verified_at "
                "FROM target_claims WHERE owner_id = ? ORDER BY created_at, hostname",
                (owner,),
            ).fetchall()
        return [self._row_to_claim(row) for row in rows]

    def remove(self, owner_id: int, raw_hostname: str) -> bool:
        """Delete this user's claim. Returns True if one existed."""
        owner = _check_owner(owner_id)
        host = normalize_hostname(raw_hostname)
        with self._lock, closing(self._connect()) as conn, conn:
            cursor = conn.execute(
                "DELETE FROM target_claims WHERE owner_id = ? AND hostname = ?",
                (owner, host),
            )
        removed = cursor.rowcount > 0
        if removed:
            audit_logger.info("target_removed owner=%s host=%s", owner, host)
        return removed


def verification_instructions(claim: TargetClaim) -> dict[str, str]:
    """Plain instructions to show the user."""
    return {
        "url": f"https://{claim.hostname}{VERIFY_PATH}",
        "file_content": claim.token,
        "how": "Publish a text file containing only the token at that URL, then verify.",
    }
