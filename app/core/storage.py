"""Saved analysis history and API users in a local SQLite database.

Uses only the Python standard library (sqlite3). Every query passes its values
as parameters. API keys are never stored: only their SHA-256 hash is, because
keys are long random strings that don't need a slow password hash. The database
holds scan results for real systems: keep it out of Git and never share it.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import secrets
import sqlite3
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "vulnmind.db"
SCHEMA_VERSION = 2
ANALYSIS_ID_PATTERN = re.compile(r"^[0-9a-f]{32}$")
USER_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_-]{3,32}$")
KEY_PREFIX = "vm_"
MAX_KEY_LENGTH = 200


class StorageError(Exception):
    """The database could not be opened, read or written."""


@dataclass(frozen=True)
class AuthenticatedUser:
    """A user whose API key was accepted."""

    user_id: int
    name: str


def hash_key(key: str) -> str:
    """The stored form of an API key. Only this hash is ever written to disk."""
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class AnalysisStore:
    """Thread-safe store for users and their saved analyses.

    FastAPI runs ordinary (non-async) route handlers in a thread pool, so one
    lock guards the single shared connection.
    """

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self._lock = threading.Lock()
        try:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
        except (OSError, sqlite3.Error) as exc:
            raise StorageError("Could not open the database.") from exc
        try:
            self._migrate()
        except StorageError:
            self._conn.close()
            raise
        logger.info("Database ready at %s", self.db_path)

    def _migrate(self) -> None:
        """Create or upgrade the tables; refuse databases from a newer version."""
        try:
            with self._lock, self._conn:
                version = self._conn.execute("PRAGMA user_version").fetchone()[0]
                if version > SCHEMA_VERSION:
                    raise StorageError("The database was created by a newer VulnMind version.")
                if version < 1:
                    self._conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS analyses (
                            id TEXT PRIMARY KEY,
                            created_at TEXT NOT NULL,
                            source_type TEXT NOT NULL,
                            overall_risk_level TEXT NOT NULL,
                            total_risk_score INTEGER NOT NULL,
                            total_findings INTEGER NOT NULL,
                            result_json TEXT NOT NULL
                        )
                        """
                    )
                if version < 2:
                    self._conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS users (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            name TEXT NOT NULL UNIQUE,
                            key_hash TEXT NOT NULL UNIQUE,
                            created_at TEXT NOT NULL,
                            revoked_at TEXT
                        )
                        """
                    )
                    self._conn.execute("ALTER TABLE analyses ADD COLUMN owner_id INTEGER REFERENCES users(id)")
                    self._conn.execute("CREATE INDEX IF NOT EXISTS idx_analyses_owner ON analyses(owner_id)")
                if version < SCHEMA_VERSION:
                    self._conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        except sqlite3.Error as exc:
            raise StorageError("Could not prepare the database.") from exc

    @staticmethod
    def _check_id(analysis_id: str) -> None:
        if not ANALYSIS_ID_PATTERN.match(analysis_id):
            raise ValueError("Invalid analysis id.")

    def _query(self, sql: str, params: tuple[object, ...] = ()) -> list[sqlite3.Row]:
        try:
            with self._lock:
                return self._conn.execute(sql, params).fetchall()
        except sqlite3.Error as exc:
            raise StorageError("Could not read the database.") from exc

    # ----- users -----

    def create_user(self, name: str) -> str:
        """Create a user and return their API key. The key is never stored or shown again."""
        if not USER_NAME_PATTERN.match(name):
            raise ValueError("User names must be 3-32 characters: letters, digits, '-' or '_'.")
        key = KEY_PREFIX + secrets.token_urlsafe(32)
        try:
            with self._lock, self._conn:
                self._conn.execute(
                    "INSERT INTO users (name, key_hash, created_at) VALUES (?, ?, ?)",
                    (name, hash_key(key), _now()),
                )
        except sqlite3.IntegrityError as exc:
            raise ValueError(f"User '{name}' already exists.") from exc
        except sqlite3.Error as exc:
            raise StorageError("Could not create the user.") from exc
        return key

    def authenticate(self, key: str) -> AuthenticatedUser | None:
        """Return the active user who owns this key, or None."""
        if not key or len(key) > MAX_KEY_LENGTH:
            return None
        rows = self._query(
            "SELECT id, name FROM users WHERE key_hash = ? AND revoked_at IS NULL",
            (hash_key(key),),
        )
        if not rows:
            return None
        return AuthenticatedUser(user_id=int(rows[0]["id"]), name=str(rows[0]["name"]))

    def list_users(self) -> list[dict[str, Any]]:
        """Users and their status. Keys are never included."""
        rows = self._query("SELECT name, created_at, revoked_at FROM users ORDER BY id")
        return [
            {"name": row["name"], "created_at": row["created_at"], "active": row["revoked_at"] is None}
            for row in rows
        ]

    def revoke_user(self, name: str) -> bool:
        """Disable a user's key. Returns False if no active user has that name."""
        try:
            with self._lock, self._conn:
                cursor = self._conn.execute(
                    "UPDATE users SET revoked_at = ? WHERE name = ? AND revoked_at IS NULL",
                    (_now(), name),
                )
                return cursor.rowcount > 0
        except sqlite3.Error as exc:
            raise StorageError("Could not revoke the user.") from exc


    def rotate_user(self, name: str) -> str | None:
        """Replace an active user's key. The old key stops working at once.

        Returns the new key, or None if no active user has that name.
        """
        key = KEY_PREFIX + secrets.token_urlsafe(32)
        try:
            with self._lock, self._conn:
                cursor = self._conn.execute(
                    "UPDATE users SET key_hash = ? WHERE name = ? AND revoked_at IS NULL",
                    (hash_key(key), name),
                )
                if cursor.rowcount == 0:
                    return None
        except sqlite3.Error as exc:
            raise StorageError("Could not rotate the key.") from exc
        return key
    

    # ----- analyses (always scoped to one owner) -----

    def save(self, report: dict[str, Any], source_type: str, owner_id: int) -> dict[str, str]:
        """Store an analysis for one user and return its ID and metadata."""
        analysis_id = uuid.uuid4().hex
        created_at = _now()
        try:
            summary = report["summary"]
            row = (
                analysis_id,
                created_at,
                source_type,
                owner_id,
                str(summary["overall_risk_level"]),
                int(summary["total_risk_score"]),
                int(summary["total_findings"]),
                json.dumps(report),
            )
            with self._lock, self._conn:
                self._conn.execute(
                    "INSERT INTO analyses (id, created_at, source_type, owner_id, overall_risk_level, "
                    "total_risk_score, total_findings, result_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    row,
                )
        except (KeyError, TypeError, ValueError, sqlite3.Error) as exc:
            raise StorageError("Could not save the analysis.") from exc
        return {"analysis_id": analysis_id, "created_at": created_at, "source_type": source_type}

    def list_analyses(self, owner_id: int, limit: int = 20, offset: int = 0) -> list[dict[str, Any]]:
        """Summaries of one user's analyses, newest first (no full results)."""
        rows = self._query(
            "SELECT id AS analysis_id, created_at, source_type, overall_risk_level, "
            "total_risk_score, total_findings FROM analyses WHERE owner_id = ? "
            "ORDER BY rowid DESC LIMIT ? OFFSET ?",
            (owner_id, limit, offset),
        )
        return [dict(row) for row in rows]

    def count(self, owner_id: int) -> int:
        """How many analyses one user has saved."""
        return int(self._query("SELECT COUNT(*) AS n FROM analyses WHERE owner_id = ?", (owner_id,))[0]["n"])

    def get_analysis(self, analysis_id: str, owner_id: int) -> dict[str, Any] | None:
        """One of the user's analyses, or None (also None for other users' analyses)."""
        self._check_id(analysis_id)
        rows = self._query(
            "SELECT id AS analysis_id, created_at, source_type, result_json FROM analyses "
            "WHERE id = ? AND owner_id = ?",
            (analysis_id, owner_id),
        )
        if not rows:
            return None
        row = rows[0]
        meta = {
            "analysis_id": row["analysis_id"],
            "created_at": row["created_at"],
            "source_type": row["source_type"],
        }
        try:
            report = json.loads(row["result_json"])
        except json.JSONDecodeError as exc:
            raise StorageError("A saved analysis is damaged.") from exc
        return {**meta, **report}

    def delete_analysis(self, analysis_id: str, owner_id: int) -> bool:
        """Delete one of the user's analyses. Returns False if it wasn't theirs or didn't exist."""
        self._check_id(analysis_id)
        try:
            with self._lock, self._conn:
                cursor = self._conn.execute(
                    "DELETE FROM analyses WHERE id = ? AND owner_id = ?",
                    (analysis_id, owner_id),
                )
                return cursor.rowcount > 0
        except sqlite3.Error as exc:
            raise StorageError("Could not delete the analysis.") from exc

    def close(self) -> None:
        """Close the database connection."""
        with self._lock:
            self._conn.close()
