"""Saved analysis history in a local SQLite database (Phase 6, Day 16).

Uses only the Python standard library (sqlite3). Every query passes its values
as parameters, never by building SQL text, so report content cannot change a
query. The database holds scan results for real systems: it lives in the
gitignored data/ folder and should not be shared.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "vulnmind.db"
SCHEMA_VERSION = 1
ANALYSIS_ID_PATTERN = re.compile(r"^[0-9a-f]{32}$")


class StorageError(Exception):
    """The analysis history database could not be opened, read or written."""


class AnalysisStore:
    """A small, thread-safe store for saved analyses.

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
            raise StorageError("Could not open the analysis history database.") from exc
        try:
            self._migrate()
        except StorageError:
            self._conn.close()
            raise
        logger.info("Analysis history database ready at %s", self.db_path)

    def _migrate(self) -> None:
        """Create the tables on first use; refuse databases from a newer version."""
        try:
            with self._lock, self._conn:
                version = self._conn.execute("PRAGMA user_version").fetchone()[0]
                if version > SCHEMA_VERSION:
                    raise StorageError("The history database was created by a newer VulnMind version.")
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
                    self._conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        except sqlite3.Error as exc:
            raise StorageError("Could not prepare the analysis history database.") from exc

    @staticmethod
    def _check_id(analysis_id: str) -> None:
        if not ANALYSIS_ID_PATTERN.match(analysis_id):
            raise ValueError("Invalid analysis id.")

    def _query(self, sql: str, params: tuple[object, ...] = ()) -> list[sqlite3.Row]:
        try:
            with self._lock:
                return self._conn.execute(sql, params).fetchall()
        except sqlite3.Error as exc:
            raise StorageError("Could not read the analysis history.") from exc

    def save(self, report: dict[str, Any], source_type: str) -> dict[str, str]:
        """Store an analysis result and return its ID and metadata."""
        analysis_id = uuid.uuid4().hex
        created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        try:
            summary = report["summary"]
            row = (
                analysis_id,
                created_at,
                source_type,
                str(summary["overall_risk_level"]),
                int(summary["total_risk_score"]),
                int(summary["total_findings"]),
                json.dumps(report),
            )
            with self._lock, self._conn:
                self._conn.execute(
                    "INSERT INTO analyses (id, created_at, source_type, overall_risk_level, "
                    "total_risk_score, total_findings, result_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    row,
                )
        except (KeyError, TypeError, ValueError, sqlite3.Error) as exc:
            raise StorageError("Could not save the analysis.") from exc
        return {"analysis_id": analysis_id, "created_at": created_at, "source_type": source_type}

    def list_analyses(self, limit: int = 20, offset: int = 0) -> list[dict[str, Any]]:
        """Summaries of saved analyses, newest first (no full results)."""
        rows = self._query(
            "SELECT id AS analysis_id, created_at, source_type, overall_risk_level, "
            "total_risk_score, total_findings FROM analyses ORDER BY rowid DESC LIMIT ? OFFSET ?",
            (limit, offset),
        )
        return [dict(row) for row in rows]

    def count(self) -> int:
        """How many analyses are saved."""
        return int(self._query("SELECT COUNT(*) AS n FROM analyses")[0]["n"])

    def get_analysis(self, analysis_id: str) -> dict[str, Any] | None:
        """The full saved analysis, or None if it does not exist."""
        self._check_id(analysis_id)
        rows = self._query(
            "SELECT id AS analysis_id, created_at, source_type, result_json FROM analyses WHERE id = ?",
            (analysis_id,),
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

    def delete_analysis(self, analysis_id: str) -> bool:
        """Delete one saved analysis. Returns False if it did not exist."""
        self._check_id(analysis_id)
        try:
            with self._lock, self._conn:
                cursor = self._conn.execute("DELETE FROM analyses WHERE id = ?", (analysis_id,))
                return cursor.rowcount > 0
        except sqlite3.Error as exc:
            raise StorageError("Could not delete the analysis.") from exc

    def close(self) -> None:
        """Close the database connection."""
        with self._lock:
            self._conn.close()
            