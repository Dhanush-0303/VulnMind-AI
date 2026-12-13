"""Tests for the SQLite analysis history. Every test uses its own temporary database."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from app.core.scope import DEFAULT_SCOPE_FILE
from app.core.storage import ANALYSIS_ID_PATTERN, SCHEMA_VERSION, AnalysisStore, StorageError
from app.engines.pipeline import run_analysis

SAMPLES = Path(__file__).resolve().parent.parent / "sample_reports"


@pytest.fixture()
def report() -> dict:
    return run_analysis(SAMPLES / "sample_cvss.json", DEFAULT_SCOPE_FILE).to_dict()


@pytest.fixture()
def store(tmp_path: Path):
    db = AnalysisStore(tmp_path / "history.db")
    yield db
    db.close()


def test_save_and_get_round_trip(store: AnalysisStore, report: dict) -> None:
    meta = store.save(report, source_type="json")
    assert ANALYSIS_ID_PATTERN.match(meta["analysis_id"])
    assert store.get_analysis(meta["analysis_id"]) == {**meta, **report}


def test_list_is_newest_first_and_paged(store: AnalysisStore, report: dict) -> None:
    ids = [store.save(report, "json")["analysis_id"] for _ in range(3)]
    assert [item["analysis_id"] for item in store.list_analyses(limit=2)] == [ids[2], ids[1]]
    assert [item["analysis_id"] for item in store.list_analyses(limit=2, offset=2)] == [ids[0]]


def test_list_items_are_summaries(store: AnalysisStore, report: dict) -> None:
    store.save(report, "json")
    item = store.list_analyses()[0]
    assert item["overall_risk_level"] == "Critical"
    assert item["total_risk_score"] == 15
    assert "result_json" not in item and "vulnerabilities" not in item


def test_count_and_delete(store: AnalysisStore, report: dict) -> None:
    analysis_id = store.save(report, "json")["analysis_id"]
    assert store.count() == 1
    assert store.delete_analysis(analysis_id) is True
    assert store.delete_analysis(analysis_id) is False
    assert store.get_analysis(analysis_id) is None
    assert store.count() == 0


def test_invalid_ids_are_rejected(store: AnalysisStore) -> None:
    with pytest.raises(ValueError):
        store.get_analysis("../../etc/passwd")
    with pytest.raises(ValueError):
        store.delete_analysis("not-an-id")


def test_history_survives_reopening(tmp_path: Path, report: dict) -> None:
    db_path = tmp_path / "history.db"
    first = AnalysisStore(db_path)
    analysis_id = first.save(report, "json")["analysis_id"]
    first.close()
    second = AnalysisStore(db_path)
    try:
        assert second.get_analysis(analysis_id) is not None
    finally:
        second.close()


def test_newer_database_version_is_refused(tmp_path: Path) -> None:
    db_path = tmp_path / "future.db"
    conn = sqlite3.connect(db_path)
    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    conn.commit()
    conn.close()
    with pytest.raises(StorageError, match="newer"):
        AnalysisStore(db_path)


def test_unopenable_path_is_a_storage_error(tmp_path: Path) -> None:
    with pytest.raises(StorageError):
        AnalysisStore(tmp_path)  # a folder cannot be opened as a database


def test_malformed_result_is_not_saved(store: AnalysisStore) -> None:
    with pytest.raises(StorageError):
        store.save({"no": "summary"}, "json")
    assert store.count() == 0
    