"""Tests for the database: analyses, users, keys and the upgrade from version 1."""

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


@pytest.fixture()
def owner(store: AnalysisStore) -> int:
    return store.authenticate(store.create_user("alice")).user_id


# ---------- analyses ----------
def test_save_and_get_round_trip(store: AnalysisStore, report: dict, owner: int) -> None:
    meta = store.save(report, "json", owner)
    assert ANALYSIS_ID_PATTERN.match(meta["analysis_id"])
    assert store.get_analysis(meta["analysis_id"], owner) == {**meta, **report}


def test_other_users_cannot_see_or_delete(store: AnalysisStore, report: dict, owner: int) -> None:
    analysis_id = store.save(report, "json", owner)["analysis_id"]
    bob = store.authenticate(store.create_user("bob")).user_id
    assert store.get_analysis(analysis_id, bob) is None
    assert store.delete_analysis(analysis_id, bob) is False
    assert store.list_analyses(bob) == []
    assert store.count(bob) == 0
    assert store.get_analysis(analysis_id, owner) is not None


def test_list_is_newest_first_and_paged(store: AnalysisStore, report: dict, owner: int) -> None:
    ids = [store.save(report, "json", owner)["analysis_id"] for _ in range(3)]
    assert [item["analysis_id"] for item in store.list_analyses(owner, limit=2)] == [ids[2], ids[1]]
    assert [item["analysis_id"] for item in store.list_analyses(owner, limit=2, offset=2)] == [ids[0]]


def test_list_items_are_summaries(store: AnalysisStore, report: dict, owner: int) -> None:
    store.save(report, "json", owner)
    item = store.list_analyses(owner)[0]
    assert item["overall_risk_level"] == "Critical"
    assert item["total_risk_score"] == 15
    assert "result_json" not in item


def test_count_and_delete(store: AnalysisStore, report: dict, owner: int) -> None:
    analysis_id = store.save(report, "json", owner)["analysis_id"]
    assert store.count(owner) == 1
    assert store.delete_analysis(analysis_id, owner) is True
    assert store.delete_analysis(analysis_id, owner) is False
    assert store.get_analysis(analysis_id, owner) is None
    assert store.count(owner) == 0


def test_invalid_ids_are_rejected(store: AnalysisStore, owner: int) -> None:
    with pytest.raises(ValueError):
        store.get_analysis("../../etc/passwd", owner)
    with pytest.raises(ValueError):
        store.delete_analysis("not-an-id", owner)


def test_malformed_result_is_not_saved(store: AnalysisStore, owner: int) -> None:
    with pytest.raises(StorageError):
        store.save({"no": "summary"}, "json", owner)
    assert store.count(owner) == 0


def test_history_survives_reopening(tmp_path: Path, report: dict) -> None:
    db_path = tmp_path / "history.db"
    first = AnalysisStore(db_path)
    owner = first.authenticate(first.create_user("alice")).user_id
    analysis_id = first.save(report, "json", owner)["analysis_id"]
    first.close()
    second = AnalysisStore(db_path)
    try:
        assert second.get_analysis(analysis_id, owner) is not None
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


def test_version_1_database_is_upgraded(tmp_path: Path) -> None:
    db_path = tmp_path / "old.db"
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE analyses (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, source_type TEXT NOT NULL, "
        "overall_risk_level TEXT NOT NULL, total_risk_score INTEGER NOT NULL, "
        "total_findings INTEGER NOT NULL, result_json TEXT NOT NULL)"
    )
    conn.execute("PRAGMA user_version = 1")
    conn.commit()
    conn.close()

    store = AnalysisStore(db_path)
    try:
        key = store.create_user("alice")
        assert store.authenticate(key) is not None
    finally:
        store.close()
    conn = sqlite3.connect(db_path)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    conn.close()


# ---------- users and keys ----------
def test_create_user_returns_a_prefixed_random_key(store: AnalysisStore) -> None:
    key = store.create_user("alice")
    assert key.startswith("vm_") and len(key) > 40
    assert store.create_user("bob") != key


def test_authenticate_accepts_only_the_right_key(store: AnalysisStore) -> None:
    key = store.create_user("alice")
    assert store.authenticate(key).name == "alice"
    assert store.authenticate("vm_wrong-key-0123456789") is None
    assert store.authenticate("") is None
    assert store.authenticate("x" * 500) is None


def test_keys_are_not_stored_in_plain_text(tmp_path: Path) -> None:
    db_path = tmp_path / "history.db"
    store = AnalysisStore(db_path)
    key = store.create_user("alice")
    store.close()
    assert key.encode("utf-8") not in db_path.read_bytes()


def test_revoked_user_cannot_authenticate(store: AnalysisStore) -> None:
    key = store.create_user("alice")
    assert store.revoke_user("alice") is True
    assert store.authenticate(key) is None
    assert store.revoke_user("alice") is False


def test_duplicate_and_invalid_names_are_rejected(store: AnalysisStore) -> None:
    store.create_user("alice")
    with pytest.raises(ValueError, match="already exists"):
        store.create_user("alice")
    with pytest.raises(ValueError):
        store.create_user("a")
    with pytest.raises(ValueError):
        store.create_user("bad name!")


def test_list_users_never_includes_keys(store: AnalysisStore) -> None:
    key = store.create_user("alice")
    users = store.list_users()
    assert users[0]["name"] == "alice" and users[0]["active"] is True
    assert key not in str(users)
    