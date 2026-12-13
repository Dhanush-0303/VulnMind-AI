"""Tests for key rotation and the manage_users command line."""

from __future__ import annotations

from pathlib import Path

from app.core.storage import AnalysisStore
from manage_users import main


def test_rotation_replaces_the_key(tmp_path: Path) -> None:
    store = AnalysisStore(tmp_path / "h.db")
    try:
        old = store.create_user("alice")
        new = store.rotate_user("alice")
        assert new is not None and new != old and new.startswith("vm_")
        assert store.authenticate(old) is None
        assert store.authenticate(new).name == "alice"
    finally:
        store.close()


def test_rotating_unknown_or_revoked_user_returns_none(tmp_path: Path) -> None:
    store = AnalysisStore(tmp_path / "h.db")
    try:
        assert store.rotate_user("ghost") is None
        store.create_user("bob")
        store.revoke_user("bob")
        assert store.rotate_user("bob") is None
    finally:
        store.close()


def test_new_key_is_not_stored_in_plain_text(tmp_path: Path) -> None:
    db_path = tmp_path / "h.db"
    store = AnalysisStore(db_path)
    store.create_user("alice")
    new = store.rotate_user("alice")
    store.close()
    assert new is not None
    assert new.encode("utf-8") not in db_path.read_bytes()


def test_cli_create_rotate_revoke(tmp_path: Path, capsys) -> None:
    db = tmp_path / "h.db"
    assert main(["--db", str(db), "create", "carol"]) == 0
    created = capsys.readouterr().out.strip().splitlines()[-1]
    assert created.startswith("vm_")

    assert main(["--db", str(db), "rotate", "carol"]) == 0
    rotated = capsys.readouterr().out.strip().splitlines()[-1]
    assert rotated != created

    store = AnalysisStore(db)
    try:
        assert store.authenticate(created) is None
        assert store.authenticate(rotated).name == "carol"
    finally:
        store.close()

    assert main(["--db", str(db), "revoke", "carol"]) == 0
    capsys.readouterr()
    assert main(["--db", str(db), "revoke", "carol"]) == 1
    assert main(["--db", str(db), "rotate", "nobody"]) == 1
    