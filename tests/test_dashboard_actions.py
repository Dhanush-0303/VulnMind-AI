"""Tests for the dashboard's download and delete controls."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.api.main import create_app

WEB = Path(__file__).resolve().parent.parent / "app" / "web"


def test_page_has_download_and_delete_controls(tmp_path: Path) -> None:
    html = TestClient(create_app(db_path=tmp_path / "h.db")).get("/dashboard").text
    assert 'id="download"' in html
    assert 'id="delete"' in html


def test_script_deletes_with_the_key_and_downloads_locally() -> None:
    source = (WEB / "app.js").read_text(encoding="utf-8")
    assert 'method: "DELETE"' in source
    assert "URL.createObjectURL" in source
    assert "confirm(" in source
    assert "localStorage" not in source and "sessionStorage" not in source


def test_script_still_avoids_html_injection() -> None:
    source = (WEB / "app.js").read_text(encoding="utf-8")
    assert ".innerHTML" not in source
    assert "insertAdjacentHTML" not in source
    