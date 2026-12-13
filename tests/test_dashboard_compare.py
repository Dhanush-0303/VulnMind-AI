"""Tests for the dashboard's comparison panel."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.api.main import create_app

WEB = Path(__file__).resolve().parent.parent / "app" / "web"


def test_page_has_the_comparison_panel(tmp_path: Path) -> None:
    html = TestClient(create_app(db_path=tmp_path / "h.db")).get("/dashboard").text
    for element_id in ("compare-panel", "baseline", "current", "compare", "compare-meta", "compare-result"):
        assert f'id="{element_id}"' in html


def test_script_calls_the_compare_route_with_encoded_ids() -> None:
    source = (WEB / "app.js").read_text(encoding="utf-8")
    assert "/compare?baseline=" in source
    assert "encodeURIComponent(baseline)" in source and "encodeURIComponent(current)" in source


def test_comparison_text_is_inserted_as_plain_text() -> None:
    source = (WEB / "app.js").read_text(encoding="utf-8")
    assert ".innerHTML" not in source
    assert "insertAdjacentHTML" not in source
    assert "line.textContent = describeFinding" in source


def test_page_still_has_no_inline_script_or_style(tmp_path: Path) -> None:
    html = TestClient(create_app(db_path=tmp_path / "h.db")).get("/dashboard").text
    assert "<script>" not in html and "style=" not in html
    