"""Tests for the dashboard page, its files and the security policies around them."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.api import main as api
from app.api.main import create_app

WEB = Path(__file__).resolve().parent.parent / "app" / "web"


def make(tmp_path: Path) -> TestClient:
    return TestClient(create_app(db_path=tmp_path / "h.db"))


def test_dashboard_page_is_served_without_a_key(tmp_path: Path) -> None:
    response = make(tmp_path).get("/dashboard")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "VulnMind AI" in response.text


def test_dashboard_policy_allows_only_its_own_files(tmp_path: Path) -> None:
    csp = make(tmp_path).get("/dashboard").headers["content-security-policy"]
    assert "script-src 'self'" in csp and "style-src 'self'" in csp
    assert "default-src 'none'" in csp


def test_api_routes_keep_the_strict_policy(tmp_path: Path) -> None:
    csp = make(tmp_path).get("/health").headers["content-security-policy"]
    assert csp == api.SECURITY_HEADERS["Content-Security-Policy"]
    assert "script-src" not in csp


def test_page_has_no_inline_script_or_style(tmp_path: Path) -> None:
    html = make(tmp_path).get("/dashboard").text
    assert "<script>" not in html
    assert "style=" not in html
    assert '<script src="/dashboard/app.js"' in html


def test_script_and_style_are_served(tmp_path: Path) -> None:
    client = make(tmp_path)
    script = client.get("/dashboard/app.js")
    style = client.get("/dashboard/style.css")
    assert script.status_code == 200 and "javascript" in script.headers["content-type"]
    assert style.status_code == 200 and "text/css" in style.headers["content-type"]


def test_other_files_are_not_served(tmp_path: Path) -> None:
    client = make(tmp_path)
    assert client.get("/dashboard/dashboard.html").status_code in (401, 404)
    assert client.get("/dashboard/../main.py").status_code in (401, 404)


def test_script_renders_report_text_safely() -> None:
    source = (WEB / "app.js").read_text(encoding="utf-8")
    assert ".innerHTML" not in source
    assert "insertAdjacentHTML" not in source
    assert "document.write" not in source
    assert "eval(" not in source
    assert "localStorage" not in source and "sessionStorage" not in source
