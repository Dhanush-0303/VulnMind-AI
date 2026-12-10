"""Tests for app/core/scope.py. Run with: python -m pytest -v"""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

from app.core.scope import (
    AuthorizedScope,
    InvalidTargetError,
    ScopeConfigError,
    TargetNotAuthorizedError,
    main as scope_main,
    parse_target,
)


@pytest.fixture()
def scope() -> AuthorizedScope:
    return AuthorizedScope(["127.0.0.1", "192.168.56.0/24", "Lab.Example.com", "::1"])


# ---------- parsing ----------
@pytest.mark.parametrize(
    "bad",
    [
        "",
        "   ",
        "-sS",  # looks like a scanner option
        "--script=evil",
        "999.1.1.1",
        "1.2.3",
        "192.168.1.5/24",  # host bits set
        "10.0.0.0/33",
        "host name",  # space
        "bad_host.com",  # underscore
        "evil.com; rm -rf /",
        "a" * 300,
        "127.0.0.1\n10.0.0.1",
        "fe80::1%eth0",
    ],
)
def test_invalid_targets_rejected(bad: str) -> None:
    with pytest.raises(InvalidTargetError):
        parse_target(bad)


def test_non_text_target_rejected() -> None:
    with pytest.raises(InvalidTargetError):
        parse_target(12345)


def test_hostname_is_lowercased() -> None:
    assert parse_target("Lab.Example.COM") == "lab.example.com"


# ---------- allow / deny ----------
@pytest.mark.parametrize(
    "target, expected",
    [
        ("127.0.0.1", "127.0.0.1"),
        (" 127.0.0.1 ", "127.0.0.1"),
        ("192.168.56.10", "192.168.56.10"),
        ("192.168.56.0/25", "192.168.56.0/25"),  # subrange of an allowed range
        ("lab.example.com", "lab.example.com"),
        ("LAB.EXAMPLE.COM", "lab.example.com"),
        ("::1", "::1"),
    ],
)
def test_authorized_targets_allowed(scope: AuthorizedScope, target: str, expected: str) -> None:
    assert scope.check_target(target) == expected


@pytest.mark.parametrize(
    "target",
    [
        "8.8.8.8",
        "127.0.0.2",
        "192.168.57.1",
        "192.168.0.0/16",  # bigger than the allowed /24
        "192.168.56.0/23",  # overlaps, but not fully inside
        "other.example.com",
        "sub.lab.example.com",  # exact match only
        "::2",
    ],
)
def test_unauthorized_targets_denied(scope: AuthorizedScope, target: str) -> None:
    with pytest.raises(TargetNotAuthorizedError):
        scope.check_target(target)


def test_invalid_target_through_check_target(scope: AuthorizedScope) -> None:
    with pytest.raises(InvalidTargetError):
        scope.check_target("-sS")


# ---------- configuration ----------
def test_empty_allowlist_rejected() -> None:
    with pytest.raises(ScopeConfigError):
        AuthorizedScope([])


@pytest.mark.parametrize("broad", ["0.0.0.0/0", "10.0.0.0/8", "172.16.0.0/12", "::/0"])
def test_overly_broad_ranges_rejected(broad: str) -> None:
    with pytest.raises(ScopeConfigError, match="too broad"):
        AuthorizedScope([broad])


def test_bad_entry_in_allowlist_rejected() -> None:
    with pytest.raises(ScopeConfigError):
        AuthorizedScope(["127.0.0.1", "not a target!"])


def test_from_file_loads(tmp_path: Path) -> None:
    path = tmp_path / "assets.json"
    path.write_text(json.dumps({"authorized_assets": ["127.0.0.1"]}), encoding="utf-8")
    assert AuthorizedScope.from_file(path).check_target("127.0.0.1") == "127.0.0.1"


def test_from_file_missing(tmp_path: Path) -> None:
    with pytest.raises(ScopeConfigError):
        AuthorizedScope.from_file(tmp_path / "nope.json")


def test_from_file_invalid_json(tmp_path: Path) -> None:
    path = tmp_path / "assets.json"
    path.write_text("{oops", encoding="utf-8")
    with pytest.raises(ScopeConfigError):
        AuthorizedScope.from_file(path)


def test_from_file_wrong_shape(tmp_path: Path) -> None:
    path = tmp_path / "assets.json"
    path.write_text(json.dumps({"targets": ["127.0.0.1"]}), encoding="utf-8")
    with pytest.raises(ScopeConfigError):
        AuthorizedScope.from_file(path)


def test_project_authorized_assets_file_is_valid() -> None:
    """The real authorized_assets.json in the project root must load."""
    scope = AuthorizedScope.from_file()
    assert scope.check_target("127.0.0.1") == "127.0.0.1"


# ---------- audit logging ----------
def test_decisions_are_audit_logged(scope: AuthorizedScope, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO, logger="vulnmind.audit"):
        scope.check_target("127.0.0.1")
        with pytest.raises(TargetNotAuthorizedError):
            scope.check_target("8.8.8.8")
    text = caplog.text
    assert "SCOPE ALLOWED" in text
    assert "SCOPE DENIED (not authorized)" in text


# ---------- command line ----------
def test_cli_allowed_and_denied(capsys: pytest.CaptureFixture) -> None:
    assert scope_main(["127.0.0.1"]) == 0
    assert "ALLOWED" in capsys.readouterr().out
    assert scope_main(["8.8.8.8"]) == 1
    assert "DENIED" in capsys.readouterr().err
    assert scope_main([]) == 2
    