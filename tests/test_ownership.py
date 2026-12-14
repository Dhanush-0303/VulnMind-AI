"""Tests for target ownership verification."""

from __future__ import annotations

import logging
import socket

import pytest

from app.core import ownership
from app.core.ownership import (
    MAX_TARGETS_PER_USER,
    OwnershipError,
    TargetRegistry,
    VerificationFailedError,
    verification_instructions,
)
from app.core.scope import InvalidTargetError, TargetNotAuthorizedError


@pytest.fixture()
def registry(tmp_path):
    return TargetRegistry(tmp_path / "targets.db", fetcher=lambda host: "")


def registry_serving(tmp_path, body_for):
    """Registry whose fetcher returns whatever body_for(host) gives."""
    return TargetRegistry(tmp_path / "t.db", fetcher=body_for)


def test_register_creates_unverified_claim(registry):
    claim = registry.register(1, "App.Example.com")
    assert claim.hostname == "app.example.com"
    assert claim.token.startswith("vulnmind-verify-")
    assert not claim.verified


def test_register_is_idempotent(registry):
    first = registry.register(1, "app.example.com")
    second = registry.register(1, "APP.example.com")
    assert first.token == second.token


@pytest.mark.parametrize(
    "bad",
    ["127.0.0.1", "192.168.1.0/24", "localhost", "printer.local", "", "-bad.example.com"],
)
def test_register_rejects_non_hostnames(registry, bad):
    with pytest.raises(InvalidTargetError):
        registry.register(1, bad)


def test_verify_success(tmp_path):
    holder = {}
    reg = registry_serving(tmp_path, lambda host: holder["token"] + "\n")
    claim = reg.register(1, "app.example.com")
    holder["token"] = claim.token
    verified = reg.verify(1, "app.example.com")
    assert verified.verified
    assert reg.is_verified(1, "app.example.com")


def test_verify_wrong_token_fails(tmp_path):
    reg = registry_serving(tmp_path, lambda host: "some-other-token")
    reg.register(1, "app.example.com")
    with pytest.raises(VerificationFailedError):
        reg.verify(1, "app.example.com")
    assert not reg.is_verified(1, "app.example.com")


def test_verify_fetch_error_fails(tmp_path):
    def broken(host):
        raise OSError("network down")

    reg = registry_serving(tmp_path, broken)
    reg.register(1, "app.example.com")
    with pytest.raises(VerificationFailedError):
        reg.verify(1, "app.example.com")


def test_other_user_is_not_verified(tmp_path):
    holder = {}
    reg = registry_serving(tmp_path, lambda host: holder["token"])
    claim = reg.register(1, "app.example.com")
    holder["token"] = claim.token
    reg.verify(1, "app.example.com")
    assert reg.is_verified(1, "app.example.com")
    assert not reg.is_verified(2, "app.example.com")


def test_require_verified(tmp_path):
    holder = {}
    reg = registry_serving(tmp_path, lambda host: holder["token"])
    claim = reg.register(1, "app.example.com")
    with pytest.raises(TargetNotAuthorizedError):
        reg.require_verified(1, "app.example.com")
    holder["token"] = claim.token
    reg.verify(1, "app.example.com")
    assert reg.require_verified(1, "App.Example.com") == "app.example.com"


def test_remove(registry):
    registry.register(1, "app.example.com")
    assert registry.remove(1, "app.example.com") is True
    assert registry.get(1, "app.example.com") is None
    assert registry.remove(1, "app.example.com") is False


def test_target_limit(registry):
    for number in range(MAX_TARGETS_PER_USER):
        registry.register(1, f"site{number}.example.com")
    with pytest.raises(OwnershipError):
        registry.register(1, "one-too-many.example.com")


def test_default_fetcher_refuses_private_address(monkeypatch):
    monkeypatch.setattr(
        ownership.socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))
        ],
    )

    def must_not_connect(*args, **kwargs):
        raise AssertionError("A connection must not be attempted.")

    monkeypatch.setattr(ownership.http.client, "HTTPSConnection", must_not_connect)
    with pytest.raises(VerificationFailedError):
        ownership.fetch_verification_file("sneaky.example.com")


def test_audit_log_records_verification(tmp_path, caplog):
    holder = {}
    reg = registry_serving(tmp_path, lambda host: holder["token"])
    claim = reg.register(1, "app.example.com")
    holder["token"] = claim.token
    with caplog.at_level(logging.INFO, logger="vulnmind.audit"):
        reg.verify(1, "app.example.com")
    assert "target_verified" in caplog.text


def test_instructions_show_url_and_token(registry):
    claim = registry.register(1, "app.example.com")
    info = verification_instructions(claim)
    assert info["url"] == "https://app.example.com/.well-known/vulnmind-verify.txt"
    assert info["file_content"] == claim.token
    