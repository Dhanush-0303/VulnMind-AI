"""Tests for the targets (ownership verification) API. No network: proofs come from a fake fetcher."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.api.main import VERIFY_ATTEMPTS_PER_MINUTE, create_app
from app.core.storage import AnalysisStore

HOST = "app.example.com"


def new_user(db_path: Path, name: str) -> dict[str, str]:
    store = AnalysisStore(db_path)
    try:
        return {"X-API-Key": store.create_user(name)}
    finally:
        store.close()


@pytest.fixture()
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "history.db"


@pytest.fixture()
def proofs() -> dict[str, str]:
    """What each fake website 'publishes' at its verification URL."""
    return {}


@pytest.fixture()
def client(db_path: Path, proofs: dict[str, str]) -> TestClient:
    app = create_app(db_path=db_path, target_fetcher=lambda host: proofs.get(host, ""))
    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture()
def alice(db_path: Path) -> dict[str, str]:
    return new_user(db_path, "alice")


@pytest.fixture()
def bob(db_path: Path) -> dict[str, str]:
    return new_user(db_path, "bob")


def register(client: TestClient, headers: dict[str, str], hostname: str = HOST):
    return client.post("/targets", headers=headers, json={"hostname": hostname})


def verify(client: TestClient, headers: dict[str, str], hostname: str = HOST):
    return client.post("/targets/verify", headers=headers, json={"hostname": hostname})


def test_register_returns_token_and_instructions(client, alice) -> None:
    response = register(client, alice, "App.Example.com")
    body = response.json()
    assert response.status_code == 201
    assert body["hostname"] == HOST
    assert body["verified"] is False
    assert body["instructions"]["url"] == f"https://{HOST}/.well-known/vulnmind-verify.txt"
    assert body["instructions"]["file_content"].startswith("vulnmind-verify-")


def test_register_rejects_ip_address(client, alice) -> None:
    response = register(client, alice, "127.0.0.1")
    assert response.status_code == 422
    assert "hostname" in response.json()["detail"]


def test_register_rejects_missing_hostname(client, alice) -> None:
    assert client.post("/targets", headers=alice, json={}).status_code == 422


def test_list_shows_own_targets(client, alice) -> None:
    register(client, alice, "one.example.com")
    register(client, alice, "two.example.com")
    items = client.get("/targets", headers=alice).json()["items"]
    assert [item["hostname"] for item in items] == ["one.example.com", "two.example.com"]


def test_verify_success_marks_target_verified(client, alice, proofs) -> None:
    token = register(client, alice).json()["instructions"]["file_content"]
    proofs[HOST] = token + "\n"
    response = verify(client, alice)
    body = response.json()
    assert response.status_code == 200
    assert body["verified"] is True and body["verified_at"]
    assert "instructions" not in body  # the token is no longer shown once it is not needed
    listed = client.get("/targets", headers=alice).json()["items"]
    assert listed[0]["verified"] is True


def test_verify_with_wrong_proof_fails(client, alice, proofs) -> None:
    register(client, alice)
    proofs[HOST] = "not-the-token"
    response = verify(client, alice)
    assert response.status_code == 422
    assert client.get("/targets", headers=alice).json()["items"][0]["verified"] is False


def test_verify_without_registering_is_conflict(client, alice) -> None:
    assert verify(client, alice).status_code == 409


def test_verify_attempts_are_rate_limited(client, alice) -> None:
    register(client, alice)
    for _ in range(VERIFY_ATTEMPTS_PER_MINUTE):
        assert verify(client, alice).status_code == 422
    response = verify(client, alice)
    assert response.status_code == 429
    assert "retry-after" in response.headers


def test_delete_target(client, alice) -> None:
    register(client, alice)
    assert client.delete(f"/targets/{HOST}", headers=alice).status_code == 204
    assert client.delete(f"/targets/{HOST}", headers=alice).status_code == 404
    assert client.get("/targets", headers=alice).json()["items"] == []


def test_other_users_cannot_see_or_touch_targets(client, alice, bob, proofs) -> None:
    alice_token = register(client, alice).json()["instructions"]["file_content"]

    assert client.get("/targets", headers=bob).json()["items"] == []
    assert verify(client, bob).status_code == 409  # Bob never registered it
    assert client.delete(f"/targets/{HOST}", headers=bob).status_code == 404

    # Even with Alice's proof published, Bob cannot claim the domain with it.
    proofs[HOST] = alice_token
    bob_claim = register(client, bob).json()
    assert bob_claim["instructions"]["file_content"] != alice_token
    assert verify(client, bob).status_code == 422

    # Alice's claim is untouched.
    assert verify(client, alice).json()["verified"] is True


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/targets"),
        ("POST", "/targets"),
        ("POST", "/targets/verify"),
        ("DELETE", f"/targets/{HOST}"),
    ],
)
def test_targets_routes_need_a_key(client, method, path) -> None:
    assert client.request(method, path).status_code == 401
    assert client.request(method, path, headers={"X-API-Key": "vm_wrong"}).status_code == 401


def test_registration_is_audit_logged(client, alice, caplog) -> None:
    with caplog.at_level(logging.INFO, logger="vulnmind.audit"):
        register(client, alice)
    assert "target_registered" in caplog.text
    