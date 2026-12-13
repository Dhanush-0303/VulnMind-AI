"""Tests for rate limiting: the sliding-window counter and the API limits.

Uses a fake clock, so no test has to wait a real minute.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.api.main import create_app
from app.core.rate_limit import RateLimitSettings, SlidingWindowLimiter
from app.core.storage import AnalysisStore

SAMPLE = (Path(__file__).resolve().parent.parent / "sample_reports" / "sample_scan.json").read_bytes()


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture()
def clock() -> FakeClock:
    return FakeClock()


def new_user(db_path: Path, name: str) -> str:
    store = AnalysisStore(db_path)
    try:
        return store.create_user(name)
    finally:
        store.close()


def make_client(db_path: Path, settings: RateLimitSettings, clock: FakeClock) -> TestClient:
    return TestClient(create_app(db_path=db_path, settings=settings, clock=clock), raise_server_exceptions=False)


def upload(client: TestClient, key: str):
    return client.post(
        "/analyze",
        headers={"X-API-Key": key},
        files={"file": ("s.json", SAMPLE, "application/octet-stream")},
    )


# ---------- the counter itself ----------
def test_limiter_refuses_after_limit_and_recovers(clock: FakeClock) -> None:
    limiter = SlidingWindowLimiter(2, 60, clock)
    assert limiter.take("a") is None
    assert limiter.take("a") is None
    wait = limiter.take("a")
    assert wait is not None and 0 < wait <= 60
    clock.advance(60)
    assert limiter.take("a") is None


def test_keys_have_separate_budgets(clock: FakeClock) -> None:
    limiter = SlidingWindowLimiter(1, 60, clock)
    assert limiter.take("a") is None
    assert limiter.take("b") is None
    assert limiter.take("a") is not None


def test_add_counts_without_refusing(clock: FakeClock) -> None:
    limiter = SlidingWindowLimiter(1, 60, clock)
    limiter.add("a")
    assert limiter.wait_time("a") is not None
    assert limiter.take("a") is not None


def test_wait_time_does_not_record(clock: FakeClock) -> None:
    limiter = SlidingWindowLimiter(1, 60, clock)
    assert limiter.wait_time("a") is None
    assert limiter.wait_time("a") is None
    assert limiter.take("a") is None


def test_invalid_limits_are_rejected() -> None:
    with pytest.raises(ValueError):
        SlidingWindowLimiter(0)
    with pytest.raises(ValueError):
        SlidingWindowLimiter(5, window=0)


# ---------- the API ----------
def test_upload_limit_returns_429_with_retry_after(tmp_path: Path, clock: FakeClock) -> None:
    db = tmp_path / "h.db"
    key = new_user(db, "alice")
    client = make_client(db, RateLimitSettings(uploads_per_minute=2), clock)
    assert upload(client, key).status_code == 200
    assert upload(client, key).status_code == 200
    refused = upload(client, key)
    assert refused.status_code == 429
    assert int(refused.headers["retry-after"]) >= 1
    clock.advance(61)
    assert upload(client, key).status_code == 200


def test_request_limit_is_per_user(tmp_path: Path, clock: FakeClock) -> None:
    db = tmp_path / "h.db"
    alice = new_user(db, "alice")
    bob = new_user(db, "bob")
    client = make_client(db, RateLimitSettings(requests_per_minute=2), clock)
    assert client.get("/analyses", headers={"X-API-Key": alice}).status_code == 200
    assert client.get("/analyses", headers={"X-API-Key": alice}).status_code == 200
    assert client.get("/analyses", headers={"X-API-Key": alice}).status_code == 429
    assert client.get("/analyses", headers={"X-API-Key": bob}).status_code == 200


def test_failed_logins_block_the_address_then_expire(tmp_path: Path, clock: FakeClock) -> None:
    db = tmp_path / "h.db"
    key = new_user(db, "alice")
    client = make_client(db, RateLimitSettings(failed_logins_per_minute=2), clock)
    bad = {"X-API-Key": "vm_wrong-0123456789"}
    assert client.get("/analyses", headers=bad).status_code == 401
    assert client.get("/analyses", headers=bad).status_code == 401
    assert client.get("/analyses", headers=bad).status_code == 429
    # The block covers the whole address for the window, so even the valid key waits.
    assert client.get("/analyses", headers={"X-API-Key": key}).status_code == 429
    clock.advance(61)
    assert client.get("/analyses", headers={"X-API-Key": key}).status_code == 200
    