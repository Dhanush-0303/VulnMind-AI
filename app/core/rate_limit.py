"""Simple in-memory rate limiting (Phase 6, Day 18).

A sliding window: each key (a user name or a client address) may make at most
`limit` events in any `window` seconds. Counts live in memory, so they reset
when the server restarts. That is fine for one local server; a shared or
multi-process deployment would need a shared store.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass

WINDOW_SECONDS = 60.0


@dataclass(frozen=True)
class RateLimitSettings:
    """How many events are allowed per minute."""

    requests_per_minute: int = 60  # per user, all protected routes
    uploads_per_minute: int = 10  # per user, POST /analyze only
    failed_logins_per_minute: int = 10  # per client address, bad or missing keys


class SlidingWindowLimiter:
    """Counts recent events per key and refuses events beyond the limit."""

    def __init__(
        self,
        limit: int,
        window: float = WINDOW_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if limit < 1:
            raise ValueError("limit must be at least 1")
        if window <= 0:
            raise ValueError("window must be positive")
        self.limit = limit
        self.window = window
        self._clock = clock
        self._events: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str) -> deque[float]:
        """Events for a key that are still inside the window. Call with the lock held."""
        now = self._clock()
        events = self._events.setdefault(key, deque())
        while events and now - events[0] >= self.window:
            events.popleft()
        return events

    def wait_time(self, key: str) -> float | None:
        """Seconds until the key may act again, or None if it may act now. Records nothing."""
        with self._lock:
            events = self._recent(key)
            if len(events) < self.limit:
                return None
            return self.window - (self._clock() - events[0])

    def take(self, key: str) -> float | None:
        """Record one event if allowed. Returns None when allowed, or the wait in seconds when refused."""
        with self._lock:
            events = self._recent(key)
            if len(events) >= self.limit:
                return self.window - (self._clock() - events[0])
            events.append(self._clock())
            return None

    def add(self, key: str) -> None:
        """Record one event without checking the limit (used for failed logins)."""
        with self._lock:
            self._recent(key).append(self._clock())
            