"""Simple sliding-window in-memory rate limiter for abuse protection."""
from __future__ import annotations

from collections import deque
import threading
import time


class SlidingWindowRateLimiter:
    """Thread-safe per-bucket sliding-window rate limiter."""

    def __init__(self, *, clock=time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._events: dict[str, deque[float]] = {}

    def check_and_record(self, key: str, *, limit: int, window_seconds: int) -> tuple[bool, int]:
        """Record an event if under limit; return (allowed, retry_after_seconds)."""
        if limit <= 0 or window_seconds <= 0:
            return True, 0
        now = float(self._clock())
        cutoff = now - float(window_seconds)
        with self._lock:
            bucket = self._events.get(key)
            if bucket is None:
                bucket = deque()
                self._events[key] = bucket
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                retry_after = max(1, int(bucket[0] + window_seconds - now) + 1)
                return False, retry_after
            bucket.append(now)
            return True, 0
