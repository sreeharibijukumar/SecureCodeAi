"""A tiny in-memory sliding-window rate limiter.

Good enough for a single-process prototype (login brute-force protection and
scan-creation throttling). A shared store such as Redis would be needed to
scale across workers.
"""
from __future__ import annotations

import time
from collections import defaultdict, deque
from threading import Lock

from fastapi import HTTPException, Request, status

from app.core.config import settings


class SlidingWindowLimiter:
    def __init__(self, limit: int, window_seconds: int):
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            hits = self._hits[key]
            while hits and now - hits[0] > self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


def rate_limit_dependency(limiter: SlidingWindowLimiter, scope: str):
    """Build a FastAPI dependency that throttles per client IP."""

    def _dependency(request: Request) -> None:
        if not settings.rate_limit_enabled:
            return
        client = request.client.host if request.client else "unknown"
        if not limiter.allow(f"{scope}:{client}"):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many requests. Please wait a moment and try again.",
            )

    return _dependency


login_limiter = SlidingWindowLimiter(limit=10, window_seconds=60)
register_limiter = SlidingWindowLimiter(limit=10, window_seconds=300)
scan_limiter = SlidingWindowLimiter(limit=30, window_seconds=300)