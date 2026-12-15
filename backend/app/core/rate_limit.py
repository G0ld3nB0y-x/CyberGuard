"""Simple in-process sliding-window rate limiter.

LIMITATION: counters live in process memory, so they are per-worker and reset on
restart. It is a first line of defence for auth endpoints. Phase 6 replaces the
store with Redis for a shared, multi-instance limit.
"""
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request

from app.core.config import get_settings

_store: dict[str, deque[float]] = defaultdict(deque)


def reset_rate_limits() -> None:
    _store.clear()


class RateLimit:
    def __init__(self, name: str, times: int, seconds: int):
        self.name, self.times, self.seconds = name, times, seconds

    def __call__(self, request: Request) -> None:
        if not get_settings().rate_limit_enabled:
            return
        ip = request.client.host if request.client else "unknown"
        key = f"{self.name}:{ip}"
        now = time.monotonic()
        q = _store[key]
        while q and now - q[0] > self.seconds:
            q.popleft()
        if len(q) >= self.times:
            raise HTTPException(
                status_code=429, detail="Trop de requêtes. Réessayez plus tard.",
                headers={"Retry-After": str(self.seconds)},
            )
        q.append(now)
