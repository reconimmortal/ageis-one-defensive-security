"""AEGIS ONE — Memory-Bounded Sliding-Window Rate Limiter.

Protects authentication and sensitive endpoints against brute-force and
resource-exhaustion attacks without external cache dependencies.
"""
from __future__ import annotations

import math
import time
from collections import deque
from threading import Lock
from typing import Deque, Dict, Tuple

from fastapi import HTTPException, Request, status

MAX_TRACKED_KEYS = 10_000


class SlidingWindowRateLimiter:
    """Thread-safe, memory-bounded sliding-window rate limiter."""

    def __init__(self, max_requests: int, window_seconds: float, scope: str = "auth") -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.scope = scope
        self._buckets: Dict[str, Deque[float]] = {}
        self._lock = Lock()

    def _evict_if_full(self, now: float) -> None:
        """Bound memory usage by pruning stale buckets when key capacity is reached."""
        if len(self._buckets) < MAX_TRACKED_KEYS:
            return
        cutoff = now - self.window_seconds
        stale_keys = [k for k, dq in self._buckets.items() if not dq or dq[-1] <= cutoff]
        for k in stale_keys:
            del self._buckets[k]
        if len(self._buckets) >= MAX_TRACKED_KEYS:
            # Drop oldest bucket if still at capacity
            oldest_key = next(iter(self._buckets))
            del self._buckets[oldest_key]

    def check(self, key: str) -> Tuple[bool, int]:
        """Record an attempt for key and return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            self._evict_if_full(now)
            dq = self._buckets.get(key)
            if dq is None:
                dq = deque()
                self._buckets[key] = dq
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self.max_requests:
                retry_after = max(1, math.ceil(dq[0] + self.window_seconds - now))
                return False, retry_after
            dq.append(now)
            return True, 0

    def reset(self) -> None:
        """Clear all tracked rate-limit buckets (for testing)."""
        with self._lock:
            self._buckets.clear()


auth_login_limiter = SlidingWindowRateLimiter(max_requests=25, window_seconds=60.0, scope="auth_login")
auth_sensitive_limiter = SlidingWindowRateLimiter(max_requests=15, window_seconds=60.0, scope="auth_sensitive")


def _client_key(request: Request, scope: str) -> str:
    host = request.client.host if request.client else "unknown"
    return f"{scope}:{host}"


async def rate_limit_auth_login(request: Request) -> None:
    """FastAPI dependency enforcing rate limits on login attempts."""
    allowed, retry_after = auth_login_limiter.check(_client_key(request, "login"))
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many authentication attempts. Please retry later.",
            headers={"Retry-After": str(retry_after)},
        )


async def rate_limit_auth_sensitive(request: Request) -> None:
    """FastAPI dependency enforcing rate limits on token refresh and password reset."""
    allowed, retry_after = auth_sensitive_limiter.check(_client_key(request, request.url.path))
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded for sensitive authentication operation.",
            headers={"Retry-After": str(retry_after)},
        )
