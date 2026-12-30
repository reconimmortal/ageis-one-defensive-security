"""Unit tests for RedisSlidingWindowRateLimiter and in-memory fallback (H-02)."""

from typing import Dict, List, Tuple

from backend.app.core.rate_limit import RedisSlidingWindowRateLimiter


class _FakePipeline:
    def __init__(self, store: Dict[str, Dict[str, float]]):
        self._store = store
        self._ops: List[Tuple[str, Tuple]] = []

    def zremrangebyscore(self, key: str, min_score: float, max_score: float):
        self._ops.append(("zremrangebyscore", (key, min_score, max_score)))
        return self

    def zcard(self, key: str):
        self._ops.append(("zcard", (key,)))
        return self

    def zadd(self, key: str, mapping: Dict[str, float]):
        self._ops.append(("zadd", (key, mapping)))
        return self

    def expire(self, key: str, ttl: int):
        self._ops.append(("expire", (key, ttl)))
        return self

    def execute(self):
        results = []
        for op, args in self._ops:
            if op == "zremrangebyscore":
                key, min_s, max_s = args
                bucket = self._store.setdefault(key, {})
                to_del = [m for m, s in bucket.items() if min_s <= s <= max_s]
                for m in to_del:
                    del bucket[m]
                results.append(len(to_del))
            elif op == "zcard":
                key = args[0]
                results.append(len(self._store.get(key, {})))
            elif op == "zadd":
                key, mapping = args
                bucket = self._store.setdefault(key, {})
                bucket.update(mapping)
                results.append(len(mapping))
            elif op == "expire":
                results.append(True)
        self._ops.clear()
        return results


class _FakeRedis:
    def __init__(self):
        self.store: Dict[str, Dict[str, float]] = {}

    def pipeline(self):
        return _FakePipeline(self.store)

    def zrange(self, key: str, start: int, end: int, withscores: bool = False):
        items = sorted(self.store.get(key, {}).items(), key=lambda kv: kv[1])
        sliced = items[start : (None if end == -1 else end + 1)]
        return sliced if withscores else [k for k, _ in sliced]


class _BrokenRedis:
    def pipeline(self):
        raise ConnectionError("Redis unavailable")


def test_redis_rate_limiter_enforces_across_workers():
    """Verify two limiter instances sharing Redis enforce a single combined limit."""
    shared_redis = _FakeRedis()
    worker1 = RedisSlidingWindowRateLimiter(
        max_requests=3, window_seconds=60.0, scope="login", redis_client=shared_redis
    )
    worker2 = RedisSlidingWindowRateLimiter(
        max_requests=3, window_seconds=60.0, scope="login", redis_client=shared_redis
    )

    assert worker1.check("10.0.0.5") == (True, 0)
    assert worker2.check("10.0.0.5") == (True, 0)
    assert worker1.check("10.0.0.5") == (True, 0)

    allowed, retry_after = worker2.check("10.0.0.5")
    assert allowed is False
    assert retry_after >= 1


def test_redis_rate_limiter_falls_back_to_memory_on_error():
    """Verify Redis errors gracefully fall back to in-memory SlidingWindowRateLimiter."""
    limiter = RedisSlidingWindowRateLimiter(
        max_requests=2, window_seconds=60.0, scope="login", redis_client=_BrokenRedis()
    )
    assert limiter.check("10.0.0.9") == (True, 0)
    assert limiter.check("10.0.0.9") == (True, 0)
    allowed, retry_after = limiter.check("10.0.0.9")
    assert allowed is False
    assert retry_after >= 1
