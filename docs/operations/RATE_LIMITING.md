# AEGIS ONE — Authentication Rate Limiting & Revocation Operations

## 1. Overview
AEGIS ONE protects authentication and sensitive session endpoints with a sliding-window rate limiter implemented in [`backend/app/core/rate_limit.py`](../../backend/app/core/rate_limit.py).

- **Login endpoint (`POST /api/v1/auth/login`):** `auth_login_limiter` — 25 requests per 60 seconds per client IP.
- **Sensitive auth endpoints (`/auth/refresh`, `/auth/password-reset/request`, `/auth/password-reset/confirm`):** `auth_sensitive_limiter` — 15 requests per 60 seconds per client IP and route path.
- Exceeded requests return **HTTP 429 Too Many Requests** with a `Retry-After` header.

## 2. Distributed vs. In-Memory Mode
- **Distributed (Redis):** Set `RATE_LIMIT_REDIS_URL` (e.g., `redis://127.0.0.1:6379/0`). `RedisSlidingWindowRateLimiter` uses Redis sorted sets (`ZREMRANGEBYSCORE`, `ZCARD`, `ZADD`, `EXPIRE`) under keys `aegis:ratelimit:<scope>:<client_key>`.
- **Automatic Fallback:** If `RATE_LIMIT_REDIS_URL` is unset, `redis` is not installed, or Redis is unreachable, the limiter logs a warning and falls back to the thread-safe, memory-bounded `SlidingWindowRateLimiter` (`MAX_TRACKED_KEYS = 10_000`).

## 3. Interaction with Token Revocation & Session Lifecycle
- Rate limiting gates request volume *before* credential verification or refresh-token rotation.
- On `POST /api/v1/auth/logout`, the active access token hash is recorded in `iam_revoked_tokens` and the session in `iam_sessions` is marked revoked.
- Refresh-token reuse triggers family-wide session revocation in `IAMService.refresh_tokens`.
- Periodic cleanup of expired `iam_sessions` and `iam_revoked_tokens` rows is performed via:
  ```bash
  python -m backend.app.cli gc_sessions --limit 1000
  ```
