# AEGIS ONE — Cybersecurity Interview Prep (Q&A)

## 1. How do you enforce multi-tenant isolation?
PostgreSQL 16 Row-Level Security (`0023_pg_rls_tenant_isolation_up_pg.sql`) enables `ENABLE` and `FORCE ROW LEVEL SECURITY` on tenant tables using `current_setting('app.current_tenant_id', true)`. The application connects as `aegis_admin` with `NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, and `NOBYPASSRLS` so policies cannot be bypassed.

## 2. How did you prevent automated tests from touching the production database?
In `tests/conftest.py`, a fail-closed guard runs **before** importing `backend.app.*`, sets `DATABASE_URL_OVERRIDE` to a per-process temp SQLite file, and raises `RuntimeError` if any URL targets protected databases (`aegis_one_db`, `aegis_one_dev.db`, etc.). `tests/unit/test_phase8/conftest.py` adds the same guard before tenant seeding.

## 3. How does your session security work?
JWT access tokens (in memory on the frontend) pair with HttpOnly rotating refresh cookies and CSRF tokens. Logout revokes the session immediately (verified post-logout `GET /api/v1/auth/me` returns HTTP `401`). Active sessions are capped per user.

## 4. Why is Human-in-the-Loop (HITL) required before remediation?
To prevent false-positive detections from causing destructive outages. Orchestration enforces explicit human approval before protected response actions execute, and deception/honeypot components remain egress-restricted.

## 5. What is NOT yet verified in production?
Be transparent: external integrations (`Docker`, `Redis`, `Suricata`, `Zeek`, `Wazuh`, `MISP`, `OpenCTI`, `ClamAV`, `YARA`), live distributed Redis rate limiting, and production TLS/backup-restore drills are not yet run on a production host.
