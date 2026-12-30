# Gap Register – AEGIS ONE (Step 13)

This document enumerates all remaining gaps identified during the final enterprise acceptance audit and prior assessments.  Each entry records a unique identifier, the original requirement, evidence of the gap, affected source files, root cause, dependencies, proposed remediation, verification criteria, and severity classification.

| ID | Requirement / Expected Behavior | Evidence (file / test / audit) | Affected Files | Root Cause | Dependencies | Proposed Correction | Verification Criteria | Severity |
|----|--------------------------------|--------------------------------|----------------|------------|--------------|---------------------|-----------------------|----------|
| **H‑01** | Audit service must persist audit entries across process restarts for tamper‑evidence. | `backend/app/audit/service.py` previously stored `_entries` in memory only. | `backend/app/audit/service.py`, `backend/app/db/models/audit_orm.py`, `backend/app/db/migrations/0011_audit_ledger_*`, `backend/app/main.py` | In-memory only implementation. | Migration `0011` (`audit_ledger`). | **CLOSED:** Added `audit_ledger` migration `0011`, `AuditLedgerRecord` ORM, and `AuditService` persistence + startup reload. | `tests/unit/test_audit_persistence.py` passes (SQLite restart + chain verification). | **High** |
| **H‑02** | Rate‑limiting must work across multiple worker processes / containers. | `backend/app/core/rate_limit.py` previously used process-local memory only. | `backend/app/core/rate_limit.py`, `backend/app/core/config.py` | In-memory limiter only. | Redis server (optional). | **CLOSED:** Added `RedisSlidingWindowRateLimiter` with `RATE_LIMIT_REDIS_URL` and automatic fallback to `SlidingWindowRateLimiter`. | `tests/unit/test_rate_limit_redis.py` passes (multi-worker shared store + fallback). | **High** |
| **H‑03** | Documentation of rate‑limit behavior, configuration and revocation flow is missing. | `docs/operations/RATE_LIMITING.md` was absent. | `docs/operations/RATE_LIMITING.md` | Documentation never authored. | H‑02. | **CLOSED:** Authored `docs/operations/RATE_LIMITING.md`. | Reviewed against `rate_limit.py` and `auth.py`. | **Medium** |
| **H‑04** | Containerisation artefacts (Dockerfile, docker‑compose) are absent, impeding reproducible builds and deployments. | `Dockerfile`, `Dockerfile.frontend`, `docker-compose.yml` were absent. | `Dockerfile`, `Dockerfile.frontend`, `docker-compose.yml` | No containerisation effort delivered. | Docker runtime (for image build). | **CLOSED (files authored; Docker build unexecuted locally):** Added `Dockerfile`, `Dockerfile.frontend`, `docker-compose.yml`. | Static review complete; `docker compose build` pending Docker daemon. | **Medium** |
| **H‑05** | PostgreSQL 16 compatibility has not been validated against a live PG instance. | Migrations exist (`backend/app/db/migrations/*.sql`) but only exercised against SQLite in CI. | Migration manager, DB models, `.env.example` mentions PG but no instance. | Lack of local PostgreSQL server; network restrictions prevent pulling Docker image. | PostgreSQL 16 server (Docker or external). | Provision temporary PostgreSQL 16 (docker run `postgres:16`), run migration manager against it, execute subset of integration tests covering IAM & session lifecycle. | All targeted tests pass; `psql` schema matches expectations; no migration errors. | **Critical** |
| **H‑06** | Frontend build pipeline is non‑functional; `node_modules` missing and no build scripts. | `frontend/package.json` and `node_modules` were missing. | `frontend/package.json`, `frontend/package-lock.json` | No frontend dependency installation. | Node.js toolchain. | **CLOSED:** `frontend/package.json` and `package-lock.json` present; `npm run build` (`tsc && vite build`) passes. | `npm run build` exits 0 and outputs `frontend/dist/`. | **Medium** |
| **H‑07** | Backup and disaster‑recovery documentation is absent. | `docs/ops/BACKUP_RECOVERY.md` was absent. | `docs/ops/BACKUP_RECOVERY.md` | Documentation gap. | None. | **CLOSED:** Authored `docs/ops/BACKUP_RECOVERY.md`. | Covers SQLite online backup, `pg_dump`, and `audit_ledger` verification. | **Low** |
| **H‑08** | Operational run‑book (startup, health checks, monitoring) missing. | `docs/ops/OPERATIONAL_RUNBOOK.md` was absent. | `docs/ops/OPERATIONAL_RUNBOOK.md` | Documentation gap. | None. | **CLOSED:** Authored `docs/ops/OPERATIONAL_RUNBOOK.md`. | Verified against `uvicorn backend.app.main:app` and `/healthz/*` endpoints. | **Low** |
| **H‑09** | Dependency lock files are incomplete; missing exact version pins for Python and frontend packages. | `requirements.lock.txt` was absent. | `requirements.lock.txt`, `frontend/package-lock.json` | No pinning process in CI. | None. | **CLOSED:** Generated `requirements.lock.txt` via `pip freeze`; `frontend/package-lock.json` present. | Lock files match installed `.venv` and `frontend/node_modules`. | **Low** |

*All other modules were assessed as complete or not applicable.*

---

**Next actions** (to be tracked via the release checklist):
1. Implement audit persistence (H‑01).
2. Add distributed rate limiter (H‑02) and documentation (H‑03).
3. Create Docker artefacts (H‑04).
4. Validate PostgreSQL 16 compatibility (H‑05).
5. Fix frontend build pipeline (H‑06).
6. Add missing operational docs (H‑07‑H‑09).
7. Run full test suite after each remediation and update the release checklist.
