# AEGIS ONE — Database Safety Audit Report (Phase A)

**Date:** 2026-12-25  
**Scope:** Read-only audit of database configuration, migration manager, and pytest fixtures.  
**Execution Status:** No tests, migrations, database writes, Git mutations, or service launches were executed during Phase A.

---

## Executive Summary

> [!CAUTION]
> **Running `pytest` in the current environment is NOT isolated and is UNSAFE without explicit test database overrides.**  
> The global application engine currently resolves to **PostgreSQL (`aegis_one_db`)** rather than SQLite fallback, and the root `autouse=True` session fixture (`tests/conftest.py`) executes `migration_manager.apply_phase10b_migration(engine)` directly against that global engine.

---

## 1. Effective Database Backend & Target

Inspected via read-only attribute check on `backend.app.core.config.settings` (credentials, host, user, and connection string redacted):

| Property | Value |
|---|---|
| `AEGIS_ENV` | `development` |
| `DATABASE_URL_OVERRIDE` set | `False` |
| `POSTGRES_PASSWORD` set | `True` |
| Effective SQLAlchemy scheme | `postgresql+asyncpg` |
| Effective database target | `aegis_one_db` |

### Existing SQLite Files in Repository Root

| File | Size (bytes) | Last Modified |
|---|---|---|
| `aegis_one_clean_dev.db` | 0 | 2026-11-26 17:47:02 |
| `aegis_one_dev.db` | 1,519,616 | 2026-12-05 13:56:46 |
| `aegis_one_stage1_test.db` | 724,992 | 2026-12-03 21:50:41 |
| `aegis_one_stage2_test.db` | 335,872 | 2026-12-03 22:40:51 |

None of these SQLite files were opened, modified, or deleted during Phase A.

---

## 2. Environment / `.env` Override Behavior

In `backend/app/core/config.py`:

- `Settings` loads `.env` (`env_file=".env"`, `case_sensitive=True`).
- `Settings.database_url` resolution priority:
  1. `DATABASE_URL_OVERRIDE` (if truthy)
  2. `postgresql+asyncpg://{POSTGRES_USER}:{POSTGRES_PASSWORD}@{POSTGRES_SERVER}:{POSTGRES_PORT}/{POSTGRES_DB}` (if `POSTGRES_PASSWORD` is truthy)
  3. Fallback: `sqlite+aiosqlite:///./aegis_one_dev.db`
- Because `POSTGRES_PASSWORD` is currently set and `DATABASE_URL_OVERRIDE` is unset, the SQLite fallback is **overridden** and the application engine targets `postgresql+asyncpg` / `aegis_one_db`.

---

## 3. Root Autouse Fixture Migration Behavior

In `tests/conftest.py`:

- Imports global `engine` from `backend.app.db.session`.
- Defines a session-scoped `autouse=True` fixture `_migrate_phase10b_test_db`:
  ```python
  @pytest_asyncio.fixture(scope="session", autouse=True)
  async def _migrate_phase10b_test_db():
      await migration_manager.apply_phase10b_migration(engine)
      await engine.dispose()
      yield
      await engine.dispose()
  ```
- **Risk:** Executing even a single pure unit test anywhere under `tests/` triggers `apply_phase10b_migration(engine)` (migration `0010`) against `aegis_one_db` (or `aegis_one_dev.db` if `POSTGRES_PASSWORD` is unset).
- Also defines `bootstrap_test_admin` (non-autouse), which calls `iam_service.bootstrap_admin(...)` against the configured database.

---

## 4. Risk of Accessing `aegis_one_db` or `aegis_one_dev.db`

| Risk Level | Source | Impact |
|---|---|---|
| **HIGH** | `tests/conftest.py` (`_migrate_phase10b_test_db`) | Auto-migrates global `engine` (`aegis_one_db` currently; `aegis_one_dev.db` if `POSTGRES_PASSWORD` unset). |
| **HIGH** | `tests/unit/test_phase8/conftest.py` (`seed_phase8_tenants`) | Autouse fixture writes and commits `tenant_alpha` and `tenant_beta` rows to shared `AsyncSessionLocal` (`aegis_one_db` / `aegis_one_dev.db`). |
| **MEDIUM** | `tests/conftest.py` (`bootstrap_test_admin`) | Writes admin user record to global `engine` if requested by a test. |
| **LOW** | `tests/unit/test_phase9/conftest.py` (`isolated_orch_db`) | Creates in-memory `sqlite+aiosqlite:///:memory:` DB and monkeypatches `AsyncSessionLocal` in Phase 9 modules, **but still inherits the root autouse fixture** unless overridden or run with `DATABASE_URL_OVERRIDE`. |

---

## 5. Fixture & Test Classification (DDL / DML / Migrations)

### Discovered `conftest.py` Files

1. `tests/conftest.py` — Root config; global `engine` migration (`0010`), per-test engine disposal, rate limiter reset, `async_client`, `bootstrap_test_admin`.
2. `tests/unit/test_phase7/conftest.py` — No-op `pytest_configure` hook (no DB fixtures).
3. `tests/unit/test_phase8/conftest.py` — **Unsafe**: autouse `seed_phase8_tenants` writes to shared `AsyncSessionLocal` without monkeypatching or rollback.
4. `tests/unit/test_phase9/conftest.py` — **Isolated per-test**: creates fresh `sqlite+aiosqlite:///:memory:`, applies Phase 9 migration (`0009`), monkeypatches `AsyncSessionLocal` in Phase 9 modules, disposes engine in teardown.

### Tests Creating Explicit Isolated Engines

Scan of `tests/**/*.py` confirmed that integration and Phase 10B/migration tests generally call `create_async_engine(...)` directly, including:
- `tests/integration/test_auth.py`, `test_iam.py`, `test_cross_module_integration.py`, `test_session_recovery.py`, `test_session_stability.py`
- `tests/integration/test_*_api.py` (AI, App, Cloud, Compliance, Data, Email, Fleet, IoT, Mobile, Zero Trust)
- `tests/integration/test_pg_rls_enforcement.py`
- `tests/unit/test_audit_persistence.py`
- `tests/unit/test_migration_manager_inventory.py`
- `tests/unit/test_phase10b_*.py`
- `tests/unit/test_phase10_migration_portability.py`

Even for these tests, the root `_migrate_phase10b_test_db` fixture in `tests/conftest.py` still runs at session start unless isolated.

---

## 6. Session Isolation & Teardown Review

- **`backend/app/db/session.py`**: `engine` and `AsyncSessionLocal` are module-level singletons bound to `settings.database_url` at import time.
- **`tests/conftest.py`**: Properly calls `await engine.dispose()` and `engine.sync_engine.dispose()` after each test and at session teardown.
- **`tests/unit/test_phase8/conftest.py`**: Does **not** isolate sessions, does **not** roll back seeded tenant rows, and does **not** dispose a dedicated engine.
- **`tests/unit/test_phase9/conftest.py`**: Properly isolates per-test in-memory SQLite engine and calls `await engine.dispose()` in teardown.

---

## 7. Required Remediation Before Running Tests (Phase B)

Before running `pytest` in Phase C:

1. **Enforce isolated `DATABASE_URL_OVERRIDE`** for all test runs (e.g., temporary disposable SQLite file or `sqlite+aiosqlite:///:memory:`), refusing to execute `tests/conftest.py`'s `_migrate_phase10b_test_db` if the target is `aegis_one_db` or `aegis_one_dev.db`.
2. **Isolate `tests/unit/test_phase8/conftest.py`**: Replace shared `AsyncSessionLocal` usage in `seed_phase8_tenants` with an isolated disposable SQLite engine/session factory and clean teardown.
3. **Verify no test touches persistent files**: Confirm `aegis_one_dev.db`, `aegis_one_clean_dev.db`, `aegis_one_stage1_test.db`, and `aegis_one_stage2_test.db` timestamps/sizes remain unchanged.

---

## 8. Items Not Changed in Phase A

- No source files, test files, `.env`, or configuration files were modified.
- No migrations or tests were executed.
- No Git commands with side effects were run.
- No services or containers were started or stopped.
