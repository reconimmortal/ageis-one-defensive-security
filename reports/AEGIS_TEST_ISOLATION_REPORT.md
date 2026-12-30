# AEGIS ONE — Test Isolation Report (Phase B)

**Date:** 2026-12-25  
**Scope:** Disposable test database isolation and fail-closed safety guards.  
**Execution Status:** No `pytest` runs, migrations, database writes, Git mutations, or service launches were executed during Phase B.

---

## 1. Files Inspected

- `tests/conftest.py` (staged and unstaged diffs inspected)
- `tests/unit/test_phase8/conftest.py` (unstaged diff inspected)
- `backend/app/core/config.py` (unchanged)
- `backend/app/db/session.py` (unchanged)
- `backend/app/db/migrations/manager.py` (unchanged)

### Staged / Unstaged Preservation Evidence

- `git status --short -- tests/conftest.py tests/unit/test_phase8/conftest.py`:
  - `MM tests/conftest.py` (staged `reset_rate_limiters`; unstaged `_dispose_async_engine_after_test` and `engine.dispose()` calls)
  - ` M tests/unit/test_phase8/conftest.py` (unstaged import sorting)
- All existing staged and unstaged edits in both files were preserved intact.
- No Git write commands (`reset`, `clean`, `stash`, `checkout`, `add`, `commit`, `push`) were run.

---

## 2. Files Changed

1. **`tests/conftest.py`**
   - Added fail-closed disposable test database setup **before** importing `backend.app.*`:
     - Creates a per-process temporary directory (`tempfile.mkdtemp(prefix="aegis_test_db_")`) containing `aegis_one_isolated_test.db`.
     - Sets `DATABASE_URL_OVERRIDE` inside the test process only (when not already provided) to `sqlite+aiosqlite:///<temp_dir>/aegis_one_isolated_test.db`.
     - Registers an `atexit` handler (`_cleanup_temp_test_db`) that removes **only** `_TEST_DB_TEMP_DIR`.
   - Added `_PROTECTED_DB_TARGETS` denylist:
     - `aegis_one_db`
     - `aegis_one_dev.db`
     - `aegis_one_clean_dev.db`
     - `aegis_one_stage1_test.db`
     - `aegis_one_stage2_test.db`
   - Added `_assert_not_protected_db(db_url)` (raises `RuntimeError` if a URL targets any protected database).
   - Validated `DATABASE_URL_OVERRIDE` (if caller-supplied), resolved `settings.database_url`, and `str(engine.url)` inside `_migrate_phase10b_test_db` before running `migration_manager.apply_phase10b_migration(engine)`.

2. **`tests/unit/test_phase8/conftest.py`**
   - Added fail-closed verification inside `seed_phase8_tenants` checking `AsyncSessionLocal.kw.get("bind").url` with `_assert_not_protected_db(...)` before seeding `tenant_alpha` and `tenant_beta`.

---

## 3. Effective Test Database Target (Redacted)

Static import verification (`python -c "import tests.conftest ..."` — no migrations or writes executed):

| Property | Value |
|---|---|
| `EFFECTIVE_SCHEME` | `sqlite+aiosqlite` |
| `EFFECTIVE_TARGET` | `aegis_one_isolated_test.db` |
| `IN_TEMP_DIR` | `True` |

---

## 4. Isolation Safeguards

- **Protected DBs unreachable by default:** `DATABASE_URL_OVERRIDE` is forced to a disposable temp SQLite file before `backend.app.core.config` or `backend.app.db.session` is imported.
- **Fail-closed on override:** If a caller passes `DATABASE_URL_OVERRIDE` pointing to `aegis_one_db`, `aegis_one_dev.db`, `aegis_one_clean_dev.db`, `aegis_one_stage1_test.db`, or `aegis_one_stage2_test.db`, `tests/conftest.py` raises `RuntimeError` immediately.
- **Root migration guarded:** `_migrate_phase10b_test_db` verifies `str(engine.url)` before calling `apply_phase10b_migration(engine)`.
- **Phase 8 seeding guarded:** `seed_phase8_tenants` verifies the bound engine URL before opening/committing on `AsyncSessionLocal`.
- **Phase 9 / 10B isolation preserved:** Existing in-memory SQLite fixtures remain unchanged.
- **Cleanup scoped:** `atexit` removes only the temp directory created by `tempfile.mkdtemp(prefix="aegis_test_db_")`.
- **Production config untouched:** `.env`, `backend/app/core/config.py`, and `backend/app/db/session.py` were not modified.

---

## 5. Static Verification Results

- `.\.venv\Scripts\python.exe -m py_compile tests\conftest.py tests\unit\test_phase8\conftest.py`: syntax valid.
- Importing `tests.conftest` confirmed:
  - `EFFECTIVE_SCHEME: sqlite+aiosqlite`
  - `EFFECTIVE_TARGET: aegis_one_isolated_test.db`
  - `IN_TEMP_DIR: True`

---

## 6. Remaining Risks

- **Live PostgreSQL RLS / integration tests:** SQLite does not enforce PostgreSQL Row-Level Security (RLS). Any PostgreSQL-specific verification remains **BLOCKED** until a dedicated disposable test PostgreSQL instance is available.
- **Tests that override `settings` or create engines directly:** Will be reviewed individually before full-suite execution in Phase C.
