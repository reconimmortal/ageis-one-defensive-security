# AEGIS ONE — Test Execution Report (Phase C)

**Date:** 2026-12-25  
**Database Target:** Disposable isolated SQLite (`aegis_one_isolated_test.db` in per-process temp directory; protected DBs blocked fail-closed).

---

## Summary Matrix

| Command | Exit Code | Result |
|---|---|---|
| `.\.venv\Scripts\python.exe -m pytest tests/unit/test_phase8 tests/unit/test_phase9 tests/unit/test_migration_manager_inventory.py tests/unit/test_phase10b_session_schema.py tests/unit/test_phase10b_session_service.py tests/unit/test_phase10b_tenant_session.py -q --tb=short` | `0` | **184 passed** in 35.51s (subset of unit suite) |
| `.\.venv\Scripts\python.exe -m pytest tests/unit -q --tb=short` | `0` | **519 passed, 2 skipped** in 60.95s |
| `.\.venv\Scripts\python.exe -m pytest tests/integration -q --tb=short` | `0` | **137 passed, 3 skipped** in 92.77s |
| `.\.venv\Scripts\python.exe -m ruff check . --statistics` | `1` | 13 style warnings (`12 E402`, `1 I001`) |
| `.\.venv\Scripts\python.exe -m mypy backend --no-error-summary` | `0` | **0 errors** |
| `.\.venv\Scripts\python.exe -m bandit -r backend -ll -q` | `0` | **0 medium/high issues** |
| `cd frontend; npm run lint; npm run build` | `0` | ESLint (`--max-warnings 0`), `tsc`, and `vite build` passed (9.78s, 1,614 modules, `dist/assets/index-0qMXrBVN.js` 419.83 kB) |

---

## Combined Automated Test Total

- **Unit + Integration executed:** **656 passed, 5 skipped, 0 failed** (661 total collected tests).
- **Unavailable / External Dependencies:** Live PostgreSQL 16 (with non-superuser RLS role), Redis, Docker, Suricata, Zeek, Wazuh, MISP, OpenCTI, and Playwright E2E against live services were not executed in this isolated SQLite session and are marked **BLOCKED** where required.

---

## Notes on Ruff Findings

- `tests/conftest.py` lines 62–66: Intentional `E402` because fail-closed `DATABASE_URL_OVERRIDE` isolation **must** run before importing `backend.app.*`.
- `backend/app/services/iam_service.py` lines 24–44: Existing `E402` (imports after `logger = logging.getLogger(__name__)`).
- `tests/integration/test_session_recovery.py` line 210: `I001` unsorted imports (auto-fixable with `ruff check --fix`).
