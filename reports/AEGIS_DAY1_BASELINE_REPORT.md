# AEGIS ONE — Day 1 Baseline Report

**Date:** 2026-12-25  
**Repository:** `C:\Users\acer\OneDrive\Attachments\AGEIS_ONE`

## 1. Read-Only Git Snapshot

| Metric | Value |
|---|---|
| Branch | `master` |
| HEAD | `559932e` |
| Total `git status --porcelain` entries | `380` |
| Staged files | `17` |
| Unstaged modified files | `165` |

All staged, unstaged, and untracked files remain preserved untouched.

## 2. Database & Environment Baseline

- **Effective default backend (redacted):** `postgresql+asyncpg` targeting `aegis_one_db` (from `.env` `POSTGRES_PASSWORD`).
- **Test isolation:** Fixed in `tests/conftest.py` and `tests/unit/test_phase8/conftest.py` to use a disposable per-process temp SQLite file (`aegis_one_isolated_test.db`) and fail closed against protected databases (`aegis_one_db`, `aegis_one_dev.db`, `aegis_one_clean_dev.db`, `aegis_one_stage1_test.db`, `aegis_one_stage2_test.db`).
- **Existing SQLite files (untouched):** `aegis_one_clean_dev.db` (0 bytes), `aegis_one_dev.db` (1,519,616 bytes), `aegis_one_stage1_test.db` (724,992 bytes), `aegis_one_stage2_test.db` (335,872 bytes).
- **External lab binaries:** `docker`, `psql`, `redis-cli`, `suricata`, `zeek`, `clamscan`, `yara` — all **NOT FOUND**.

## 3. Verified Codebase Quality Baseline

- `pytest tests/unit -q --tb=short`: **519 passed, 2 skipped** (exit `0`)
- `pytest tests/integration -q --tb=short`: **137 passed, 3 skipped** (exit `0`)
- `ruff check . --statistics`: **0 findings** (exit `0`)
- `mypy backend --no-error-summary`: **0 errors** (exit `0`)
- `bandit -r backend -ll -q`: **0 medium/high issues** (exit `0`)
- Frontend `eslint --max-warnings 0`, `tsc`, `vite build`: **passed** (exit `0`, 9.78s)
- Backend `TODO` / `FIXME` / `NotImplementedError` scan: **0** found.
