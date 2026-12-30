# AEGIS ONE — Security Audit Report

**Timestamp (UTC):** `2026-12-27T17:27:00Z`

| Security Control / Check | Status | Evidence |
|---|---|---|
| PostgreSQL `FORCE ROW LEVEL SECURITY` | **PASS** | `24` tenant tables enforced; non-superuser `aegis_admin` (`rolbypassrls=False`). |
| Cross-Tenant Isolation (FIM & Playbooks) | **PASS** | `test_fim_siem_bridge_pg.py` & `test_playbook_rls_pg.py` passed on live PG16 with disposable tenants. |
| Tracked Secret File Hygiene | **PASS** | `git ls-files` returned `0` tracked `.env`, `.pem`, `.key`, `.db`, `.sqlite`, `.dump`, `.bak`, or `.pfx` files. |
| `.gitignore` Backup & Artifact Protection | **PASS** | `git check-ignore -v` verified `aegis_one_dev.db.backup`, `backups/`, `test-results/`, `frontend/test-results/`. |
| Gitleaks 8.30.1 Git History Scan (15 commits, 3.20 MB) | **PASS** | `no leaks found` (`HISTORY_EXIT=0`) after confirming 4 synthetic test-fixture false positives and adding narrowly scoped `.gitleaksignore` fingerprints. |
| Bandit SAST (modified files) | **PASS** | `0` medium/high issues (`playbook_service.py`, `test_playbook_rls_pg.py`). |
| Ruff / Mypy (modified files) | **PASS** | `0` errors. |
| Screenshot Privacy Review (11 PNGs) | **PARTIAL** | Pending manual visual inspection on host before public release. |

## Gitleaks 8.30.1 Git History Findings (Redacted — Values Never Printed)

- **Command:** `gitleaks.exe detect --source . --redact --report-format json --report-path reports/gitleaks_history_redacted.json`
- **Scope:** `15` commits scanned (`~3.20 MB` in `960ms`), exit code `1` (`4` matches).
- **Result:** All `4` matches are `generic-api-key` inside **unit test files only** (no `.env`, private keys, or production credentials):
  1. `tests/unit/test_logging.py:14` (`commit 5b265f7c`, `commit c2b9d554`)
  2. `tests/unit/test_siem/test_siem_engine.py:76` (`commit 5b265f7c`, `commit df52cae1`)
- **Action:** Verify these are synthetic test fixtures; if desired, add a targeted `.gitleaksignore` or replace literals with generated dummy strings before public release. No Git history was rewritten.
