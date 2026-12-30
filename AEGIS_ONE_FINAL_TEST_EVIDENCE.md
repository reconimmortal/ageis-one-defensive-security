# AEGIS ONE — Final Test Evidence

**Date:** 2026-12-27  
**Environment:** Windows 11, Python 3.12.8 (`.venv`), PostgreSQL 16.16 (`aegis_one_db`, non-superuser `aegis_admin` with `rolbypassrls=False`).

## Fresh Execution Results (This Session)

| Command | Result |
|---|---|
| `pytest tests/unit/test_fim_siem_bridge.py tests/integration/siem/test_suricata_ingest_api.py -q --tb=short` | **10 passed, 0 failed, 0 skipped (0.78s)** |
| `pytest tests/integration/test_playbook_rls_pg.py tests/integration/test_fim_siem_bridge_pg.py --noconftest -q --tb=short` | **2 passed, 1 skipped, 0 failed (5.24s)** |
| `pytest tests/integration/test_playbook_rls_pg.py --noconftest -v` | **1 passed, 0 failed, 0 skipped (2.57s)** |
| `ruff check backend/app/services/playbook_service.py tests/integration/test_playbook_rls_pg.py` | **0 errors (All checks passed!)** |
| `mypy backend/app/services/playbook_service.py tests/integration/test_playbook_rls_pg.py --no-error-summary` | **0 errors** |
| `bandit backend/app/services/playbook_service.py tests/integration/test_playbook_rls_pg.py -ll -q` | **0 medium/high issues** |
| `ruff check backend/app/services/threat_intel_service.py` | **0 errors (All checks passed!)** |

## Preserved Baseline Results

- `pytest tests/unit -q --tb=short`: **524 passed, 2 skipped**
- `pytest tests/integration -q --tb=short`: **137 passed, 5 skipped**
- `mypy backend --no-error-summary`: **0 errors**
- `bandit -r backend -ll -q`: **0 medium/high issues**
- `npm --prefix frontend run lint` & `build`: **0 errors, 1,614 modules**

## Verified Live PostgreSQL 16 Row Counts (`org-00000000-0000-0000-0000-000000000001`)

`endpoints=2`, `fim_events=9`, `siem_events=5`, `siem_alerts=2`, `siem_incidents=2`, `threat_intel_indicators=1`, `app_security_findings=1`, `orch_playbooks=0`.
