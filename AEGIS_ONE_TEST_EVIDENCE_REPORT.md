# AEGIS ONE — Test Evidence Report

**Timestamp (UTC):** `2026-12-27T17:17:37Z`

| Command | Exit Code | Result |
|---|---|---|
| `pytest tests/unit/test_fim_siem_bridge.py tests/integration/siem/test_suricata_ingest_api.py -q --tb=short` | `0` | **10 passed, 0 failed, 0 skipped (0.78s)** |
| `pytest tests/integration/test_playbook_rls_pg.py tests/integration/test_fim_siem_bridge_pg.py --noconftest -q --tb=short` | `0` | **2 passed, 1 skipped, 0 failed (5.24s)** |
| `pytest tests/integration/test_playbook_rls_pg.py --noconftest -v` | `0` | **1 passed, 0 failed, 0 skipped (2.57s)** |
| `ruff check backend/app/services/playbook_service.py tests/integration/test_playbook_rls_pg.py` | `0` | **0 errors** |
| `mypy backend/app/services/playbook_service.py tests/integration/test_playbook_rls_pg.py --no-error-summary` | `0` | **0 errors** |
| `bandit backend/app/services/playbook_service.py tests/integration/test_playbook_rls_pg.py -ll -q` | `0` | **0 medium/high issues** |
| `git check-ignore -v aegis_one_dev.db.backup backups/ test-results/ frontend/test-results/` | `0` | **All 4 ignored** |

See preserved full-suite baselines in [AEGIS_ONE_FINAL_TEST_EVIDENCE.md](AEGIS_ONE_FINAL_TEST_EVIDENCE.md).
