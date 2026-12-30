# AEGIS ONE — FIM-to-SIEM Bridge Test & End-to-End Evidence

**Date:** 2026-12-27  
**Database:** PostgreSQL 16.16 (`aegis_one_db`, role `aegis_admin`: `rolsuper=False`, `rolbypassrls=False`)  
**Scope:** Criterion K — Minimal, Tenant-Isolated FIM-to-SIEM Bridge (`RULE-004`)

---

## 1. PostgreSQL RLS Verification (Migration `0026`)

| Table | `rowsecurity` | `relforcerowsecurity` | Policy | Scope |
|---|---|---|---|---|
| `fim_events` | `True` | `True` | `tenant_isolation_policy` | Tenant-isolated |
| `siem_events` | `True` | `True` | `tenant_isolation_policy` | Tenant-isolated |
| `siem_alerts` | `True` | `True` | `tenant_isolation_policy` | Tenant-isolated |
| `siem_incidents` | `True` | `True` | `tenant_isolation_policy` | Tenant-isolated |
| `siem_rules` | `False` | `False` | None | Global rule catalog |

---

## 2. Live End-to-End Acceptance Evidence (`%TEMP%\aegis_fim_lab`)

**Pipeline:** Windows `FIMMonitor` (`sensor/`) → authenticated FastAPI (`POST /api/v1/endpoints/events`) → PostgreSQL `fim_events` → `siem_events` → `RULE-004` `siem_alerts` → `siem_incidents` → `/api/v1/siem/dashboard`

- **Sensor Device ID:** `sensor-4e8ae93f-eb9e-e359-dca2-d92bbd0c42e2` (Host: `Z14-55M`)
- **Tenant ID:** `org-00000000-0000-0000-0000-000000000001`
- **Monitored File:** `C:\Users\acer\AppData\Local\Temp\aegis_fim_lab\integrity_probe.txt`
- **Baseline SHA-256:** `b6002f5dcd39eb42b1a1b328da7fc5b57c5154e1f700b903a8e750e4eb9df65c`
- **Modified SHA-256:** `62fbbe74281cb960a067aee65843f5508d21dfee43658fe854166c0029a49905`

### Persisted Database Records

1. **`fim_events` (3 rows inserted):**
   - `e987aa61-c0b8-4ae8-b4af-2fd4c20b8901` (`BASELINE_ESTABLISHED`, `INFO`, `2026-12-27 13:17:26.465947+00:00`) — **not** forwarded to SIEM
   - `507a9942-cb0a-4a45-8c91-b9bd4dd4fa7f` (`FILE_MODIFIED`, `MEDIUM`, `2026-12-27 13:17:27.018814+00:00`) — forwarded
   - `d55c3e46-a84a-456e-bd28-830eb1757917` (`INTEGRITY_VIOLATION`, `HIGH`, `2026-12-27 13:17:27.018814+00:00`) — forwarded
2. **`siem_events` (2 rows persisted):**
   - `507a9942-cb0a-4a45-8c91-b9bd4dd4fa7f` (`id=6b55c43e-e568-48f5-8c5f-aa892c7175b6`, `source=sensor_fim`, `asset_id=sensor-4e8ae93f-eb9e-e359-dca2-d92bbd0c42e2`)
   - `d55c3e46-a84a-456e-bd28-830eb1757917` (`id=6755eb7e-d8ff-467b-a67f-285e8db5ffc8`, `source=sensor_fim`, `asset_id=sensor-4e8ae93f-eb9e-e359-dca2-d92bbd0c42e2`, `evidence_references=["fim:d55c3e46-a84a-456e-bd28-830eb1757917", "sha256_after:62fbbe74281cb960a067aee65843f5508d21dfee43658fe854166c0029a49905", "sha256_baseline:b6002f5dcd39eb42b1a1b328da7fc5b57c5154e1f700b903a8e750e4eb9df65c", "path:C:\\Users\\acer\\AppData\\Local\\Temp\\aegis_fim_lab\\integrity_probe.txt"]`)
3. **`siem_alerts` (1 `RULE-004` alert persisted):**
   - `alert_id=alt_57e6b75aae3b7ce588a22acf0fc19132` (`id=2c136fa5-faed-46b3-8697-92d184eafd7e`)
   - `rule_id=RULE-004` (`Endpoint File Integrity Violation`, `severity=HIGH`, `mitre_attack_technique=T1565.001`)
   - `evidence_event_ids=["d55c3e46-a84a-456e-bd28-830eb1757917"]`
   - `timestamp=2026-12-27 13:17:29.595652+00:00`
4. **`siem_incidents` (1 incident persisted):**
   - `incident_id=inc_843e8c477a3b` (`id=ef9d23a9-cf31-4941-8204-e084f49637a6`, `status=OPEN`, `severity=HIGH`, `risk_score=73.5`)
5. **Dashboard & API Verification:**
   - `GET /api/v1/siem/dashboard` → `total_alerts=1`, `severity_distribution.HIGH=1`
   - `GET /api/v1/siem/alerts?rule_id=RULE-004` → `total=1`
   - `GET /api/v1/endpoints/events/fim` → `total=3`

---

## 3. Automated Test Results

| Suite | Command | Result |
|---|---|---|
| Bridge Unit Tests | `pytest tests/unit/test_fim_siem_bridge.py -v` | **5 passed** |
| Bridge PostgreSQL RLS / Dedup / Rollback | `pytest tests/integration/test_fim_siem_bridge_pg.py --noconftest -v` | **2 passed** |
| Phase 10 + Endpoint API | `pytest tests/unit/test_phase10_security_remediation.py tests/integration/endpoint/test_endpoint_api.py -q` | **29 passed** |
| Full Unit Regression | `pytest tests/unit -q --tb=short` | **524 passed, 2 skipped** |
| Full Integration Regression | `pytest tests/integration -q --tb=short` | **137 passed, 5 skipped** |
