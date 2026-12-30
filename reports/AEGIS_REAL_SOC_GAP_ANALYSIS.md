# AEGIS ONE — Real Functional SOC Gap Analysis (Phase 1 Read-Only Audit)

**Date:** 2026-12-27  
**Repository:** `C:\Users\acer\OneDrive\Attachments\AGEIS_ONE` (`master` @ `559932e`)  
**Mode:** Read-only audit — **zero source files, `.env`, databases, backups, sessions, or Git state modified.**

---

## 1. Key Findings (Verified Directly From Source)

| Component | Storage | Real Status | Gap |
|---|---|---|---|
| **Built-in Endpoint & FIM Sensor** (`sensor/`) | Local JSON baseline + HTTP client | **WORKING** (unit-tested `78 passed, 2 skipped`) | Not yet registered as a persistent Windows service (by design) |
| **Endpoint & FIM Service** (`backend/app/services/endpoint_service.py:22-34`) | **IN-MEMORY ONLY** (`self._endpoints`, `self._fim_events`) | **PARTIAL** | Events & endpoints are **lost on backend restart**. No PostgreSQL migration/table exists yet for `endpoints` / `fim_events` (`audit_ledger` entry `ENDPOINT_REGISTERED` *does* persist). |
| **SIEM & Threat Engine** (`siem.py`, `0006`) | PostgreSQL (`siem_events`, `siem_alerts`, `siem_incidents`, `siem_rules`) | **WORKING** (`test_siem` `16 passed`) | No live external syslog/Windows Event Log collector attached |
| **Network Security & NDR** (`network.py`, `0008`, `0012`) | PostgreSQL (`network_adapters`, `network_assets`, `network_flow_rollups`, `dns_security_logs`) | **BLOCKED (sensor)** (`test_phase8` `56 passed`, E2E PASS) | `0` adapters registered in `aegis_one_db`; `Suricata`/`Zeek`/`Npcap` not installed |
| **IAM / Auth / Sessions / Audit Ledger** (`auth.py`, `admin.py`, `0010`, `0011`, `0024`) | PostgreSQL 16.16 (`aegis_one_db`) | **WORKING** | Live Login → `/me` → Refresh → Logout → `401` verified |
| **PostgreSQL RLS** (`0023`) | PostgreSQL 16.16 | **WORKING** | `19` RLS-enabled & `19` RLS-forced tables; `aegis_admin` is `NOBYPASSRLS` |
| **Orchestration / HITL** (`orchestration_*.py`, `0009`) | PostgreSQL 16.16 | **WORKING** | Unit tests PASS; human approval gate mandatory |
| **Optional External Engines** | N/A | **BLOCKED** | `Docker`, `Redis` (in-memory fallback active), `Suricata`, `Zeek`, `Wazuh`, `MISP`, `OpenCTI`, `ClamAV`, `YARA` not installed |

---

## 2. Recommended Next Implementation Phases (Awaiting Approval)

1. **Phase 2 (Highest Value):** Add PostgreSQL persistence (additive migration + SQLAlchemy ORM) for `endpoints` and `fim_events` in `endpoint_service.py` so real Windows sensor telemetry survives backend restarts.
2. **Phase 3 (End-to-End Live Test):** Run `sensor/sensor_main.py` against `%TEMP%\aegis_fim_lab` → FastAPI → PostgreSQL `aegis_one_db` → SIEM detection → Dashboard alert verification.
3. **Phase 4 (Optional):** Install Suricata + Npcap only after freeing disk space on `C:` and explicit user approval.
