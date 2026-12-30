# AEGIS ONE — API, CORS, Tenant Isolation & Agent Connectivity Audit

**Date:** 2026-12-27  
**Repository:** `C:\Users\acer\OneDrive\Attachments\AGEIS_ONE` (`master` @ `559932e`)  
**Mode:** Read-only audit + previously applied minimal fixes verified. No source code modified in this audit pass.

---

## 1. Executive Summary

**Final Classification:** **FUNCTIONAL WITH DOCUMENTED LIMITATIONS**

- **API Routing & HTTP 500s:** All `180` OpenAPI routes are registered without duplicate/conflicting prefixes. Zero unresolved HTTP 500s remain across core health, SIEM, Endpoint/FIM, Network NDR, Threat Intel, DOM-D..DOM-N, and Audit/Backup read-only endpoints.
- **CORS:** Strictly configured (`allow_origins=['http://localhost:3000', 'http://127.0.0.1:3000']`, `allow_credentials=True`, no wildcard). Preflight `OPTIONS` passes (`200`) for allowed origins and rejects untrusted origins (`400`, no `Access-Control-Allow-Origin`).
- **Tenant Isolation & PostgreSQL RLS:** Verified with non-superuser, non-`BYPASSRLS` role `aegis_admin` (`24` tenant tables with `ENABLE` + `FORCE ROW LEVEL SECURITY`). Authenticated disposable Tenant B received `HTTP 200` with **`count: 0`** on all `17` tested endpoints and `0` rows in PostgreSQL.
- **Antigravity Agent Integration:** **No Antigravity integration exists** anywhere in `backend/`, `frontend/`, `sensor/`, `scripts/`, or `docs/`, and no `ANTIGRAVITY_*` key exists in `.env`. Per audit rules, no endpoint or token format was invented.
- **External Adapters:** Adapters are implemented in `backend/app/connectors/adapters/`, but external engines (`Suricata`, `Zeek`, `Wazuh`, `ClamAV`, `YARA`, `MISP`, `OpenCTI`, `Redis`) are not installed/running on this host.

---

## 2. Discovered HTTP 500s & Root Causes (Previously Remediated & Verified)

| Area | Root Cause | Minimal Fix Applied Earlier | Current Status |
|---|---|---|---|
| `GET /api/v1/app-security/findings` | Uppercase/legacy `severity` & `confidence` values raised `ValueError` | Case-insensitive normalization in `app_security_service.py` / `data_security_service.py` | **200 OK** |
| `GET /api/v1/cloud-security/findings` | Uppercase `AWS` failed `CloudProvider` enum | Lowercase normalization in `cloud_security_service.py` | **200 OK** |
| `GET /api/v1/data-security/findings` | Legacy `SYNTHETIC_TOKEN` failed `PiiType` enum | Safe fallback to `PiiType.API_KEY` | **200 OK** |
| `GET /api/v1/ai-security/findings`, `zero-trust`, `email-security`, `iot-security`, `mobile-security`, `compliance`, `fleet` | Case/enum mismatches and `ZeroTrustFinding.weight > 1.0` | Safe enum/weight normalization | **200 OK** |
| `network_ndr_service.aload_from_db` | Missing `logger` & `_flow_rollups_by_tenant` typo | Added `logger`, fixed `_rollups_by_tenant` | **200 OK** |
| `security_graph_service.aload_from_db` | Undefined `EdgeRelationship` | Fixed to `GraphEdgeType` | **200 OK** |
| `endpoint_service.aload_from_db` | Missing `schema_version` on `FIMEventRecord` | Added `schema_version="1.0"` | **200 OK** |

No new HTTP 500 defects were found in this audit pass.

---

## 3. CORS Test Results

| Origin | Status | `Access-Control-Allow-Origin` | `Allow-Credentials` |
|---|---|---|---|
| `http://127.0.0.1:3000` | **200** | `http://127.0.0.1:3000` | `true` |
| `http://localhost:3000` | **200** | `http://localhost:3000` | `true` |
| `https://evil.example.com` | **400** | `None` (rejected) | — |

---

## 4. Tenant Isolation & PostgreSQL RLS Evidence

- **Role:** `aegis_admin` (`rolsuper=False`, `rolcreaterole=False`, `rolcreatedb=False`, `rolbypassrls=False`).
- **Centralized Helper:** `set_rls_tenant(session, tenant_id)` in `backend/app/db/session.py` sets transaction-local `app.current_tenant_id` and fails closed on empty tenant IDs.
- **Live Tests:**
  - `tests/integration/test_fim_siem_bridge_pg.py --noconftest -v`: **2 passed in 5.67s** (dedup, cross-tenant RLS isolation, missing-tenant fail-closed, transaction rollback).
  - Authenticated disposable Tenant B (`t-disposable-b-*` in `iam_tenants`) received `HTTP 200` with **`count: 0`** on all `17` tested endpoints and **`0`** rows in PostgreSQL across all 15 checked tables.

---

## 5. Antigravity & Sensor Token Validation (Secrets Redacted)

- **Antigravity references in repo:** `0` matches across `backend/`, `frontend/`, `sensor/`, `scripts/`, `docs/`.
- **`.env` keys checked (redacted):** No `ANTIGRAVITY_*` key present.
- **Actual built-in agent token contract:** `sensor/core/sensor_config.py` reads **`AEGIS_SENSOR_TOKEN`** (in-memory only, never logged) and sends `Authorization: Bearer <token>` to `/api/v1/endpoints/*` (`RoleName.ENDPOINT_SENSOR`).

---

## 6. Adapter Connectivity Inventory

| Adapter File | Implementation Status | Host Engine Status | Connectivity Classification |
|---|---|---|---|
| `sensor/` (Windows FIM) | Built-in Python sensor | Present & tested | **VERIFIED** |
| `suricata_connector.py` | EVE-JSON parser & adapter | Binary not installed on host (`docker.exe` present) | **DISCONNECTED** |
| `zeek_connector.py` | Adapter implemented | Not installed on host | **NOT CONFIGURED** |
| `wazuh_connector.py` | Adapter implemented | Not installed on host | **NOT CONFIGURED** |
| `clamav_connector.py` | Adapter implemented | Not installed on host | **NOT CONFIGURED** |
| `yara_connector.py` | Adapter implemented | Not installed on host | **NOT CONFIGURED** |
| `misp_connector.py` | Adapter implemented | Not installed on host | **NOT CONFIGURED** |
| `opencti_connector.py` | Adapter implemented | Not installed on host | **NOT CONFIGURED** |
| `http_base.py` | SSRF/DNS-pinning/TLS base | Verified by unit tests | **VERIFIED** |
| `mock_connectors.py` | Explicit mock/dev adapter | Test only | **MOCK / TEST ONLY** |

---

## 7. Telemetry Pipeline Status

`Windows Sensor (FIM)` → `FastAPI (/api/v1/endpoints/events)` → `JWT + ENDPOINT_SENSOR RBAC` → `set_rls_tenant()` → `PostgreSQL fim_events` → `fim_siem_bridge` → `PostgreSQL siem_events` → `detection_engine (RULE-004)` → `PostgreSQL siem_alerts / siem_incidents` → `/api/v1/siem/dashboard`: **VERIFIED**.

---

## 8. Tests Executed

| Suite | Result |
|---|---|
| `tests/integration/test_fim_siem_bridge_pg.py --noconftest -v` | **2 passed in 5.67s** |
| Adapter SSRF/TLS + SIEM API + Endpoint API (`test_connector_ssrf_and_itsm_hardening.py`, `test_http_base_*.py`, `test_siem_api.py`, `test_endpoint_api.py`) | **64 passed in 20.57s** |
| Full `tests/unit` (prior pass, no code changes since) | **524 passed, 2 skipped** |
| Frontend `eslint` & `tsc && vite build` (prior pass, no code changes since) | **0 errors, 0 warnings** |

---

## 9. Remaining Blockers & Required User Action

1. **External Security Engines:** Install/start `Suricata`, `Zeek`, `Wazuh`, `ClamAV`, `YARA`, `MISP`, `OpenCTI`, and `Redis` (optional; in-memory fallback active) if live external telemetry is required.
2. **Antigravity Integration:** If an external Antigravity agent API integration is desired, provide its documented endpoint URL, auth scheme, and configuration key name.
3. **Git:** No `git add`, `commit`, or `push` executed; all existing changes preserved.
