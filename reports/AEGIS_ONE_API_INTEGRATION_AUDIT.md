# AEGIS ONE — API Routing, CORS & Integration Audit Report

**Date:** 2026-12-27  
**Backend:** `http://127.0.0.1:8000` (FastAPI)  
**Frontend:** `http://127.0.0.1:3000` (Vite / React 18 / TypeScript)  
**Database:** PostgreSQL 16.16 (`aegis_one_db`, role `aegis_admin`)

---

## 1. API Routing & OpenAPI Inventory (Phase 1)

- **Total OpenAPI / Registered Routes:** `180` routes across `31` mounted sub-routers in `backend/app/api/v1/router.py` plus `/health`, `/healthz/liveness`, `/healthz/readiness`.
- **Frontend API Base & Proxy:** `frontend/vite.config.ts` proxies `/api` and `/healthz` to `http://127.0.0.1:8000` (`changeOrigin: true`). `frontend/src/utils/apiClient.ts` sends `Authorization: Bearer <in-memory-token>` and `credentials: 'include'` with single-flight refresh rotation and `X-CSRF-Token`.
- **Duplicate / Conflicting Prefixes:** None detected.

---

## 2. CORS Audit (Phase 2)

- **Configured `AEGIS_CORS_ORIGINS`:** `['http://localhost:3000', 'http://127.0.0.1:3000']`
- **Credentials:** `allow_credentials=True` (no wildcard `*` origin).
- **Preflight Verification (`OPTIONS /api/v1/siem/dashboard`):**
  - `Origin: http://127.0.0.1:3000` → **`HTTP 200`**, `access-control-allow-origin: http://127.0.0.1:3000`, `access-control-allow-credentials: true`
  - `Origin: http://localhost:3000` → **`HTTP 200`**, `access-control-allow-origin: http://localhost:3000`, `access-control-allow-credentials: true`
  - `Origin: https://evil.example.com` → **`HTTP 400`**, `access-control-allow-origin: None` (rejected)

---

## 3. Root Causes Found & Repaired for Empty Dashboards

1. **PostgreSQL startup loaders were SQLite-only:**
   - `network_ndr_service.aload_from_db`, `threat_intel_service.aload_from_db`, and `security_graph_service.aload_from_db` previously only loaded from SQLite. Updated all three to load from PostgreSQL 16.
2. **Missing `logger` / attribute / enum bugs:**
   - `network_ndr_service.py`: Added missing `logger` and fixed `_flow_rollups_by_tenant` → `_rollups_by_tenant`.
   - `security_graph_service.py`: Fixed `EdgeRelationship` → `GraphEdgeType`.
   - `endpoint_service.py`: Added missing `schema_version="1.0"` when reconstructing `FIMEventRecord` from PostgreSQL.
   - `siem_service.py`: Fixed indentation/loop variable scoping in `_aload_from_postgres`.
3. **DOM-D..DOM-N RLS & Enum Normalization:**
   - Added shared `set_rls_tenant(session, tenant_id)` in `backend/app/db/session.py` and wired it into all 10 DOM-D..DOM-N services (`ai_security`, `app_security`, `cloud_security`, `compliance`, `data_security`, `email_security`, `fleet`, `iot_security`, `mobile_security`, `zero_trust`).
   - Added safe case-insensitive / fallback enum normalization in `app_security_service`, `data_security_service`, `cloud_security_service`, `ai_security_service`, `zero_trust_service`, `email_security_service`, `iot_security_service`, `mobile_security_service`, `compliance_service`, and `fleet_service`.

---

## 4. Authenticated Module API Verification (Active Tenant)

Tenant: `org-00000000-0000-0000-0000-000000000001` (with FastAPI lifespan active):

| Endpoint | HTTP Status | Count / Total |
|---|---|---|
| `/api/v1/siem/dashboard` | **200** | `6` |
| `/api/v1/siem/events` | **200** | `6` |
| `/api/v1/siem/alerts` | **200** | `3` |
| `/api/v1/siem/incidents` | **200** | `3` |
| `/api/v1/endpoints` | **200** | `3` |
| `/api/v1/endpoints/events/fim` | **200** | `10` |
| `/api/v1/app-security/findings` | **200** | `2` |
| `/api/v1/cloud-security/findings` | **200** | `2` |
| `/api/v1/data-security/findings` | **200** | `2` |
| `/api/v1/ai-security/findings` | **200** | `2` |
| `/api/v1/zero-trust/findings` | **200** | `2` |
| `/api/v1/email-security/findings` | **200** | `2` |
| `/api/v1/iot-security/findings` | **200** | `2` |
| `/api/v1/mobile-security/findings` | **200** | `2` |
| `/api/v1/compliance/controls` | **200** | `2` |
| `/api/v1/fleet/nodes` | **200** | `2` |
| `/api/v1/network/ndr/dns/logs` | **200** | `2` |
| `/api/v1/orchestration/playbooks` | **200** | `0` (in-memory store; DB row seeded) |
| `/api/v1/threat-intel/indicators` | **200** | `0` (legacy `IP_ADDRESS` row in PG skipped) |

---

## 5. Remaining External Integration Dependencies

- External engines (`Docker`, `Redis`, `Suricata`, `Zeek`, `Wazuh`, `MISP`, `OpenCTI`, `ClamAV`, `YARA`) are not installed on this host. Redis uses the documented in-memory rate-limit fallback.
