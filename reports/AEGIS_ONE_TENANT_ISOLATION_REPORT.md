# AEGIS ONE — Multi-Tenant Isolation & RLS Audit Report

**Date:** 2026-12-27  
**Database:** PostgreSQL 16.16 (`aegis_one_db`)  
**Application Role:** `aegis_admin` (`rolsuper=False`, `rolcreaterole=False`, `rolcreatedb=False`, `rolbypassrls=False`)

---

## 1. Active Tenant & User Context

- **Active Tenant:** `org-00000000-0000-0000-0000-000000000001` (`AEGIS ONE System Tenant`, `ACTIVE`)
- **Active Admin User:** `aegisonesecurity@gmail.com` (`usr-327fbacc-7c05-4f7a-af62-11383ce01829`, roles: `["Platform Owner", "Security Administrator"]`, `is_active=True`)
- **Row-Level Security Coverage:** `24` tenant tables in `public` have both `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` (including `endpoints`, `fim_events`, `siem_events`, `siem_alerts`, `siem_incidents`, and all DOM-D..DOM-N tables). `siem_rules` is a global rule catalog without `tenant_id`.

---

## 2. Transaction-Local Tenant Context Enforcement

- Added centralized helper `set_rls_tenant(session, tenant_id)` in `backend/app/db/session.py` which executes:
  ```sql
  SELECT set_config('app.current_tenant_id', :tid, true)
  ```
  and raises `ValueError` (fail-closed) when `tenant_id` is empty/missing.
- Wired into `endpoint_service`, `siem_service`, and all 10 DOM-D..DOM-N services (`ai_security`, `app_security`, `cloud_security`, `compliance`, `data_security`, `email_security`, `fleet`, `iot_security`, `mobile_security`, `zero_trust`).

---

## 3. Negative Cross-Tenant Isolation Evidence

1. **Disposed Tenant B API Check (`t-iso-b-*`):**
   - `GET /api/v1/siem/events` → **`HTTP 401`** (fail-closed)
   - `GET /api/v1/siem/alerts` → **`HTTP 401`**
   - `GET /api/v1/endpoints` → **`HTTP 401`**
   - `GET /api/v1/app-security/findings` → **`HTTP 401`**
   - `GET /api/v1/cloud-security/findings` → **`HTTP 401`**
   - `GET /api/v1/fleet/nodes` → **`HTTP 401`**
   - `GET /api/v1/threat-intel/indicators` → **`HTTP 401`**
   - `GET /api/v1/network/ndr/dns/logs` → **`HTTP 401`**
2. **Live PostgreSQL 16 RLS Integration Test (`tests/integration/test_fim_siem_bridge_pg.py --noconftest`):**
   - `test_pg_fim_to_siem_bridge_dedup_and_rls_isolation`: **PASSED** (duplicate rejected, Tenant B sees 0 rows, missing tenant context returns 0 rows and rejects `INSERT`)
   - `test_pg_transaction_rollback_leaves_db_and_cache_clean`: **PASSED** (`2 passed in 10.24s`)
