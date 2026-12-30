# AEGIS ONE — Live Dashboard Data-Flow Diagnostic

**Date:** 2026-12-27  
**Mode:** Read-only investigation (no source code, database records, `.env`, RBAC, RLS, or Git state modified)

## 1. Executive Summary

PostgreSQL **does** contain real persisted records for the active tenant (`org-00000000-0000-0000-0000-000000000001`). Empty dashboard modules are **not** caused by missing SIEM/FIM database rows — they occur when one of three conditions applies:
1. The browser session is **unauthenticated** (`apiClient.ts` stores JWT access tokens strictly in memory and requires an active HttpOnly refresh session).
2. A module table genuinely has **0 rows** for the active tenant (for example, `orch_playbooks = 0` because prior sample data was rolled back).
3. A service query lacked `set_rls_tenant(session, tenant_id)` under `FORCE ROW LEVEL SECURITY` (already fixed for `PlaybookService` and DOM-D..DOM-N in earlier passes) or a backend restart is needed to pick up the updated `threat_intel_service.py` / `playbook_service.py` code.

## 2. Verified PostgreSQL Row Counts (Active Tenant)

Queried read-only on live PostgreSQL 16 (`aegis_one_db`) with `set_rls_tenant(session, 'org-00000000-0000-0000-0000-000000000001')`:

| Table | Row Count | Status |
|---|---|---|
| `endpoints` | **2** | Persisted data present |
| `fim_events` | **9** | Persisted data present |
| `siem_events` | **5** | Persisted data present |
| `siem_alerts` | **2** | Persisted data present |
| `siem_incidents` | **2** | Persisted data present |
| `threat_intel_indicators` | **1** | Persisted data present |
| `app_security_findings` | **1** | Persisted data present |
| `orch_playbooks` | **0** | Empty (no playbooks created/seeded for tenant) |

## 3. Data-Flow Trace: SIEM Event

`Windows FIM Sensor → POST /api/v1/endpoints/events → PostgreSQL (fim_events=9, siem_events=5, siem_alerts=2, siem_incidents=2) → GET /api/v1/siem/* → SiemDashboard.tsx`

- **Ingestion → PostgreSQL:** Verified working (`5` `siem_events`, `2` `siem_alerts`, `2` `siem_incidents` present).
- **PostgreSQL → API:** Verified working with `set_rls_tenant()` and authenticated JWT (`tenant_id = org-00000000-0000-0000-0000-000000000001`).
- **API → React Frontend:** [apiClient.ts](file:///c:/Users/acer/OneDrive/Attachments/AGEIS_ONE/frontend/src/utils/apiClient.ts) sends in-memory Bearer JWT on relative `/api/v1/*` requests. If the operator is not signed in (or the refresh cookie expired), `SiemDashboard.tsx` shows `AuthRequiredState` instead of live metrics.

## 4. Recommended Minimal Next Steps (Awaiting Approval)

1. Restart the running backend process (outside sandbox) if it was started before the `threat_intel_service.py` and `playbook_service.py` fixes so the live process loads the updated modules.
2. Sign in on the frontend (`http://127.0.0.1:3000`) as an authorized operator for `org-00000000-0000-0000-0000-000000000001` and confirm `GET /api/v1/siem/dashboard` returns HTTP `200` with `total_events=5`, `total_alerts=2`, `total_incidents=2`.
3. Optionally create or instantiate a playbook template (or run `scripts/seed_sample_events.py --dry-run`) for modules that genuinely have `0` rows (e.g., `orch_playbooks`).

## 5. Preservation Compliance

No source files, database records, `.env`, RBAC policies, RLS policies, or Git state were modified.
