# AEGIS ONE — Suricata EVE Telemetry Bridge Implementation

**Date:** 2026-12-27  
**Status:** **API INGESTION BRIDGE VERIFIED** | **LIVE SENSOR DISCONNECTED (HOST-BLOCKED)**

## 1. Existing Integration Point Identified & Verified

No duplicate endpoint or parser was created. AEGIS ONE already implements the complete authenticated Suricata EVE-JSON ingestion bridge:

- **Parser:** [suricata_connector.py](file:///c:/Users/acer/OneDrive/Attachments/AGEIS_ONE/backend/app/connectors/adapters/suricata_connector.py) (`SuricataEveParser`, `SUPPORTED_VERSION = "7.x"`).
- **Ingest API:** `POST /api/v1/siem/events/ingest/suricata`
  - Requires JWT authentication (`401` when unauthenticated).
  - Enforces RBAC (`403` for unauthorized roles such as `guest`).
  - Assigns `tenant_id` strictly from the authenticated JWT — spoofed `tenant_id` values in the request body are ignored.
  - Isolates malformed JSON lines (`rejected` count) and unsupported event types (`unsupported` count) without aborting valid lines.
  - Deduplicates repeated events (`accepted == 0` on re-ingest).
  - Distinguishes distinct alert signatures so unrelated alerts do not collide.
  - Enforces a bounded batch limit (`500` lines max per request).
  - Persists normalized events to SIEM with strict tenant isolation.

## 2. Verification Results

Command executed:
```powershell
.\.venv\Scripts\python.exe -m pytest tests/integration/siem/test_suricata_ingest_api.py -v
```

| Test | Result |
|---|---|
| `test_suricata_ingest_requires_auth` | **PASSED** |
| `test_suricata_ingest_rbac_denies_guest` | **PASSED** |
| `test_suricata_ingest_persists_dedups_and_isolates_tenants` | **PASSED** |
| `test_suricata_ingest_enforces_line_limit` | **PASSED** |
| `test_suricata_ingest_distinct_signatures_do_not_collide` | **PASSED** |
| **Total** | **5 passed, 0 failed, 0 skipped (0.77s)** |

## 3. Opt-In Live EVE-JSON Forwarding Architecture

Ingestion remains **disabled by default**. To connect a live Suricata 7.x source later (without blocking FastAPI's event loop):
1. Run Suricata 7.x in an optional host sensor or Docker Compose profile (`--profile suricata`) writing `eve.json` to a read-only shared volume.
2. Run a lightweight out-of-process forwarder that tails `eve.json` (tracking inode/offset for rotation & restart recovery), batches up to `500` lines, and `POST`s them to `/api/v1/siem/events/ingest/suricata` with a scoped Bearer token.
3. Tenant identity is always bound server-side to the authenticated token.

## 4. Remaining Host-Level Blockers

1. **Docker Engine:** Unavailable/permission-denied inside this environment (`npipe:////./pipe/docker_engine`).
2. **Compose Service:** [docker-compose.yml](file:///c:/Users/acer/OneDrive/Attachments/AGEIS_ONE/docker-compose.yml) has no Suricata service or `eve.json` volume yet.
3. **Disk Space:** Prior host check reported `~1.41 GB` free on `C:\`.
4. **Live Telemetry Claim:** Live Suricata telemetry is **not** claimed until an actual Suricata sensor writes `eve.json` and events are observed in PostgreSQL.

## 5. Preservation Compliance

- No `.env`, production database, backup, Docker container/volume, firewall rule, network interface, or Git state was modified.
