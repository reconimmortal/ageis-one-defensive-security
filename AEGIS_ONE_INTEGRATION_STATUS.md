# AEGIS ONE — Integration Status

**Date:** 2026-12-27

| Integration / Adapter | Classification | Verified Evidence | Required Action / Blocker |
|---|---|---|---|
| Windows FIM Sensor (`sensor/`) | **VERIFIED** | Real Windows sensor → FastAPI → PG16 `fim_events` → `siem_events` → `RULE-004` `siem_alerts` → `siem_incidents` → `/api/v1/siem/dashboard` | None (uses `AEGIS_SENSOR_TOKEN`, Bearer auth) |
| SSRF / TLS HTTP Base (`http_base.py`) | **VERIFIED** | `test_http_base_ssrf_pinning.py`, `test_http_base_ssrf_redirects.py`, `test_http_base_tls_and_proxy_verification.py` passed | None |
| PostgreSQL 16 (`aegis_one_db`) | **VERIFIED** | Role `aegis_admin` (`rolbypassrls=False`), `52` tables, `24` tenant tables with `FORCE ROW LEVEL SECURITY` | None |
| Redis | **OPTIONAL** | In-memory rate-limit fallback active and verified | Optional for multi-instance deployments |
| Suricata Connector | **DISCONNECTED** | `docker info` returned `permission denied` / Docker API unavailable (`npipe:////./pipe/docker_engine`) | Authorize/start Docker Desktop Engine and Suricata container on host to receive live NDR telemetry |
| Zeek | **NOT CONFIGURED** | Not installed/configured on host | External install & connector config required |
| Wazuh | **NOT CONFIGURED** | Not installed/configured on host | External install & API credentials required |
| ClamAV | **NOT CONFIGURED** | Not installed/configured on host | External install & socket/daemon required |
| YARA | **NOT CONFIGURED** | Not installed/configured on host | External ruleset & engine required |
| MISP | **NOT CONFIGURED** | Not installed/configured on host | External instance & API key required |
| OpenCTI | **NOT CONFIGURED** | Not installed/configured on host | External instance & API key required |
| Mock Connectors | **TEST ONLY** | Used exclusively in unit/integration tests | Do not treat as live telemetry |
| Antigravity Integration | **NOT IMPLEMENTED** | `0` references in repository; no `ANTIGRAVITY_*` key in `.env` | No documented API/token contract in repo; not invented |

## End-to-End Telemetry Pipeline Status

1. **FIM Pipeline:** `Windows FIM Sensor → Endpoint API → PostgreSQL (fim_events) → SIEM (siem_events) → Detection Engine (RULE-004) → siem_alerts / siem_incidents → SOC Dashboard` — **VERIFIED (PASS)**.
2. **NDR Pipeline:** `Suricata → Network Connector → Event Normalization → SIEM → Detection Engine → Dashboard` — **DISCONNECTED** (awaits live Docker Engine / Suricata).
