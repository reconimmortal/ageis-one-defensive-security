# AEGIS ONE — 19-Module Verification Matrix

**Date:** 2026-12-26

| # | Module | Backend Endpoint | Frontend Component | Status |
|---|---|---|---|---|
| 1 | IAM / Auth & Sessions | `auth.py` | `LoginModal.tsx`, `SessionManagementPanel.tsx` | **VERIFIED** (live PG16 + Playwright E2E) |
| 2 | Admin / Audit & Governance | `admin.py` | `AuditGovernanceDashboard.tsx` | **VERIFIED** (SQLite tests + PG16 schema `0011`) |
| 3 | SIEM & Alert Management | `siem.py` | `SiemDashboard.tsx` | **IMPLEMENTED** (`0006` schema on PG16; live feeds pending) |
| 4 | Threat Intelligence | `threat_intel.py` | `ThreatIntelDashboard.tsx` | **IMPLEMENTED** (MISP/OpenCTI **BLOCKED**) |
| 5 | Endpoint Security / FIM | `endpoint_security.py` | `EndpointDashboard.tsx` | **IMPLEMENTED** (live Wazuh agent **BLOCKED**) |
| 6 | Network NDR | `network.py` | `NetworkDashboard.tsx` | **VERIFIED** (Playwright `network-ndr.spec.ts` PASS + `0008`/`0012` PG16) |
| 7 | Orchestration / HITL | `orchestration_*.py` (7 files) | `OrchestrationDashboard.tsx` | **VERIFIED** (Phase 9 unit tests + `0009` PG16) |
| 8 | Application Security | `app_security.py` | `AppSecurityDashboard.tsx` | **VERIFIED** (API tests + Playwright `smoke.spec.ts` PASS + `0013` PG16) |
| 9 | API Security | `api_security.py` | `AppSecurityDashboard.tsx` | **IMPLEMENTED** |
| 10 | Data Security | `data_security.py` | `DataSecurityDashboard.tsx` | **VERIFIED** (API tests + `0014` PG16) |
| 11 | Cloud Security | `cloud_security.py` | `CloudSecurityDashboard.tsx` | **VERIFIED** (API tests + `0015` PG16) |
| 12 | AI Security | `ai_security.py` | `AiSecurityDashboard.tsx` | **VERIFIED** (API tests + `0016` PG16) |
| 13 | Zero Trust | `zero_trust.py` | `ZeroTrustDashboard.tsx` | **VERIFIED** (API tests + `0017` PG16) |
| 14 | Email Security | `email_security.py` | `EmailSecurityDashboard.tsx` | **VERIFIED** (API tests + `0018` PG16) |
| 15 | Mobile Security | `mobile_security.py` | `MobileSecurityDashboard.tsx` | **VERIFIED** (API tests + `0019` PG16) |
| 16 | IoT Security | `iot_security.py` | `IotSecurityDashboard.tsx` | **VERIFIED** (API tests + `0020` PG16) |
| 17 | Advanced SOC Home Lab | `soc_lab.py` | `SocLabDashboard.tsx` | **IMPLEMENTED** (live external lab **BLOCKED**) |
| 18 | Phishing Investigation Lab | `phishing_lab.py` | `PhishingLabDashboard.tsx` | **IMPLEMENTED** |
| 19 | Incident Response Lab | `ir_lab.py` | `IrLabDashboard.tsx` | **IMPLEMENTED** |

Additional verified platform components: `0023` PostgreSQL RLS (`ENABLE`/`FORCE ROW LEVEL SECURITY`), `0024` session recovery, `backup.py`, `compliance.py`, `deception.py`, `fleet.py`, `health.py`.
