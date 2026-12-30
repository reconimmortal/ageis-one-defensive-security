# AEGIS ONE — Complete Module Matrix (Personal SOC Lab)

**Date:** 2026-12-27  
**Navigation Routes:** `24` (grouped in 6 sidebar sections) · **Core Implemented Modules:** `19`

| Group | Route / Module | Backend Endpoint | Verification Status |
|---|---|---|---|
| Command Center | Executive Overview (`overview`) | `health.py` + parallel probes | **VERIFIED** (`smoke.spec.ts` PASS + 3 viewports) |
| Command Center | Platform Health (`core`) | `health.py` | **VERIFIED** (`/healthz/readiness` HTTP `200` + 3 viewports) |
| Detection & Telemetry | Network Security & NDR (`network`) | `network.py` | **VERIFIED** (`test_phase8` 56/56 + E2E PASS; live packet sensor **BLOCKED**) |
| Detection & Telemetry | SIEM & Threat Engine (`siem`) | `siem.py` | **VERIFIED** (`test_siem` 16/16; live external feeds **BLOCKED**) |
| Detection & Telemetry | Endpoint & FIM (`endpoints`) | `endpoint_security.py` + `sensor/` | **VERIFIED** (78/78 unit + SHA-256 probe on `%TEMP%\aegis_fim_lab`) |
| Detection & Telemetry | Deception & Honeypots (`deception`) | `deception.py` | **VERIFIED** (unit tests PASS; `egress_deny=true` preserved) |
| Security Domains | App & Web Security (`app_security`) | `app_security.py`, `api_security.py` | **VERIFIED** (API tests + `smoke.spec.ts` PASS) |
| Security Domains | Data Security & DLP (`data_security`) | `data_security.py` | **VERIFIED** (API tests + `0014` PG16) |
| Security Domains | Cloud Security (`cloud_security`) | `cloud_security.py` | **VERIFIED** (API tests + `0015` PG16) |
| Security Domains | AI Security (`ai_security`) | `ai_security.py` | **VERIFIED** (API tests + `0016` PG16) |
| Security Domains | Zero Trust (`zero_trust`) | `zero_trust.py` | **VERIFIED** (API tests + `0017` PG16) |
| Security Domains | Email & Phishing (`email_security`) | `email_security.py` | **VERIFIED** (API tests + `0018` PG16) |
| Security Domains | IoT / OT / ICS (`iot_security`) | `iot_security.py` | **VERIFIED** (API tests + `0020` PG16) |
| Security Domains | Mobile Security (`mobile_security`) | `mobile_security.py` | **VERIFIED** (API tests + `0019` PG16) |
| Security Labs | Advanced SOC Lab (`soc_lab`) | `soc_lab.py` | **IMPLEMENTED** (3-viewport UI verified) |
| Security Labs | Phishing Lab (`phishing_lab`) | `phishing_lab.py` | **IMPLEMENTED** (3-viewport UI verified) |
| Security Labs | Incident Response Lab (`ir_lab`) | `ir_lab.py` | **IMPLEMENTED** (3-viewport UI verified) |
| Operations & Recovery | Compliance & Audit (`compliance`) | `compliance.py` | **VERIFIED** (API tests + `0021` PG16 + responsive fix) |
| Operations & Recovery | Enterprise Fleet (`fleet`) | `fleet.py` | **VERIFIED** (API tests + `0022` PG16 + responsive fix) |
| Operations & Recovery | Backup & Recovery (`backup`) | `backup.py` | **IMPLEMENTED** (live PG16 restore drill pending) |
| Intelligence & Response | Threat Intel & Graph (`intel`) | `threat_intel.py` | **IMPLEMENTED** (MISP/OpenCTI **BLOCKED**) |
| Intelligence & Response | Automation & Playbooks (`orchestration`) | `orchestration_*.py` | **VERIFIED** (Phase 9 unit tests + `0009` PG16, HITL enforced) |
| Governance & Access | Audit Logs & IAM (`audit`) | `admin.py`, `auth.py` | **VERIFIED** (live PG16 auth lifecycle + `0011`/`0024`) |
| Planned Domains | Roadmap (`roadmap`) | N/A | **VERIFIED** (UI verified across 3 viewports) |
