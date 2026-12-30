# AEGIS ONE — Synthetic Sample Data Seeder Report

**Date:** 2026-12-27  
**Script:** `scripts/seed_sample_events.py`  
**Label:** `SYNTHETIC / DEMO DATA`  
**Target Tenant:** `org-00000000-0000-0000-0000-000000000001`

---

## 1. Seeder Capabilities & Safety

- **Dry-run mode:** `python scripts/seed_sample_events.py --dry-run`
- **Idempotent seed:** `python scripts/seed_sample_events.py` (deterministic IDs; second run inserts `0` duplicates)
- **Scoped rollback:** `python scripts/seed_sample_events.py --rollback` (deletes only records created by `seed_sample_events.py`)
- **Real detection pipeline:** Synthetic FIM event (`seed-fim-demo-0001`, `source=sensor_fim_synthetic`) flows through the real `endpoint_service.persist_fim_events(...)` and `fim_siem_bridge.forward_fim_events_in_tx(...)`, generating a real `RULE-004` alert (`alt_fae454fa0141960f3e4c8037429954ac`) and correlated incident.
- **Preservation:** Never modifies real customer data, permanent admin accounts, `.env`, or security policies.

---

## 2. Seeded Module Inventory (Verified `inserted=1` on seed, `0` on re-run)

- `endpoints` (`seed-ep-0001`) + `fim_events` (`seed-fim-demo-0001`)
- `siem_events` (`seed-fim-demo-0001`) + `siem_alerts` (`RULE-004`) + `siem_incidents`
- `app_security_assessments` / `app_security_findings`
- `cloud_security_assessments` / `cloud_security_findings`
- `data_security_assessments` / `data_security_findings`
- `ai_security_assessments` / `ai_security_findings`
- `zero_trust_evaluations` / `zero_trust_findings`
- `email_security_assessments` / `email_security_findings`
- `iot_security_assessments` / `iot_security_findings`
- `mobile_security_assessments` / `mobile_security_findings`
- `compliance_assessments` / `compliance_controls`
- `fleet_nodes`
- `orch_playbooks` (draft, HITL-gated)
- `threat_intel_indicators` (RFC 5737 `203.0.113.99`)
- `dns_security_logs` (high-entropy `.example` query)
