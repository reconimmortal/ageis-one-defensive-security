# AEGIS ONE — Phase 6: Threat Detection & SIEM Engine Technical Design

**Document Version:** 1.0.0  
**Phase:** 6 (Domain B: Threat Detection & SIEM Engine)  
**Status:** Approved for Implementation  
**Date:** 2026-11-22  

---

## 1. Executive Summary & Objective

Phase 6 implements a modular, reliable, explainable, and security-focused **Threat Detection and Security Information & Event Management (SIEM) Engine** for AEGIS ONE. 

Building directly upon the foundational layers of Phase 3 (Core Foundation), Phase 4 (IAM & RBAC), and Phase 5 (Endpoint Sensor & File Integrity Monitoring), Phase 6 ingests heterogeneous telemetry, normalizes events into a unified schema, executes deterministic threat detection rules, correlates events across endpoints and identities into a **Security Context Graph**, generates structured incidents with mathematical **Risk Scoring**, and presents an interactive SIEM investigation dashboard.

---

## 2. Core Architectural Principles

1. **Deterministic First, AI-Ready Second**: Detection rules and risk scoring are strictly deterministic, testable, and explainable. Interfaces are prepared for future multi-agent AI assistants, but AI is barred from automated execution.
2. **Defensive Monitoring Only**: No automated containment, file deletion, process killing, or firewall alterations. Phase 6 is purely detection and investigation.
3. **Least Privilege & Tenant Isolation**: All SIEM endpoints enforce Phase 4 RBAC (`alerts:read`, `alerts:triage`, `policies:read`, `policies:manage`). Telemetry is scoped by `tenant_id`.
4. **Zero Regressions**: Phase 3, Phase 4, and Phase 5 APIs and test baselines remain completely operational.
5. **Bounded Memory & Resilient Processing**: Event streams are bounded (evicting oldest on overflow), rate-limited, and deduplicated via cryptographic UUID tracking.

---

## 3. High-Level Architecture Topology

```
+-----------------------------------------------------------------------------------+
|                              TELEMETRY SOURCES                                    |
|   [ Phase 5 Endpoint Sensors ]    [ Phase 4 IAM & Audit ]    [ API / External ]   |
+-----------------------------------------------------------------------------------+
                                         │
                                         ▼
+-----------------------------------------------------------------------------------+
|                        INGESTION & NORMALIZATION LAYER                            |
|  - Authenticated REST Ingest (/api/v1/siem/events/ingest)                         |
|  - Internal Adapters (iam_service, endpoint_service)                              |
|  - Schema Validation (NormalizedSecurityEvent schema v1.0)                        |
|  - Secret Redaction & Sanitization                                                |
|  - Deduplication & Rate Limiting                                                  |
+-----------------------------------------------------------------------------------+
                                         │
                                         ▼
+-----------------------------------------------------------------------------------+
|                          THREAT DETECTION ENGINE                                  |
|  Modular Versioned Rules:                                                         |
|  - RULE-001: Brute Force Authentication (≥ 5 failed attempts / 5 min)             |
|  - RULE-002: Suspicious Authentication Pattern (Multi-source / lockout follow-up) |
|  - RULE-003: Unexpected Privilege Escalation (Admin role assignment)              |
|  - RULE-004: Endpoint File Integrity Violation (Hash mismatch / Baseline Tamper)  |
|  - RULE-005: Unusual Endpoint Activity (Mass file alteration / deletion)          |
|  - RULE-006: Compound Multi-Stage Attack Chain (Auth failure + FIM tamper)        |
|  - RULE-007: Account Compromise Indicator (Refresh token reuse attempt)           |
+-----------------------------------------------------------------------------------+
                                         │
                                         ▼
+-----------------------------------------------------------------------------------+
|                     INTELLIGENT CORRELATION & CONTEXT GRAPH                       |
|  - Temporal & Entity Association (Asset ID, User Email, IP Address)               |
|  - Security Context Graph (Nodes: Asset, User, Event, Alert; Edges: Relationships)|
|  - Incident Aggregator (Creates & updates SecurityIncident records)               |
|  - Explainable Root-Cause & Timeline Generation                                   |
+-----------------------------------------------------------------------------------+
                                         │
                                         ▼
+-----------------------------------------------------------------------------------+
|                         EXPLAINABLE RISK SCORING ENGINE                           |
|  Score = Min(100.0, (Base_Severity * Confidence * Asset_Weight * Freq) + Bonus)   |
|  - Fully transparent, component-by-component breakdown                            |
+-----------------------------------------------------------------------------------+
                                         │
                                         ▼
+-----------------------------------------------------------------------------------+
|                       CENTRAL SIEM API & AUDIT INTEGRATION                        |
|  - /api/v1/siem/dashboard, /incidents, /alerts, /events, /rules                   |
|  - Critical alert logging to Phase 4 HMAC-chained Audit Ledger                    |
+-----------------------------------------------------------------------------------+
                                         │
                                         ▼
+-----------------------------------------------------------------------------------+
|                            SIEM OPERATOR DASHBOARD                                |
|  - Executive Overview, Incident Triage, Context Graph, Rule Management (React/TS) |
+-----------------------------------------------------------------------------------+
```

---

## 4. Standardized Security Event Model

Every ingested event is converted into a `NormalizedSecurityEvent`:

```json
{
  "event_id": "9a3f2d1e-84b2-4c8d-bf34-71239845ef10",
  "schema_version": "1.0",
  "timestamp": "2026-11-22T18:30:00+00:00",
  "source": "endpoint_sensor",
  "tenant_id": "org-00000000-0000-0000-0000-000000000001",
  "asset_id": "sensor-59c40fd3-b89e-4731-97f2-1d5823ca8789",
  "user_id": "usr-00000000-0000-0000-0000-000000000001",
  "user_email": "admin@aegis-one.com",
  "category": "ENDPOINT_FIM",
  "event_type": "FIM_INTEGRITY_VIOLATION",
  "severity": "HIGH",
  "details": {
    "file_path": "C:\\inetpub\\wwwroot\\web.config",
    "sha256_after": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    "sha256_baseline": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  },
  "raw_event": { "...": "sanitized original payload" },
  "correlation_id": "corr-84920482",
  "evidence_references": [
    "file_hash:ba7816bf...",
    "device_id:sensor-59c40fd3..."
  ]
}
```

---

## 5. Threat Detection Rule Matrix

| Rule ID | Rule Name | Category | Threshold / Pattern | MITRE ATT&CK | Severity | Default Status |
| :---: | :--- | :---: | :--- | :---: | :---: | :---: |
| **RULE-001** | Brute Force Authentication | `AUTHENTICATION` | $\ge 5$ failed logins for same user/IP in 5 minutes | `T1110` | `HIGH` | Enabled |
| **RULE-002** | Suspicious Authentication Anomaly | `AUTHENTICATION` | Login attempt immediately following account lockout or rapid multi-source IP | `T1078` | `MEDIUM` | Enabled |
| **RULE-003** | Unexpected Privilege Escalation | `PRIVILEGE` | User granted `Platform Owner` or `Security Administrator` role | `T1098` | `HIGH` | Enabled |
| **RULE-004** | Endpoint File Integrity Tampering | `ENDPOINT_FIM` | Hash mismatch against baseline or `BASELINE_TAMPERED` detected | `T1565.001` | `HIGH` / `CRITICAL` | Enabled |
| **RULE-005** | Unusual Endpoint Activity Storm | `ENDPOINT_FIM` | $\ge 5$ files altered/deleted within 60 seconds on single endpoint | `T1485` | `HIGH` | Enabled |
| **RULE-006** | Compound Threat Attack Chain | `CORRELATION` | Failed login attempt followed by endpoint FIM violation on same asset/user within 15 min | `T1078.004` | `CRITICAL` | Enabled |
| **RULE-007** | Account Compromise Indicator | `IDENTITY` | Refresh token family reuse detected (`REFRESH_TOKEN_REUSE_DETECTED`) | `T1539` | `CRITICAL` | Enabled |

---

## 6. Mathematical Risk Scoring Formula

To eliminate arbitrary risk assignments, AEGIS ONE calculates risk using a deterministic, multi-factor formula:

$$\text{RiskScore} = \min\left(100.0, \; \left(S_{\text{base}} \times C \times A_{\text{weight}} \times F_{\text{factor}}\right) + E_{\text{correlation}}\right)$$

Where:
- $S_{\text{base}}$: Base Severity Weight
  - `CRITICAL`: 40.0
  - `HIGH`: 30.0
  - `MEDIUM`: 20.0
  - `LOW`: 10.0
  - `INFORMATIONAL`: 5.0
- $C$: Detection Confidence coefficient ($0.50 \le C \le 1.00$)
- $A_{\text{weight}}$: Asset Importance Weight
  - Critical Asset (e.g. Domain Controller / Primary Core): $1.50$
  - High Asset (e.g. Production Application Server): $1.25$
  - Standard Endpoint / Workstation: $1.00$
- $F_{\text{factor}}$: Event Frequency Factor ($1.0 + 0.1 \times \min(10, \text{event\_count} - 1)$)
- $E_{\text{correlation}}$: Compound Correlation Bonus (+15.0 if identity and endpoint telemetry correlate in same incident)

---

## 7. Security Context Graph Model

The Security Context Graph models connections between disparate entities:
- **Node Types**: `ASSET`, `USER`, `IP_ADDRESS`, `EVENT`, `ALERT`, `INCIDENT`
- **Edge Types**: `AUTHENTICATED_ON`, `ACCESSED`, `TRIGGERED`, `ASSOCIATED_WITH`, `TARGETS`, `CAUSED_BY`
- **Output**: Adjacency list and graph nodes serialized in incident detail API to render visual investigation trees.

---

## 8. Multi-Agent AI Interface Design

Modular agent interface contracts:
- `EndpointSecurityAgentInterface`: Protocol for endpoint telemetry analysis.
- `IdentitySecurityAgentInterface`: Protocol for IAM and credential anomalies.
- `NetworkSecurityAgentInterface`: Protocol for traffic flows and network indicators.
- `ThreatIntelligenceAgentInterface`: Protocol for IoC matching.
- `IncidentAnalysisAgentInterface`: Protocol for incident synthesis.
- **Safety Boundary**: All agent methods return explainable hypothesis models (`AIAssessmentResponse`). No execution or automated containment privileges are granted.

---

## 9. Implementation File Structure Plan

```text
backend/app/
├── models/
│   └── siem.py                      # NormalizedEvent, DetectionAlert, SecurityIncident, Graph
├── services/
│   ├── detection_rules.py           # 7 Detection Rules (RULE-001 through RULE-007)
│   ├── correlation_engine.py        # Entity & temporal correlation + Context Graph
│   ├── risk_scoring.py              # Mathematical risk scoring engine
│   ├── ai_interfaces.py             # Multi-Agent AI interface contracts
│   └── siem_service.py              # Master SIEM orchestrator & repository
└── api/v1/endpoints/
    └── siem.py                      # REST endpoints for events, alerts, incidents, dashboard

frontend/src/
├── components/
│   └── SiemDashboard.tsx            # SIEM Dashboard component (incidents, graph, metrics)
└── App.tsx                          # App layout updated with SIEM navigation

tests/
├── unit/
│   └── test_siem/
│       ├── test_normalization.py    # Schema validation & secret sanitization
│       ├── test_rules.py            # Rule 1-7 detection scenario tests
│       ├── test_correlation.py      # Context Graph & incident grouping tests
│       ├── test_risk_scoring.py     # Deterministic risk math tests
│       └── test_ai_interfaces.py    # AI interface contracts tests
└── integration/
    └── test_siem_api.py             # Ingestion, RBAC, incident triage, and dashboard tests
```

---

## 10. Verification & Regression Plan

- Run 100% of existing tests (105 tests across Phase 3, 4, 5).
- Run all new Phase 6 unit and integration tests.
- Verify zero regressions and 0 unhandled exceptions.
