# AEGIS ONE — Functional & Non-Functional Requirements Specification

**Document Version:** 1.0.0  
**Status:** Approved Specification  
**Framework Alignment:** NIST CSF 2.0, OWASP ASVS v4.0.3, ISO/IEC 25010

---

## 1. Functional Requirements

### 1.1 Central Management & Fleet Operations (Domain N)
- **FR-N01:** The platform shall provide a secure, authenticated REST and WebSocket API Gateway for all management operations and agent telemetry.
- **FR-N02:** The platform shall enforce fine-grained Role-Based Access Control (RBAC) with predefined roles: `SuperAdmin`, `SecurityAnalyst`, `ComplianceAuditor`, `IncidentResponder`, and `ReadOnlyViewer`.
- **FR-N03:** The platform shall maintain an asset inventory cataloging host identity, OS version, probe health, IP/MAC addresses, and compliance posture.
- **FR-N04:** The platform shall support multi-tenant data isolation using PostgreSQL Row-Level Security (RLS).

### 1.2 Endpoint Telemetry & Protection (Domain A)
- **FR-A01:** Endpoint probes shall perform real-time File Integrity Monitoring (FIM) calculating cryptographic hashes (SHA-256) of monitored system paths.
- **FR-A02:** Endpoint probes shall monitor active process creation, lineage, parent-child anomalies, and command-line arguments.
- **FR-A03:** Probes shall support local offline event caching if connectivity to the Central API Gateway is lost, auto-synchronizing upon reconnection.
- **FR-A04:** High-impact remediation actions (process kill, file quarantine, host network isolation) shall be executable only after receiving a cryptographically signed authorization token from an operator.

### 1.3 Threat Intelligence & Correlation (Domain H)
- **FR-H01:** The security intelligence engine shall ingest and normalize threat intelligence feeds adhering to STIX/TAXII formats (MISP and OpenCTI).
- **FR-H02:** The correlation engine shall evaluate incoming telemetry against Sigma detection rules and YARA signatures.
- **FR-H03:** The system shall generate prioritized security alerts with MITRE ATT&CK technique mappings.

### 1.4 AI Governance & Security (Domain I)
- **FR-I01:** AI correlation models shall output a confidence score and a list of key contributing telemetry features for every flagged incident.
- **FR-I02:** The platform shall provide an LLM security guardrail capable of inspecting inputs for prompt injection patterns and sensitive credential leakage.

---

## 2. Non-Functional Requirements

### 2.1 Reliability & Availability (Section 11.1)
- **NFR-R01 (Availability):** Central Management services shall target 99.9% availability in production deployment.
- **NFR-R02 (Fault Isolation):** A failure, panic, or crash in an individual engine or external adapter shall not degrade or terminate the API Gateway or database.
- **NFR-R03 (Watchdog Monitoring):** An autonomous watchdog shall probe internal service health every 5 seconds and initiate controlled restarts if a heartbeat is missed.
- **NFR-R04 (RTO/RPO):** Recovery Time Objective (RTO) for central management services shall be $< 30\text{ seconds}$; Recovery Point Objective (RPO) shall be $< 5\text{ seconds}$.

### 2.2 Performance & Resource Budgets (Section 11.4)
- **NFR-P01 (Endpoint CPU Budget):** Background endpoint probe CPU utilization shall not exceed 2% during steady-state monitoring and 10% during active scanning.
- **NFR-P02 (Endpoint Memory Budget):** Resident Set Size (RSS) memory of the endpoint sensor probe shall remain $< 75\text{ MB}$ under steady-state operation.
- **NFR-P03 (API Latency):** 95th percentile ($p95$) latency for telemetry ingestion API endpoints shall be $< 50\text{ ms}$.
- **NFR-P04 (Throughput):** The Central Management Gateway shall ingest a minimum of 2,500 telemetry events per second per core.

### 2.3 Security & Cryptography (Section 11.7)
- **NFR-S01 (Transport Security):** All network communications shall enforce TLS 1.3. Agent telemetry ingestion shall enforce Mutual TLS (mTLS) with certificate pinning.
- **NFR-S02 (Encryption at Rest):** Sensitive database records and credentials shall be protected using AES-256-GCM envelope encryption.
- **NFR-S03 (Audit Integrity):** Audit logs shall be append-only and cryptographically hashed in a SHA-256 chain to prevent retroactive alteration.

### 2.4 Privacy & Data Governance (Section 11.5)
- **NFR-D01 (Data Minimization):** Endpoint probes shall collect only security-relevant telemetry. User personal data, browser histories, and document contents shall never be captured unless specifically flagged as suspicious payload.
- **NFR-D02 (Retention & Purge):** The platform shall support configurable automated data retention and cryptographic erasure per tenant policy.
