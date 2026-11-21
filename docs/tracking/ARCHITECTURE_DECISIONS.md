# AEGIS ONE — Architecture Decision Records (ADR) Log

This document records architectural decisions made for the AEGIS ONE platform. Each record adheres to the standard format: Status, Context, Decision, Consequences, and Security Implications.

---

## Index of Architecture Decision Records

| ADR ID | Title | Status | Date | Decision Summary |
| :---: | :--- | :---: | :---: | :--- |
| **ADR-0001** | Platform Architecture, Modularity & Technology Stack Selection | **PROPOSED** | 2026-11-21 | Five-layer modular decoupled architecture; FastAPI backend; React/TS UI; PostgreSQL storage. |
| **ADR-0002** | Platform Self-Protection, Cryptography & Secrets Baseline | **IN DRAFT** | 2026-11-21 | Envelope encryption for credentials; mTLS for inter-service and agent telemetry; human-in-the-loop approvals. |

---

## ADR-0001: Platform Architecture, Modularity & Technology Stack Selection

- **Status:** `PROPOSED`
- **Date:** 2026-11-21
- **Deciders:** Senior Cybersecurity Product Architect, Principal Software Engineer

### Context
AEGIS ONE requires a globally scalable, cross-platform defensive cybersecurity architecture capable of operating across Windows, Linux, macOS, cloud workloads, and resource-constrained endpoints. Monolithic architectures risk single points of failure, difficult compliance isolation, and poor testability.

### Decision
1. **Layered Decoupled Architecture:**
   - **Layer 1 (Central Management):** FastAPI (Python) for asynchronous, high-throughput REST and WebSocket APIs; PostgreSQL for relational policy, asset, and tenant records; React + TypeScript for the enterprise management console.
   - **Layer 2 (Security Intelligence Engine):** Event correlation bus, risk scoring, threat intelligence feeds (MISP/OpenCTI compatible), explainable AI pipeline with strict human approval gates.
   - **Layer 3 (Security Engines):** Independent, containerizable domain engines communicating over defined gRPC/REST contracts.
   - **Layer 4 (Agent Probes):** Native, low-overhead sensor probes for host environments reporting telemetry over secure mTLS.
   - **Layer 5 (External Integrations):** Standards-compliant adapters for mature defensive tools (Wazuh, Suricata, ClamAV, Zeek, YARA) rather than reinvention.
2. **Core Language Baseline:**
   - Central Backend & Security Orchestration: Python 3.11+ / 3.12 (managed via virtual environment to ensure C-extension compatibility).
   - Frontend Console: React 18+ / TypeScript / Vite.
   - Core Database: PostgreSQL 16+ with row-level security (RLS) for multi-tenancy readiness.

### Consequences
- **Positive:** Modular isolation allows independent testing, security auditing, and scaling of each domain; mature open-source tools can be integrated seamlessly.
- **Negative:** Requires rigorous interface contract maintenance (OpenAPI/Protobuf) and comprehensive integration testing across service boundaries.

### Security Implications
- Every inter-layer interaction must be authenticated and authorized.
- No direct agent access to the central database; all mutations pass through the authenticated API Gateway.
- High-impact operations (quarantine, process kill, network isolate) require explicit two-step human approval.
