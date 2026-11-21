# AEGIS ONE — Architecture Decision Records (ADR) Log

> **Canonical ADR Log.** Mirrored with [`docs/tracking/ARCHITECTURE_DECISIONS.md`](file:///C:/Users/acer/OneDrive/Attachments/AGEIS_ONE/docs/tracking/ARCHITECTURE_DECISIONS.md).

---

## Index of Architecture Decision Records

| ADR ID | Title | Status | Date | Decision Summary |
| :---: | :--- | :---: | :---: | :--- |
| **ADR-0001** | Platform Architecture, Modularity & Technology Stack Selection | **ACCEPTED** | 2026-11-21 | Five-layer modular decoupled architecture; FastAPI backend; React/TS UI; PostgreSQL storage. |
| **ADR-0002** | Platform Self-Protection, Cryptography & Secrets Baseline | **ACCEPTED** | 2026-11-21 | Envelope encryption for credentials; mTLS for inter-service and agent telemetry; human-in-the-loop approvals. |
| **ADR-0003** | Repository Directory Layout & Decoupled Component Scaffolding | **ACCEPTED** | 2026-11-21 | 16-directory decoupled structure preventing monolith spillovers and component duplication. |
| **ADR-0004** | Identity & Access Management Standards | **ACCEPTED** | 2026-11-21 | Argon2id hashing, RFC 6238 TOTP, Ed25519 JWT, and PostgreSQL Row-Level Security (RLS) multi-tenancy. |
| **ADR-0005** | Security Event Pipeline & Normalization Framework | **ACCEPTED** | 2026-11-21 | OCSF normalization, Redis Streams ingestion queue, Sigma rule behavioral correlation. |
| **ADR-0006** | AI Integration, Safety & Governance Architecture | **ACCEPTED** | 2026-11-21 | Dual-focus AI framework, explainable feature attribution, prompt injection shields, and mandatory Human-in-the-Loop. |
