# AEGIS ONE — Product Roadmap

**Document Version:** 1.0.0  
**Current Phase:** Phase 1 (Requirements & Architecture)  
**Target Architecture:** Modular, Cloud-Ready & Edge-Capable Defensive Cybersecurity Platform

---

## 1. Ten-Phase Lifecycle Overview

| Phase | Milestone Name | Objective | Entry Criteria | Exit Criteria | Status |
| :---: | :--- | :--- | :--- | :--- | :---: |
| **1** | **Requirements & Architecture** | Complete high-level design, component boundaries, and ADRs. | Approved workspace audit. | Approved architecture specs & ADR-0001. | **IN PROGRESS** |
| **2** | **Threat Modeling & Security Design** | STRIDE threat model, platform self-protection, and ASVS controls. | Phase 1 exit. | Threat model sign-off, security controls spec. | PLANNED |
| **3** | **Repo & Dev Environment Setup** | Linters, typecheckers, security scanners (Ruff, Mypy, Bandit). | Phase 2 exit. | Working local dev commands and CI checks. | PLANNED |
| **4** | **Core Platform Foundation** | Central Management API, auth, RBAC, structured audit logger, DB. | Phase 3 exit. | Passing API test suite, tamper-evident logs. | PLANNED |
| **5** | **First Defensive Security Module** | Host File Integrity Monitoring (FIM) & Process Anomaly Baseline. | Phase 4 exit. | 12-point module criteria satisfied for Module 1. | PLANNED |
| **6** | **Testing & Security Validation** | Full automated unit/integration tests, SAST/DAST, and chaos runs. | Phase 5 exit. | >80% coverage, 0 high/critical vulnerabilities. | PLANNED |
| **7** | **Integration Layer** | Open defensive integrations (Wazuh, Suricata, ClamAV, YARA). | Phase 6 exit. | Verified bi-directional event ingestion & telemetry. | PLANNED |
| **8** | **Monitoring, Reliability & Recovery** | Prometheus, OpenTelemetry, health watchdogs, automated rollback. | Phase 7 exit. | Chaos recovery validated, RTO/RPO targets met. | PLANNED |
| **9** | **Additional Security Modules** | Phased rollout of Network, Identity, Cloud, Application, AI engines. | Phase 8 exit. | Successive 12-point sign-off for each domain. | PLANNED |
| **10** | **Enterprise Readiness & Deployment** | Multi-tenant isolation, localization, accessibility, compliance docs. | Phase 9 exit. | Independent audit readiness, enterprise packaging. | PLANNED |

---

## 2. Phase 1 Detailed Milestones (Current Focus)

- [x] **M1.1: Workspace Audit & Baselining** — Completed.
- [x] **M1.2: Progress Tracking & Governance Initialization** — Completed.
- [ ] **M1.3: ADR-0001 (Core Technology Stack & Architectural Layers)** — Under review.
- [ ] **M1.4: Multi-Layer Component Interface Specification** — In drafting.
- [ ] **M1.5: Platform Self-Protection Architecture & RBAC Specification** — In drafting.

---

## 3. Long-Term Plan A Domain Rollout Sequence

To maintain software quality and avoid monolith bloat, the 14 domains will be developed sequentially:

1. **Foundation & Fleet Management (Domain N & Central Layer)** — Prerequisites for all nodes.
2. **Endpoint & Device Security (Domain A)** — Host telemetry, FIM, process monitoring, anti-tamper.
3. **Identity & Access Security (Domain C)** — Centralized authentication, RBAC, MFA, brute-force defense.
4. **Network & Infrastructure Security (Domain B)** — IDS/IPS integration, traffic analysis, DNS security.
5. **Security Operations & Intelligence (Domain H)** — SIEM event pipeline, SOAR actions, IOC matching.
6. **Application & Web Security (Domain D)** — API security, WAF integration, dependency scanning (SCA).
7. **Data Security & Privacy (Domain F)** — Sensitive data discovery, encryption audits, DLP.
8. **Cloud & Infrastructure Security (Domain E)** — CSPM, container security, IaC misconfiguration checks.
9. **AI Security (Domain I)** — Dual focus: *AI for Cyber* (correlation) & *Cyber for AI* (prompt injection shield).
10. **Zero Trust Engine (Domain K)** — Continuous trust scoring and micro-segmentation integrations.
11. **Email, Browser & Human Security (Domain G)** — Phishing protection and secure browser extensions.
12. **Mobile Security (Domain L)** — Mobile telemetry agents respecting iOS/Android sandbox boundaries.
13. **IoT / OT / ICS Security (Domain J)** — Industrial protocol inspection and air-gapped monitoring.
14. **Compliance & Continuous Governance (Domain M)** — Automated compliance evidence mapping.
