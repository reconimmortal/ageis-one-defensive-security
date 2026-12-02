# AEGIS ONE — Product Roadmap

> **Canonical Roadmap Document.** Mirrored with [`docs/tracking/ROADMAP.md`](file:///C:/Users/acer/OneDrive/Attachments/AGEIS_ONE/docs/tracking/ROADMAP.md).

**Current Phase:** Phase 11 (Release-Readiness Closeout — Local & Disposable PG16 Verification Complete; Remote CI Run Pending Push)
**Lifecycle Target:** Modular, Enterprise-Grade Global Defensive Cybersecurity Platform

---

## 1. Ten-Phase Engineering Lifecycle

| Phase | Milestone | Focus Area | Status |
| :---: | :--- | :--- | :---: |
| **0** | **Workspace Audit & Baselining** | Read-only inspection, hygiene, pre-flight check. | **COMPLETED** |
| **1** | **Structure & Foundation Setup** | 16-directory scaffold, architecture specs, guidelines, tracking. | **IN PROGRESS** |
| **2** | **Threat Modeling & Security Design** | STRIDE threat models, ASVS Level 2 baseline, self-protection. | PLANNED |
| **3** | **Dev Environment & Tooling** | Python 3.12 virtualenv, `ruff`, `mypy`, `bandit`, pre-commit hooks. | PLANNED |
| **4** | **Core Platform Foundation** | FastAPI Central Gateway, Auth, RBAC, Tamper Audit Logger, DB. | PLANNED |
| **5** | **First Defensive Security Module** | Domain A: Host Endpoint Sensor Probe & File Integrity Monitoring. | PLANNED |
| **6** | **Testing & Security Validation** | Full automated unit/integration suites, SAST/SCA, chaos recovery. | PLANNED |
| **7** | **External Defensive Integrations** | Adapters for Suricata, Wazuh, ClamAV, YARA, MISP, OpenCTI. | PLANNED |
| **8** | **Monitoring, Reliability & Recovery** | Prometheus, OpenTelemetry, service watchdogs, RTO/RPO runbooks. | PLANNED |
| **9** | **Additional Security Domains & Orchestration** | Phase 9 Automated Orchestration & Playbooks (SOAR Core). | **COMPLETED** |
| **10**| **Enterprise Readiness & Deployment**| Multi-tenancy RLS, internationalization, compliance audits. | PLANNED |

---

## 2. Sequential Domain Rollout Strategy (Plan A)

To guarantee commercial-grade reliability, each of the 14 domains undergoes isolated design, implementation, and the mandatory 12-point quality gate:
1. `DOM-N` & Central Plane: Fleet Management & Central Gateway
2. `DOM-A`: Endpoint & Device Security (FIM, Process/Memory)
3. `DOM-C`: Identity & Access Security (MFA, PAM, Brute-Force Defense)
4. `DOM-B`: Network & Infrastructure Security (Suricata/Zeek Integration)
5. `DOM-H`: Security Operations & Intelligence (SIEM/SOAR/DFIR)
6. `DOM-D`: Application & Web Security (WAF, API Security, SCA)
7. `DOM-F`: Data Security & Privacy (DLP, Discovery, Envelope Encryption)
8. `DOM-E`: Cloud & Infrastructure Security (CSPM, Kubernetes Audit)
9. `DOM-I`: AI Security (*AI for Cyber* & *Cyber for AI*)
10. `DOM-K`: Zero Trust Architecture Engine
11. `DOM-G`: Email, Browser & Human Security
12. `DOM-L`: Mobile Security Sensors
13. `DOM-J`: IoT / OT / ICS Industrial Protocol Probes
14. `DOM-M`: Compliance, Audit & Continuous Governance
