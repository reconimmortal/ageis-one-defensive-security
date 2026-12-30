# AEGIS ONE — Product Roadmap

> **Canonical Roadmap Document.** Mirrored with [`docs/tracking/ROADMAP.md`](file:///C:/Users/acer/OneDrive/Attachments/AGEIS_ONE/docs/tracking/ROADMAP.md).

**Current Phase:** DOM-A–DOM-N Locally Verified (SQLite/In-Memory) / Phase 3 Pre-commit Hook Partial / Phase 10 Production & PG16 Gates Blocked
**Lifecycle Target:** Modular, Enterprise-Grade Global Defensive Cybersecurity Platform

---

## 1. Ten-Phase Engineering Lifecycle

| Phase | Milestone | Focus Area | Status |
| :---: | :--- | :--- | :---: |
| **0** | **Workspace Audit & Baselining** | Read-only inspection, hygiene, pre-flight check. | **COMPLETED** |
| **1** | **Structure & Foundation Setup** | 16-directory scaffold, architecture specs, guidelines, tracking. | **COMPLETED** |
| **2** | **Threat Modeling & Security Design** | STRIDE threat models, ASVS Level 2 baseline, self-protection. | **COMPLETED** |
| **3** | **Dev Environment & Tooling** | Python 3.12 virtualenv, `ruff`, `mypy`, `bandit`, pre-commit hooks. | **PARTIAL** |
| **4** | **Core Platform Foundation** | FastAPI Central Gateway, Auth, RBAC, Tamper Audit Logger, DB. | **COMPLETED** |
| **5** | **First Defensive Security Module** | Domain A: Host Endpoint Sensor Probe & File Integrity Monitoring. | **COMPLETED** |
| **6** | **Testing & Security Validation** | Full automated unit/integration suites, SAST/SCA, chaos recovery. | **COMPLETED** |
| **7** | **External Defensive Integrations** | Adapters for Suricata, Wazuh, ClamAV, YARA, MISP, OpenCTI. | **COMPLETED** |
| **8** | **Monitoring, Reliability & Recovery** | Prometheus, OpenTelemetry, service watchdogs, RTO/RPO runbooks. | **COMPLETED** |
| **9** | **Additional Security Domains & Orchestration** | Phase 9 Automated Orchestration & Playbooks (SOAR Core). | **COMPLETED** |
| **10**| **Enterprise Readiness & Deployment**| Multi-tenancy RLS, live PG16 migrations, E2E, coverage (`LICENSE` added). | **PARTIAL / BLOCKED** |
| **11**| **CI/CD Workflow & Automation** | GitHub Actions workflow (remote execution **UNVERIFIED** locally). | **UNVERIFIED** |
| **12**| **Release Licensing & Posture Reconciliation** | `LICENSE`, security headers regression tests, roadmap/status sync. | **COMPLETED** |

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

## Reconciled Verification Status (2026-12-05, `master` @ `559932e`)
- **Stage 6 (SSRF / DNS Pinning / No-Proxy / Bandit):** **EVIDENCE VERIFIED**
- **Stage 7 (7 Security Engine Adapters):** **LOCALLY TESTED** (simulators/parsers pass; live TLS/auth **BLOCKED**)
- **Stage 5 (PostgreSQL 16 RLS Live Verification):** **BLOCKED** (`dockerDesktopLinuxEngine` unavailable; port `5432` closed)
- **Production Readiness:** **NOT PRODUCTION READY**

## Live PostgreSQL 16 RLS Update (2026-12-05)
- **Stage 5 (PostgreSQL 16 RLS Live Verification):** **EVIDENCE VERIFIED** (`PostgreSQL 16.16`, `2 passed in 0.63s`).

## Live PostgreSQL 16 Full-Suite Regression (2026-12-05)
- **Full Backend Pytest (`tests/` against `PostgreSQL 16.16`):** **635 passed, 2 skipped in 107.09s** (exit code `0`).
