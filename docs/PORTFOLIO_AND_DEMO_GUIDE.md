# AEGIS ONE — Portfolio & Offline Demonstration Guide

**Project:** AEGIS ONE — AI-First, Defensive-Only, Multi-Tenant Cybersecurity Platform  
**Status:** Controlled Demonstration & Portfolio Ready (`PARTIALLY VERIFIED` — live Docker/PG16 verification pending Docker Desktop availability)

---

## 1. Architecture Highlights (Verified in Source)
- **Backend:** Python 3.12, FastAPI, SQLAlchemy (async), Pydantic, PostgreSQL 16 (RLS), Redis 7
- **Frontend:** React 18, TypeScript, Vite, Tailwind CSS (`npm --prefix frontend run build` → `dist/assets/index-C5_B4Lpa.js`, `401.32 kB`)
- **Security Controls:** Code-defined RBAC (`backend/app/core/rbac.py`), PostgreSQL 16 RLS (`FORCE ROW LEVEL SECURITY` tested with non-bypass role `aegis_rls_tester`), JWT + HttpOnly refresh rotation, atomic 5-session cap with Option B single-use recovery challenges, HMAC hash-chained audit ledger, Human-in-the-Loop (HITL) approval gates with separation of duties, SSRF/DNS-pinning/redirect guards, and read-only Backup & Recovery Inventory API (no `docker exec` over HTTP).

---

## 2. Reproducible Offline Verification Commands

```powershell
# 1. New Labs (Modules 17–19) + Read-Only Backup Inventory (Module 16)
.\.venv\Scripts\python.exe -m pytest --noconftest tests/unit/test_backup_inventory.py tests/unit/test_new_labs.py -v -rs

# 2. Endpoint FIM Core (Windows: 56 passed, 2 POSIX-only skipped; Linux: 58/58 passed)
.\.venv\Scripts\python.exe -m pytest --noconftest tests/unit/test_sensor/test_fim_core.py -v -rs

# 3. Python Static Analysis & Type Checking
.\.venv\Scripts\python.exe -m ruff check backend/app/api/v1/endpoints/backup.py backend/app/api/v1/endpoints/soc_lab.py backend/app/api/v1/endpoints/phishing_lab.py backend/app/api/v1/endpoints/ir_lab.py backend/app/services/soc_lab_service.py backend/app/services/phishing_lab_service.py backend/app/services/ir_lab_service.py backend/app/api/v1/router.py tests/unit/test_backup_inventory.py tests/unit/test_new_labs.py
.\.venv\Scripts\python.exe -m mypy backend/app/api/v1/endpoints/backup.py backend/app/api/v1/endpoints/soc_lab.py backend/app/api/v1/endpoints/phishing_lab.py backend/app/api/v1/endpoints/ir_lab.py backend/app/services/soc_lab_service.py backend/app/services/phishing_lab_service.py backend/app/services/ir_lab_service.py

# 4. Frontend Lint & Production Build
npm --prefix frontend run lint
npm --prefix frontend run build
```

---

## 3. Resume-Ready Project Descriptions

### SOC Analyst / Cybersecurity Analyst
> **AEGIS ONE — Multi-Tenant Defensive Cybersecurity Platform**  
> *Python, FastAPI, React, TypeScript, PostgreSQL, Redis, Docker, Suricata, SIEM, RBAC, RLS*  
> Built a multi-tenant defensive security monitoring platform featuring SIEM ingestion, Suricata EVE JSON parsing, passive NDR, endpoint File Integrity Monitoring (FIM), threat intelligence correlation, offline phishing header/attachment analysis, MITRE ATT&CK-mapped SOC lab scenarios, structured incident response with Human-in-the-Loop approvals, and an HMAC hash-chained audit ledger.

### Junior Penetration Tester (Defensive & Authorized Security Testing Focus)
> **AEGIS ONE — Application & API Security Engineering**  
> *Python, FastAPI, PostgreSQL RLS, Pytest, Playwright, SSRF/DNS Validation*  
> Engineered and tested security controls including code-defined RBAC, PostgreSQL 16 Row-Level Security verified with non-bypass roles, JWT/refresh-token rotation with replay defense and a 5-session cap, SSRF DNS-pinning and redirect validation, cross-platform path-traversal rejection in FIM, and read-only backup integrity verification with SHA-256 sidecars.

---

## 4. Honest Limitations & Infrastructure Blockers
- Live PostgreSQL 16 / Redis 7 / Suricata container execution requires **Docker Desktop** on the host.
- External engines (**Wazuh, Zeek, YARA, ClamAV, MISP, OpenCTI**) have adapter/design status only and are not live in this environment.
- Restore execution remains intentionally CLI/sidecar-only (human-approved) and is never exposed via HTTP.
