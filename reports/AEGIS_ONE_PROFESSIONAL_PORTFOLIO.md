# AEGIS ONE — Professional Cybersecurity Portfolio

**Status:** **Controlled Demonstration Ready (~96%)** | Production Readiness: **Not Verified**  
**Stack:** Python 3.12 · FastAPI · SQLAlchemy Async · PostgreSQL 16 (with SQLite dev/test portability) · React 18 · TypeScript · Vite · Tailwind CSS · Playwright

## 1. Purpose & Architecture

**AEGIS ONE** is a modular, multi-tenant defensive cybersecurity platform designed for SOC operations, detection engineering, security posture assessment, and Human-in-the-Loop (HITL) response governance.

- **Backend:** FastAPI REST API (`/api/v1`) with strict RBAC, bcrypt password hashing, JWT access tokens, HttpOnly rotating refresh cookies, CSRF protection, and fail-closed database test isolation.
- **Database:** PostgreSQL 16.16 (`aegis_one_db`, 50 tables, `scram-sha-256`, least-privilege `aegis_admin`: `NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, `NOBYPASSRLS`) with 19 versioned multi-dialect migrations (`0006`–`0024`), SHA-256 ledger tamper detection, and PostgreSQL Row-Level Security (`0023`).
- **Frontend:** React 18 + TypeScript + Vite console with role-aware navigation across 16 core defensive domains and 3 hands-on labs.

## 2. Verified Test Evidence

- **Pytest (Unit + Integration):** **656 passed, 5 skipped, 0 failed** (exit `0`)
- **Playwright E2E (`chromium-1255`, `--workers=1`):** **5 passed, 0 failed, 0 skipped** (exit `0`, `27.1s`)
- **Static & Security Gates:** Ruff `0` findings · Mypy `0` errors · Bandit `0` medium/high issues · Frontend ESLint (`--max-warnings 0`), `tsc`, and `vite build` passed (exit `0`)
- **Live PostgreSQL 16 Auth Lifecycle:** Login → `/api/v1/auth/me` → Refresh rotation (`rotated=True`) → Logout → Post-logout HTTP `401` (**VERIFIED**)

## 3. Module Summary (12/19 Verified · 7/19 Implemented)

- **VERIFIED (12):** IAM/Auth & Sessions, Admin/Audit & Governance, Network NDR, Orchestration/HITL, Application Security, Data Security, Cloud Security, AI Security, Zero Trust, Email Security, Mobile Security, IoT Security.
- **IMPLEMENTED — Live External Integrations Pending (7):** SIEM & Alert Management, Threat Intelligence, Endpoint Security/FIM, API Security, Advanced SOC Home Lab, Phishing Investigation Lab, Incident Response Lab.

## 4. Known Limitations & Security Boundaries

- External engines (`Docker`, `Redis`, `Suricata`, `Zeek`, `Wazuh`, `MISP`, `OpenCTI`, `ClamAV`, `YARA`) are **not installed** in the local demo environment.
- No autonomous destructive remediation: HITL approval remains mandatory.
- Deception components enforce egress restrictions; no autonomous firewall/routing changes.
