# AEGIS ONE — Resume-Ready Bullets (Evidence-Backed)

## For SOC Analyst Applications
- Built **AEGIS ONE**, a full-stack defensive cybersecurity platform (FastAPI, React/TypeScript, PostgreSQL 16) covering SIEM, Network NDR, Threat Intelligence, Endpoint/FIM, Audit Governance, Orchestration/HITL approvals, and 3 investigation labs (`soc_lab`, `phishing_lab`, `ir_lab`).
- Implemented idempotent multi-dialect schema migrations (`0006`–`0024`, 50 tables) with SHA-256 tamper detection and PostgreSQL Row-Level Security (`FORCE ROW LEVEL SECURITY`).
- Validated platform reliability with **656 automated unit/integration tests passing** (0 failed) and **5/5 Playwright Chromium E2E tests passing**.

## For Penetration Tester / AppSec Engineer Applications
- Engineered least-privilege database access (`aegis_admin`: `NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, `NOBYPASSRLS`) with `scram-sha-256` authentication and rotating HttpOnly refresh cookies with CSRF protection.
- Implemented fail-closed test database isolation guards blocking accidental test writes to protected databases (`aegis_one_db`, `aegis_one_dev.db`).
- Maintained clean static and security quality gates: **Bandit** (`0` medium/high findings), **Mypy** (`0` errors), **Ruff** (`0` findings), and **ESLint** (`--max-warnings 0`).
