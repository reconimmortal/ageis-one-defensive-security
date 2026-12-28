# AEGIS ONE — Global Defensive Cybersecurity Platform

> **Unified Multi-Tenant Defensive Security Operations, Detection, Response & Recovery Platform**

AEGIS ONE is a defensive cybersecurity platform built with **FastAPI**, **React 18 / TypeScript / Vite**, and **PostgreSQL 16** with **Row Level Security (`FORCE ROW LEVEL SECURITY`)**. It unifies endpoint file integrity monitoring (FIM), SIEM & deterministic threat detection, passive network NDR, deception, cloud/app/data/AI/Zero-Trust posture engines, HMAC audit logging, and human-in-the-loop (HITL) playbook orchestration.

> **Strictly Defensive:** AEGIS ONE performs no autonomous destructive remediation, firewall modifications, or unauthorized scanning. All protected response actions require explicit human-in-the-loop approval.

---

## 1. Architecture Overview

```text
Windows FIM Sensor ──► FastAPI (/api/v1) ──► PostgreSQL 16 (FORCE RLS, 24 tenant tables)
Suricata EVE-JSON  ──►   (JWT + RBAC)    ──►   ├── endpoints / fim_events
                         RULE-004 Bridge ──►   ├── siem_events / siem_alerts / siem_incidents
                                               ├── orch_playbooks / orch_playbook_versions
                                               └── HMAC Append-Only Audit Ledger
                              │
                              ▼
                  React 18 + Vite Dashboard (port 3000)
```

---

## 2. Verified Module & Integration Status

- **Target 19-Module Inventory:** **18 / 19 PASS (94.7%)**, **1 / 19 PARTIAL (5.3%)** (`Network Security & NDR`)
- **All 30 Tracked Modules:** **29 / 30 PASS (96.7%)**, **1 / 30 PARTIAL (3.3%)**

| Integration / Engine | Status | Notes |
|---|---|---|
| Windows FIM Sensor (`sensor/`) | **VERIFIED** | Real sensor → FastAPI → PG16 `fim_events` → `siem_events` → `RULE-004` `siem_alerts` / `siem_incidents` |
| PostgreSQL 16 (`FORCE RLS`) | **VERIFIED** | `52` tables, `24` tenant tables with `FORCE ROW LEVEL SECURITY`, non-superuser `aegis_admin` (`rolbypassrls=False`) |
| Playbooks PG RLS & Lifecycle | **VERIFIED** | `set_rls_tenant()` across all 7 DB methods; `test_playbook_rls_pg.py` passed |
| SSRF / TLS HTTP Base | **VERIFIED** | Pinning, redirect, and TLS/proxy verification tests passed |
| Redis Rate Limiting | **PARTIAL** | Optional; in-memory rate-limit fallback active and verified |
| Suricata 7.x Connector | **DISCONNECTED** | Authenticated ingest API (`POST /api/v1/siem/events/ingest/suricata`) verified; live Suricata sensor/Docker not running |
| Zeek, Wazuh, ClamAV, YARA, MISP, OpenCTI | **NOT CONFIGURED** | External dependencies not installed/configured on host |
| Antigravity Integration | **NOT CONFIGURED** | No documented API contract or config key in repository |

---

## 3. Prerequisites

- **Python 3.12+**
- **Node.js 18+ / npm**
- **PostgreSQL 16** (database `aegis_one_db`, non-superuser role with `NOBYPASSRLS`)
- **Redis 7+** (optional; in-memory fallback enabled when omitted)

---

## 4. Quick Start

### Windows (PowerShell)

```powershell
# 1. Create virtual environment and install backend dependencies
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 2. Configure environment (copy template and populate locally — never commit .env)
Copy-Item .env.example .env

# 3. Install frontend dependencies and build
npm --prefix frontend install
npm --prefix frontend run build

# 4. Launch platform (PostgreSQL 16 must be running on port 5432)
.\start-aegis.ps1
.\status-aegis.ps1
```

Stop tracked application processes (leaves PostgreSQL/Redis untouched):
```powershell
.\stop-aegis.ps1
```

### Linux / macOS (Bash)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env   # populate required values locally

npm --prefix frontend install
npm --prefix frontend run build

uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 &
npm --prefix frontend run dev -- --host 127.0.0.1 --port 3000
```

---

## 5. Environment Variables (Names Only)

Configure in local `.env` (never commit real values):

| Variable Name | Purpose | Required |
|---|---|---|
| `POSTGRES_SERVER` | PostgreSQL host | Yes |
| `POSTGRES_PORT` | PostgreSQL port (default `5432`) | Yes |
| `POSTGRES_DB` | Database name (default `aegis_one_db`) | Yes |
| `POSTGRES_USER` | Non-superuser DB role | Yes |
| `POSTGRES_PASSWORD` | DB role password | Yes |
| `AEGIS_SECRET_KEY` | JWT signing secret | Yes |
| `AEGIS_SENSOR_TOKEN` | Bearer token for endpoint FIM sensor | Yes (for FIM) |
| `AEGIS_CORS_ORIGINS` | Allowed frontend origins (no wildcard with credentials) | Yes |
| `RATE_LIMIT_REDIS_URL` | Redis URL for distributed rate limiting | Optional |

---

## 6. Testing & Verification

```powershell
# Unit & Suricata API bridge tests (expected: 10 passed)
.\.venv\Scripts\python.exe -m pytest tests/unit/test_fim_siem_bridge.py tests/integration/siem/test_suricata_ingest_api.py -q --tb=short

# Live PostgreSQL RLS integration tests (requires running PG16)
.\.venv\Scripts\python.exe -m pytest tests/integration/test_playbook_rls_pg.py tests/integration/test_fim_siem_bridge_pg.py --noconftest -q --tb=short

# Static analysis & security checks (expected: 0 errors, 0 medium/high issues)
.\.venv\Scripts\python.exe -m ruff check backend/
.\.venv\Scripts\python.exe -m mypy backend --no-error-summary
.\.venv\Scripts\python.exe -m bandit -r backend -ll -q

# Frontend lint & production build (expected: 0 errors)
npm --prefix frontend run lint
npm --prefix frontend run build
```

---

## 7. Dashboard Screenshots

Curated dashboard captures live under `reports/screenshots/` (review before making public to ensure no personal emails, tokens, or host paths appear):

- `reports/screenshots/dashboard-home.png` — Executive Overview
- `reports/screenshots/siem-dashboard.png` — SIEM & Threat Detection
- `reports/screenshots/endpoint-fim.png` — Endpoint & FIM
- `reports/screenshots/network-ndr.png` — Network Security & NDR
- `reports/screenshots/threat-intelligence.png` — Threat Intelligence & Graph
- `reports/screenshots/orchestration-hitl.png` — Automation & HITL Playbooks
- `reports/screenshots/audit-iam.png` — Audit Ledger & IAM

---

## 8. Documentation & Reports

- [Project Status](docs/tracking/PROJECT_STATUS.md)
- [Roadmap](docs/tracking/ROADMAP.md)
- [Module Status & Criteria](docs/tracking/MODULE_STATUS.md)
- [Architecture Decisions (ADRs)](docs/tracking/ARCHITECTURE_DECISIONS.md)
- [Risk Register](docs/tracking/RISK_REGISTER.md)
- [Testing & Quality Assurance](docs/tracking/TESTING_STATUS.md)
- [Changelog](docs/tracking/CHANGELOG.md)
- [Final Module Status](AEGIS_ONE_FINAL_MODULE_STATUS.md)
- [Final Test Evidence](AEGIS_ONE_FINAL_TEST_EVIDENCE.md)
- [Remaining Blockers](AEGIS_ONE_REMAINING_BLOCKERS.md)
- [Project Completion Report](AEGIS_ONE_PROJECT_COMPLETION_REPORT.md)
