# AEGIS ONE — 5–10 Minute Live Dashboard Demo Script

## Prerequisites
```powershell
# Terminal 1 — Backend (PostgreSQL 16 aegis_one_db)
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000

# Terminal 2 — Frontend
cd frontend
npm run dev -- --host 127.0.0.1 --port 3000
```
Open: `http://127.0.0.1:3000` (API Docs: `http://127.0.0.1:8000/docs`).

## Walkthrough (7 Minutes)

1. **0:00–1:00 — Architecture & Security Posture:** Introduce AEGIS ONE (FastAPI + React/TS + PostgreSQL 16 with RLS, 50 tables, 19 migrations `0006`–`0024`).
2. **1:00–2:00 — Unauthenticated Protection:** Click a protected domain (e.g., *App & Web Security*) before signing in to show the auth gate.
3. **2:00–3:30 — Authentication & Session Lifecycle:** Sign in as your authorized operator, open *Audit Logs & IAM* to show active session tracking, refresh rotation, and session-cap enforcement.
4. **3:30–5:00 — Core Defensive Modules:** Tour *Network NDR* (passive telemetry observation boundary, filters, exports), *Orchestration / HITL* (human-approval gate before remediation), and *Cloud / App / Data Security*.
5. **5:00–6:00 — Automated Evidence:** Highlight verified results (`656 passed, 5 skipped, 0 failed`, `5/5 Playwright E2E passed`, Ruff/Mypy/Bandit `0`).
6. **6:00–7:00 — Honest Scope & Logout:** Explain that external sensor feeds (Suricata/Zeek/Wazuh/MISP/OpenCTI/Redis) are ready via adapters and pending host installation. Log out and show the session ends cleanly.
