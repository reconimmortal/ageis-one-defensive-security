# AEGIS ONE — Authenticated Dashboard Recovery

**Date:** 2026-12-27  
**Status:** **SAFE RESTART PROCEDURE IDENTIFIED — HOST EXECUTION REQUIRED**

## 1. Launcher & Process Ownership Inspection

- **[start-aegis.ps1](file:///c:/Users/acer/OneDrive/Attachments/AGEIS_ONE/start-aegis.ps1):** Launches native PostgreSQL 16 verification (`postgresql-x64-16`), optional Redis check, FastAPI backend (`uvicorn backend.app.main:app --host 127.0.0.1 --port 8000`), and Vite frontend (`127.0.0.1:3000`). Tracks PIDs and start times in `logs/aegis-state.json`.
- **[stop-aegis.ps1](file:///c:/Users/acer/OneDrive/Attachments/AGEIS_ONE/stop-aegis.ps1):** Stops only tracked `watchdog`, `frontend`, and `backend` processes after verifying PID + start time. Never stops PostgreSQL, Redis, or Docker containers.
- **Port 8000 check (inside sandbox):** `Get-NetTCPConnection -LocalPort 8000 -State Listen` returned **no listening process** inside the sandbox environment.

## 2. Safe Backend-Only Restart Procedure (Run on Host PowerShell)

PostgreSQL, Redis, frontend, existing sessions, and Docker volumes are preserved untouched:

```powershell
# 1. Inspect logs/aegis-state.json and port 8000 ownership on the host
Get-Content .\logs\aegis-state.json
Get-NetTCPConnection -LocalPort 8000 -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess

# 2. Stop only the tracked backend PID (verify StartTime matches logs/aegis-state.json first)
# Stop-Process -Id <BACKEND_PID> -Force

# 3. Start backend cleanly (loads updated threat_intel_service.py and playbook_service.py)
Start-Process -FilePath .\.venv\Scripts\python.exe `
  -ArgumentList "-m","uvicorn","backend.app.main:app","--host","127.0.0.1","--port","8000" `
  -WorkingDirectory (Get-Location).Path `
  -RedirectStandardOutput .\logs\backend.log `
  -RedirectStandardError .\logs\backend.err.log `
  -WindowStyle Hidden

# 4. Verify backend health
Invoke-RestMethod http://127.0.0.1:8000/api/v1/health
Invoke-RestMethod http://127.0.0.1:8000/healthz/readiness
```

## 3. Authenticated Browser Verification Checklist (Pending Host Execution)

1. Open `http://127.0.0.1:3000` in your browser and perform a **fresh login** if the in-memory JWT session is missing.
2. Confirm `GET /api/v1/auth/me` returns HTTP `200` with tenant `org-00000000-0000-0000-0000-000000000001`.
3. Confirm dashboard renders persisted telemetry matching PostgreSQL (`endpoints=2`, `fim_events=9`, `siem_events=5`, `siem_alerts=2`, `siem_incidents=2`, `threat_intel_indicators=1`, `app_security_findings=1`, `orch_playbooks=0`).

## 4. Preservation Compliance

No PostgreSQL restart/reset, fake telemetry, `.env` changes, credential changes, RBAC/RLS weakening, or Git changes were made.
