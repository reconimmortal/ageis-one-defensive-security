# AEGIS ONE — Live Application Verification

**Timestamp (UTC):** `2026-12-27T17:33:11Z`  
**Status:** **BLOCKED (host-side execution required — sandbox cannot access host PIDs/ports)**

## 1. Inspected `logs/aegis-state.json`

| Role | PID | Name | Start Time (UTC) | Restart Needed? |
|---|---|---|---|---|
| `backend` | `12196` | `python` | `2026-12-27T14:12:35.1275399Z` | **YES** (started before `threat_intel_service.py` & `playbook_service.py` fixes) |
| `frontend` | `6060` | `cmd` | `2026-12-27T10:17:37.9843583Z` | No |
| `watchdog` | `3620` | `powershell` | `2026-12-27T12:49:48.8502809Z` | No |

## 2. Port Check (Inside Sandbox)

`Get-NetTCPConnection -LocalPort 8000,3000 -State Listen` returned no listeners inside the isolated sandbox namespace.

## 3. Official Watchdog-Managed Backend-Only Restart Procedure (Run on Host PowerShell)

From inspecting [start-aegis.ps1](file:///c:/Users/acer/OneDrive/Attachments/AGEIS_ONE/start-aegis.ps1) (lines 225–245):
- Watchdog (PID `3620`) checks `Test-PortListening 8000` every **5 seconds**.
- When port `8000` stops listening, it **automatically** restarts the backend (up to `3` times, backoff `2s / 4s / 8s`), updates `logs/aegis-state.json`, and writes to `logs/watchdog.log`.
- **Do NOT** launch another Uvicorn manually (causes `WinError 10048`).
- **Do NOT** stop watchdog PID `3620`, frontend PID `6060`, PostgreSQL, or Redis.

```powershell
# 1. Verify current PIDs before stopping ONLY the backend child
Get-CimInstance Win32_Process -Filter "ProcessId = 5500 OR ProcessId = 15760" |
  Select-Object ProcessId, ParentProcessId, Name, CommandLine

# 2. Stop ONLY Uvicorn backend PID 5500 (and supervisor PID 15760 only if it does not exit)
Stop-Process -Id 5500 -Force
# Wait ~10s — Watchdog PID 3620 will automatically restart backend and update logs/aegis-state.json

# 3. Verify auto-restart in watchdog log and state file
Start-Sleep -Seconds 10
Get-Content .\logs\watchdog.log -Tail 10
Get-Content .\logs\aegis-state.json

# 4. Verify backend health and readiness
Invoke-RestMethod http://127.0.0.1:8000/api/v1/health
Invoke-RestMethod http://127.0.0.1:8000/healthz/readiness
```

## 4. Authenticated Browser Verification Checklist (Pending Host Output)

- [ ] Open `http://127.0.0.1:3000` and perform a fresh login.
- [ ] Verify `/api/v1/auth/me` returns HTTP `200` for tenant `org-00000000-0000-0000-0000-000000000001`.
- [ ] Verify persisted records appear (`endpoints=2`, `fim_events=9`, `siem_events=5`, `siem_alerts=2`, `siem_incidents=2`, `threat_intel_indicators=1`, `app_security_findings=1`, `orch_playbooks=0`).
- [ ] Test logout and fresh login.

## 5. Component Status

- **PostgreSQL 16 (`aegis_one_db`):** **PASS** (verified directly in this session).
- **Backend HTTP (`127.0.0.1:8000`):** **BLOCKED** (awaiting host restart of PID `12196`).
- **Frontend Browser (`127.0.0.1:3000`):** **BLOCKED** (awaiting host authenticated browser verification).
