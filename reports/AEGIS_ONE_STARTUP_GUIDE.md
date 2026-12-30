# AEGIS ONE — Startup & Operations Guide

## Daily Startup (Native PostgreSQL 16 — No Docker Required)

```powershell
# Start backend (8000) & frontend (3000) detached
.\start-aegis.ps1 -Detached

# Check health & process status
.\status-aegis.ps1

# Stop tracked backend/frontend safely (never stops PostgreSQL)
.\stop-aegis.ps1
```

## Endpoints
- **Dashboard:** `http://127.0.0.1:3000`
- **Backend Readiness:** `http://127.0.0.1:8000/healthz/readiness`
- **API Docs (Swagger):** `http://127.0.0.1:8000/docs`

## Optional Windows Login Auto-Startup (Requires Your Approval)

No scheduled task was created automatically. To enable auto-start after login, run in PowerShell:

```powershell
$action = New-ScheduledTaskAction -Execute "powershell.exe" `
  -Argument "-NoProfile -ExecutionPolicy Bypass -File `"C:\Users\acer\OneDrive\Attachments\AGEIS_ONE\start-aegis.ps1`" -Detached" `
  -WorkingDirectory "C:\Users\acer\OneDrive\Attachments\AGEIS_ONE"
$trigger = New-ScheduledTaskTrigger -AtLogOn
Register-ScheduledTask -TaskName "AEGIS_ONE_AutoStart" -Action $action -Trigger $trigger -Description "Starts AEGIS ONE after Windows login (uses native PostgreSQL 16)"
```

To disable/remove it later:
```powershell
Unregister-ScheduledTask -TaskName "AEGIS_ONE_AutoStart" -Confirm:$false
```
