# AEGIS ONE — Final Baseline

**Timestamp (UTC):** `2026-12-27T17:17:37Z`  
**Repository:** `C:\Users\acer\OneDrive\Attachments\AGEIS_ONE`  
**Git Branch / HEAD:** `master` @ `559932e` (existing uncommitted & staged changes preserved untouched)

## Verified Baseline Summary

| Area | Status | Evidence |
|---|---|---|
| PostgreSQL 16 (`aegis_one_db`) | **VERIFIED** | Active tenant `org-00000000-0000-0000-0000-000000000001`: `endpoints=2`, `fim_events=9`, `siem_events=5`, `siem_alerts=2`, `siem_incidents=2`, `threat_intel_indicators=1`, `app_security_findings=1`, `orch_playbooks=0`. Non-superuser `aegis_admin` (`rolbypassrls=False`); `24` tenant tables with `FORCE ROW LEVEL SECURITY`. |
| Backend Port 8000 (inside sandbox) | **BLOCKED (host-side)** | No process listening on port `8000` inside sandbox; restart on host PowerShell per `AEGIS_ONE_AUTHENTICATED_DASHBOARD_RECOVERY.md`. |
| Docker Engine / Suricata | **BLOCKED (host-side)** | `permission denied` on `npipe:////./pipe/docker_engine`; no Suricata service in `docker-compose.yml`. |
| Redis | **PARTIAL** | Optional; in-memory rate-limit fallback active. |
| Gitleaks | **BLOCKED (not installed)** | `Get-Command gitleaks` exited with code `1`. |
| `.gitignore` Hygiene | **VERIFIED** | `*.db.backup`, `*.backup`, `backups/`, `test-results/`, `frontend/test-results/` verified ignored via `git check-ignore -v`. |
