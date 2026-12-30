# AEGIS ONE — Remaining Blockers

**Date:** 2026-12-27

1. **Network Security & NDR (`PARTIAL`):** Live Suricata 7.x telemetry is disconnected.
   - `docker info` inside the sandbox returned `permission denied` on `npipe:////./pipe/docker_engine` and `Access is denied` on `C:\Users\acer\.docker\config.json`.
   - `docker-compose.yml` does not yet define an optional `suricata` service or `eve.json` volume.
   - The authenticated API bridge (`POST /api/v1/siem/events/ingest/suricata`) **is** implemented and verified (`5 passed`).
2. **Host Disk Space:** Prior host check reported `~1.41 GB` free on `C:\`. Avoid pulling Docker images or running disk-heavy installs until temporary files/caches are reviewed and cleared on the host.
3. **Host Backend Restart & Live Browser Sign-In:** No process was listening on port `8000` inside the sandbox. Restart the backend on host PowerShell using `AEGIS_ONE_AUTHENTICATED_DASHBOARD_RECOVERY.md` so the live process loads the updated `threat_intel_service.py` and `playbook_service.py`, then sign in at `http://127.0.0.1:3000`.
4. **External Engines (`NOT CONFIGURED`):** Zeek, Wazuh, ClamAV, YARA, MISP, OpenCTI, and Antigravity are not installed/configured on this host.
