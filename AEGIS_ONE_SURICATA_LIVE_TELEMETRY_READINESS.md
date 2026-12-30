# AEGIS ONE — Suricata Live Telemetry Readiness

**Date:** 2026-12-27  
**Status:** **READY FOR HOST APPROVAL — LIVE TELEMETRY NOT YET ACTIVE**

## 1. Phase 1 — Docker Access Diagnosis

Observed error inside the sandboxed PowerShell session:
```text
WARNING: Error loading config file: open C:\Users\acer\.docker\config.json: Access is denied.
permission denied while trying to connect to the docker API at npipe:////./pipe/docker_engine
```

- **Root cause:** Access to both `C:\Users\acer\.docker\config.json` and the Windows Docker named pipe `npipe:////./pipe/docker_engine` is denied from the restricted execution sandbox (and/or Docker Desktop Engine is stopped on the host).
- **No host changes made:** Did not restart services, alter permissions, or modify Docker configuration.

### Host-side check commands (run outside sandbox)
```powershell
docker info --format '{{.ServerVersion}}'
docker context ls
docker ps -a
```

## 2. Phase 2 — Proposed Optional Compose Profile

Do **not** modify existing `postgres`, `redis`, `backend`, `frontend`, or `aegis_pg_data` definitions in [docker-compose.yml](file:///c:/Users/acer/OneDrive/Attachments/AGEIS_ONE/docker-compose.yml).

Proposed opt-in addition (requires user approval and sufficient free disk space before pulling images):

```yaml
  suricata:
    image: jasonish/suricata:7.0
    profiles: ["suricata"]
    restart: unless-stopped
    volumes:
      - aegis_suricata_logs:/var/log/suricata
    # Mount an explicit lab PCAP or authorized sensor config read-only.
```

Add under top-level `volumes:`:
```yaml
  aegis_suricata_logs:
```

## 3. Phase 3 — Real Telemetry Test Plan

1. **Completed:** Existing API bridge verified via `pytest tests/integration/siem/test_suricata_ingest_api.py -v` (**5 passed, 0 failed, 0 skipped in 0.77s**).
2. **Pending (requires host approval + Docker + disk space):**
   - Generate `eve.json` from an isolated, authorized lab PCAP or test interface using Suricata 7.x.
   - Forward up to `500` newline-delimited EVE-JSON lines per batch to `POST /api/v1/siem/events/ingest/suricata` with a scoped Bearer JWT.
   - Verify rows persist in PostgreSQL `siem_events` for the authenticated tenant only.
   - Verify the event is visible via `GET /api/v1/siem/events` and the SOC dashboard.
   - Re-send the same batch and confirm `accepted == 0` (deduplication) and `0` rows for a second tenant (RLS isolation).

## 4. Security Risks & Rollback

- **Disk space risk:** Prior host check reported `~1.41 GB` free on `C:\`; pulling a Suricata image may exhaust disk space.
- **No privileged auto-capture:** Use offline PCAP replay in lab mode instead of promiscuous host interface capture unless explicitly authorized.
- **Rollback:** Stop/remove only the optional `suricata` profile container (`docker compose --profile suricata down`); do **not** remove `aegis_pg_data`.

## 5. Preservation Compliance

- No secrets or tokens exposed.
- No `.env`, production DB, backup, Git state, firewall rule, or network interface modified.
- Stopped prior to any host-level change requiring approval.
