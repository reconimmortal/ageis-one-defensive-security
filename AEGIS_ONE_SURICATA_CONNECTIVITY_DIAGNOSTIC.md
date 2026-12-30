# AEGIS ONE — Suricata Connectivity Diagnostic

**Date:** 2026-12-27  
**Mode:** Read-only diagnostic (no containers started/stopped/modified; no firewall, network, DB, `.env`, or Git changes)  
**Status:** **DISCONNECTED / BLOCKED** (no live Suricata telemetry source configured or running)

## 1. Connector Location & Implementation

- **Requested path:** `sensor/connectors/suricata_connector.py` — **does not exist**.
- **Actual path:** [suricata_connector.py](file:///c:/Users/acer/OneDrive/Attachments/AGEIS_ONE/backend/app/connectors/adapters/suricata_connector.py) (`58` lines).
- **Implemented class:** `SuricataEveParser(tenant_id: str)` (`SUPPORTED_VERSION = "7.x"`):
  - Parses newline-delimited Suricata EVE-JSON strings via `parse_lines(lines: Iterable[str])`.
  - Deduplicates in-memory using `"{timestamp}|{flow_id}|{event_type}"`.
  - Maps `alert.severity` via `map_suricata_severity()` (`1→HIGH`, `2→MEDIUM`, `3→LOW`, other→`INFO`).
  - Emits normalized dicts with `tenant_id`, `source_engine="suricata"`, `event_type`, `src_ip`, `dest_ip`, `proto`, `signature`, `severity`, `timestamp`.
- **Important finding:** `SuricataEveParser` is an **in-process line parser** — it does not tail a file, poll a socket, or connect to a remote Suricata daemon on its own.

## 2. Expected Input Source & Environment Variables

- **Expected input:** Suricata 7.x EVE-JSON lines (`timestamp`, `flow_id`, `event_type`, `src_ip`, `dest_ip`, `proto`, `alert.signature`, `alert.severity`).
- **Environment variables:** `suricata_connector.py` reads **no environment variables** directly.
- **Ingestion test coverage:** [test_suricata_ingest_api.py](file:///c:/Users/acer/OneDrive/Attachments/AGEIS_ONE/tests/integration/siem/test_suricata_ingest_api.py) exists for testing API ingestion.

## 3. Docker Compose & Container Findings

- **[docker-compose.yml](file:///c:/Users/acer/OneDrive/Attachments/AGEIS_ONE/docker-compose.yml)** defines only:
  - Services: `postgres` (`postgres:16-alpine`), `redis` (`redis:7-alpine`), `backend` (port `8000`), `frontend` (port `3000`).
  - Volumes: `aegis_pg_data`.
  - **No Suricata service, container, or EVE-JSON volume is defined in `docker-compose.yml`.**
- **Docker Engine status:** `docker info --format '{{.ServerVersion}}'` returned:
  - `WARNING: Error loading config file: open C:\Users\acer\.docker\config.json: Access is denied.`
  - `permission denied while trying to connect to the docker API at npipe:////./pipe/docker_engine`

## 4. Blockers

1. **No Docker Engine access / not running:** Cannot inspect or run containers from this environment.
2. **No Suricata service in Compose:** Even with Docker running, `docker-compose.yml` does not include a Suricata container or shared `eve.json` volume.
3. **No live EVE-JSON tailer/forwarder:** `SuricataEveParser` parses an iterable of JSON lines; a file tailer or HTTP forwarder sending parsed events into the authenticated NDR/SIEM ingest API is required for live telemetry.
4. **Disk space:** Prior host check reported `~1.41 GB` free on `C:\`; avoid pulling large Docker images until free space is increased.

## 5. Recommended Next Commands (User Host)

1. Verify Docker Desktop is running outside the sandbox:
   ```powershell
   docker info --format '{{.ServerVersion}}'
   docker ps -a
   ```
2. Run the existing Suricata ingest integration test (no Docker required):
   ```powershell
   .\.venv\Scripts\python.exe -m pytest tests/integration/siem/test_suricata_ingest_api.py -v
   ```
3. To enable live Suricata telemetry later (after freeing disk space): add a Suricata 7.x container/sensor writing `eve.json` to a mounted volume, and forward parsed EVE-JSON lines to the authenticated backend ingest endpoint with tenant context.
