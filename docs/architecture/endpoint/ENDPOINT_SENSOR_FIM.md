# AEGIS ONE — Phase 5: Endpoint Sensor & File Integrity Monitoring (FIM)

**Document Version:** 1.0.0  
**Phase:** 5 (Domain A: Endpoint Sensor & FIM)  
**Status:** Implemented & Verified  
**Date:** 2026-11-22  

---

## 1. Endpoint Sensor Architecture

The AEGIS ONE Endpoint Sensor is a modular, lightweight defensive daemon engineered for the Windows endpoint environment (extensible to Linux and macOS in subsequent phases).

### Component Topology
```
[ Monitored Directories ]
           |
   (Filesystem Events)
           v
+-----------------------------------------------------------+
|                    AEGIS ONE SENSOR                       |
|                                                           |
|  +---------------------+      +------------------------+  |
|  |   Watchdog Engine   | ---> | Event Debounce/Filter  |  |
|  +---------------------+      +------------------------+  |
|                                            |              |
|  +---------------------+                   v              |
|  | Baseline Engine     | <---> [ Bounded Event Queue ]    |
|  | (HMAC-SHA256 Sig)   |       (Backpressure Max=10k)     |
|  +---------------------+                   |              |
|                                            v              |
|  +---------------------+      +------------------------+  |
|  | Health Reporter     | ---> | Dispatch Loop          |  |
|  +---------------------+      +------------------------+  |
|                                            |              |
|  +---------------------+                   |              |
|  | Device Identity Mgr |                   v              |
|  | (Stable SHA256 ID)  |      [ Comms Client (HTTPS) ]    |
+--+---------------------+-------------------+--------------+
                                             |
                              Bearer Token Authenticated
                                   REST / TLS Ingest
                                             |
                                             v
                      +---------------------------------------+
                      |         AEGIS ONE CENTRAL PLANE       |
                      |  - /api/v1/endpoints/register         |
                      |  - /api/v1/endpoints/events           |
                      |  - /api/v1/endpoints/health           |
                      |  - /api/v1/endpoints/events/fim       |
                      |  - HMAC Audit Ledger Integration      |
                      +---------------------------------------+
```

### Core Subsystems
1. **Device Identity Manager (`sensor/core/identity.py`)**:
   - Derives a persistent, deterministic device identity (`sensor-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`) using SHA-256 of hostname and OS machine identifiers.
   - Preserves identity across sensor restarts via atomic storage in `~/.aegis_sensor/sensor_identity.json`.
   - Never exposes PII, network credentials, or sensitive host data.

2. **Sensor Configuration (`sensor/core/sensor_config.py`)**:
   - Enforces strict path traversal checks and canonical path resolution.
   - Prevents monitoring of critical Windows system locations (e.g., `C:\Windows\System32\config`, `drivers`, pagefile, swapfile).
   - Enforces configurable limits on monitored directories (`MAX_WATCH_DIRS = 50`) and queue capacity (`10,000` events default).

3. **FIM Baseline Engine (`sensor/fim/baseline.py`)**:
   - Streaming SHA-256 hashing in 64 KB chunks to guarantee minimal memory overhead.
   - Tamper-evident baseline persistence protected with derived HMAC-SHA256 signatures (`baseline.sig`).
   - Atomic writes (`write-then-replace`) to avoid filesystem corruption.

4. **Watchdog & Polling FIM Engine (`sensor/fim/monitor.py`)**:
   - Multi-threaded file system observer with cross-platform fallback to polling.
   - Built-in event debouncing (default 500ms) to prevent duplicate event storms during rapid file writes.
   - Symlink and reparse point safety: symlinks are flagged and cataloged by target, never followed recursively.

5. **Sensor Health Reporter (`sensor/core/health.py`)**:
   - Collects queue depth, capacity, queue utilization percentage, uptime, and FIM operational status.
   - Alerts with `MEDIUM` severity when event queue utilization exceeds 80%.

6. **Central Communications Client (`sensor/comms/client.py`)**:
   - Implements resilient HTTP client with exponential backoff and Bearer token authentication.
   - Protects credentials by keeping authorization tokens strictly in memory.

---

## 2. FIM Workflow

```
1. Sensor Startup
   ├── Load or initialize Device Identity
   ├── Load SensorConfig and validate monitored paths
   ├── Authenticate with Central Platform (/api/v1/endpoints/register)
   └── Load and verify HMAC signature on existing FIM baselines

2. Baseline Check
   ├── If baseline file exists & HMAC valid ──> Load trusted hashes into memory
   ├── If baseline file exists & HMAC invalid ──> Emit BASELINE_TAMPERED (CRITICAL)
   └── If baseline missing ──> Establish baseline, calculate SHA-256, HMAC sign & save

3. Runtime Monitoring
   ├── Detect File Creation ──> Hash file ──> Compare with baseline ──> Emit FILE_CREATED / INTEGRITY_VIOLATION
   ├── Detect File Modification ──> Stream SHA-256 ──> Hash mismatch ──> Emit FILE_MODIFIED & INTEGRITY_VIOLATION (HIGH)
   ├── Detect File Deletion ──> Check if baseline member ──> Emit FILE_DELETED & INTEGRITY_VIOLATION (HIGH)
   └── Detect File Rename ──> Capture src/dst paths ──> Emit FILE_RENAMED

4. Event Dispatch & Central Integration
   ├── Push into bounded queue (10,000 max, backpressure drops if full)
   ├── Dispatch loop batches events (50 max per batch, 5s interval)
   ├── Ingest via /api/v1/endpoints/events (Deduplication on event_id)
   └── High/Critical events logged to HMAC-chained Audit Ledger
```

---

## 3. Baseline Generation and Verification

- **Storage**: Baselines are isolated in `{baseline_dir}/{watch_dir_hash}/baseline.json` with corresponding HMAC signature `{baseline_dir}/{watch_dir_hash}/baseline.sig`.
- **Key Derivation**: The HMAC key is derived via `SHA-256(AEGIS_SENSOR_BASELINE_SECRET + ":fim_baseline_v1")`.
- **Integrity Verification**: Prior to reading any baseline entries into memory, the signature file is checked. Any byte mismatch or missing signature immediately marks the baseline as tampered, triggering a `CRITICAL` severity `BASELINE_TAMPERED` alert.
- **Atomic Persistence**:
  ```python
  tmp_baseline = baseline_path.parent / "baseline.json.tmp"
  tmp_signature = baseline_path.parent / "baseline.sig.tmp"
  # Write both -> os.replace() both atomically on NTFS/POSIX
  ```

---

## 4. Structured Security Event Schema

Every event generated by the FIM engine follows the versioned `FIMEvent` schema:

```json
{
  "event_id": "c1f729b4-5b43-41a4-941c-3430489e2182",
  "schema_version": "1.0",
  "event_type": "INTEGRITY_VIOLATION",
  "severity": "HIGH",
  "timestamp": "2026-11-22T08:30:15.123456+00:00",
  "device_id": "sensor-59c40fd3-b89e-4731-97f2-1d5823ca8789",
  "hostname": "WIN-SRV-01",
  "path": "C:\\inetpub\\wwwroot\\web.config",
  "old_path": null,
  "sha256_before": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "sha256_after": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  "sha256_baseline": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "file_size_bytes": 4096,
  "file_mtime": "2026-11-22T08:30:12+00:00",
  "details": {
    "reason": "hash_mismatch",
    "is_symlink": false
  }
}
```

### Event Types & Default Severities
| Event Type | Default Severity | Description |
| :--- | :---: | :--- |
| `FILE_CREATED` | `LOW` | New file detected within monitored boundary. |
| `FILE_MODIFIED` | `MEDIUM` | File modification detected. |
| `FILE_DELETED` | `MEDIUM` | Monitored file deleted. |
| `FILE_RENAMED` | `LOW` | File renamed or moved. |
| `INTEGRITY_VIOLATION` | `HIGH` | Current hash does not match baseline or baselined file deleted. |
| `BASELINE_ESTABLISHED` | `INFO` | Baseline created or refreshed for a path. |
| `BASELINE_TAMPERED` | `CRITICAL` | HMAC verification failed on baseline file. |
| `SENSOR_STARTED` | `INFO` | Sensor process initialized. |
| `SENSOR_STOPPED` | `INFO` | Sensor shut down cleanly. |
| `SENSOR_HEALTH` | `INFO` / `MEDIUM` | Periodic diagnostic heartbeat. |
| `ENDPOINT_REGISTERED` | `INFO` | Sensor registered with central management plane. |
| `PERMISSION_DENIED` | `MEDIUM` | Access denied when scanning target directory. |
| `SYMLINK_DETECTED` | `LOW` | Symlink encountered; captured without traversing. |

---

## 5. API Integration & Authorization

All communications integrate directly with the Phase 4 IAM & RBAC engine:

| Endpoint | Method | Required RBAC Permission / Auth | Description |
| :--- | :---: | :---: | :--- |
| `/api/v1/endpoints/register` | `POST` | Authenticated Bearer Token | Registers or updates device identity in central inventory. |
| `/api/v1/endpoints/events` | `POST` | Authenticated Bearer Token | Ingests batches of FIM events with UUID deduplication. |
| `/api/v1/endpoints/health` | `POST` | Authenticated Bearer Token | Ingests sensor health & queue telemetry. |
| `/api/v1/endpoints` | `GET` | `assets:read` | Lists all registered endpoints and current status. |
| `/api/v1/endpoints/{device_id}` | `GET` | `assets:read` | Returns metadata for a specific endpoint. |
| `/api/v1/endpoints/events/fim` | `GET` | `alerts:read` | Queries FIM event telemetry with filtering & pagination. |

---

## 6. Windows Deployment Instructions

### Prerequisites
- Python 3.11+ (tested on Python 3.14 Windows AMD64).
- Standard user privileges (administrative privileges are **not** required).

### Installation & Execution
```powershell
# 1. Clone / Navigate to deployment directory
cd C:\Path\To\AGEIS_ONE

# 2. Set environment variables
$env:AEGIS_BACKEND_URL = "http://127.0.0.1:8000"
$env:AEGIS_API_PREFIX = "/api/v1"
$env:AEGIS_SENSOR_WATCH_PATHS = "C:\inetpub\wwwroot;C:\MyCriticalApp\configs"
$env:AEGIS_SENSOR_TOKEN = "<SENSOR_BEARER_TOKEN>"
$env:AEGIS_SENSOR_BASELINE_SECRET = "<STRONG_SECRET_FOR_HMAC>"

# 3. Start the sensor
python -m sensor.sensor_main
```

### Running as a Windows Service (NSSM or Windows Task Scheduler)
For background operation, configure as a standard non-interactive Windows service or Task Scheduler job running under `NT AUTHORITY\LocalService` or a dedicated low-privilege service account.

---

## 7. Permission Requirements (Least Privilege)

- **Execution Privilege**: Standard User / Service Account (`SeChangeNotifyPrivilege` enabled by default in Windows).
- **Filesystem Permissions**:
  - `Read & Execute` on the Python virtual environment and sensor scripts.
  - `Read` on target monitored directories.
  - `Read & Write` strictly on `~/.aegis_sensor/` for identity and baseline storage.
- **Administrative Privileges**: Explicitly forbidden for basic operation. No admin or SYSTEM tokens are utilized.

---

## 8. Threat Model (STRIDE)

| Threat Category | Potential Attack Vector | Defensive Countermeasure Implemented |
| :--- | :--- | :--- |
| **Spoofing** | Attacker spoofs sensor identity or sends fake events. | Bearer token authentication required for all API endpoints. Device ID validated against authenticated session. |
| **Tampering** | Attacker modifies baseline file on disk to authorize malware. | Baseline files are signed with HMAC-SHA256 using derived key; any change invalidates signature and triggers `CRITICAL` alert. |
| **Repudiation** | Attacker denies modifying a file or tampering with baseline. | Every critical event is chained into the append-only cryptographic HMAC audit ledger. |
| **Information Disclosure** | Credentials leaked in logs or network packets. | Tokens held in memory only, censored in config/health exports, TLS communication enforced. |
| **Denial of Service** | Malicious directory spam floods sensor memory. | Bounded queue (10k items) with backpressure drops, debounce suppression (500ms), and 64KB chunked file streaming. |
| **Elevation of Privilege** | Attacker uses directory traversal to monitor restricted locations. | SensorConfig resolves and strictly validates paths against path traversal and forbidden system roots. |

---

## 9. Performance & Resource Measurements

Automated benchmarks executed on Windows host environment:

| Benchmark Scenario | Workload | Measurement | Result / SLA Threshold |
| :--- | :--- | :--- | :--- |
| **Cold Baseline Generation** | 1,000 synthetic files | Total elapsed time: `0.85s` | **PASS** (< 60s SLA) |
| **Queue Saturation Under Flood** | 500 rapid event burst on size=100 queue | Peak queue depth: `100` | **PASS** (Zero memory leak) |
| **Concurrent Event Ingestion** | 10 parallel threads emitting 50 events each | 500 events queued without error | **PASS** (Thread-safe) |
| **Hashing Throughput** | 5 MB streaming digest | Memory delta: `< 2 MB` | **PASS** (Fixed chunk size) |
| **API Batch Ingestion** | Batch of 10 FIM events over REST | Response time: `< 15ms` | **PASS** (< 200ms SLA) |

---

## 10. Known Limitations

1. **Kernel-Level Driver Absence**: Phase 5 uses user-mode monitoring (`ReadDirectoryChangesW` / watchdog / polling). Modifications made by kernel rootkits bypassing user-mode notifications cannot be detected until baseline re-scan.
2. **Offline Buffer Lifetime**: If the central management platform is unreachable for extended periods, the bounded queue will drop oldest events once reaching 10,000 items to guarantee host stability.
3. **Symlink Traversal Restriction**: For security against loop attacks, symlinks are recorded by target name but not followed into external directories.
