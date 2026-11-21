# AEGIS ONE — Reliability, Fault Tolerance & Recovery Architecture

**Document Version:** 1.0.0  
**Phase:** Phase 2 (Technical Design)  
**Status:** In Review / Design Baseline  
**Alignment:** Section 11.1 (Reliability Engineering) & ISO/IEC 25010

---

## 1. Reliability Objectives & Budgets

| Objective | Target SLA / Metric | Verification Method |
| :--- | :--- | :--- |
| **System Availability** | $99.9\%$ uptime for Central Management Plane | Synthetic health probes every 5s |
| **Recovery Time Objective (RTO)**| $< 30\text{ seconds}$ for full service failover | Automated standby promotion via Patroni/PgBouncer |
| **Recovery Point Objective (RPO)**| $< 5\text{ seconds}$ data loss tolerance | Continuous PostgreSQL WAL streaming replication |
| **Watchdog Heartbeat** | 5-second interval; 3 consecutive misses triggers restart | Autonomous background watchdog daemon |
| **Circuit Breaker Trip Threshold**| 5 consecutive failures or $> 50\%$ error rate in 10s | Circuit breaker middleware for external adapters |

---

## 2. Failure Recovery & Health Architecture Flow

```mermaid
graph TD
    subgraph Health Monitoring & Watchdogs
        Watchdog["Autonomous Watchdog Process"]
        Probe_Health["GET /healthz/liveness"]
        Probe_Ready["GET /healthz/readiness"]
    end

    subgraph Service Layer (FastAPI Workers)
        Worker1["API Gateway Worker 1 (Healthy)"]
        Worker2["API Gateway Worker 2 (Degraded/Stalled)"]
        CB["Circuit Breaker (External Adapters)"]
    end

    subgraph Data Layer
        PrimaryDB[("PostgreSQL Primary (Active)")]
        StandbyDB[("PostgreSQL Standby (Hot Replica)")]
        WAL_Arch["WAL Streaming Replication"]
    end

    Watchdog -->|Every 5s| Probe_Health
    Watchdog -->|Every 5s| Probe_Ready

    Probe_Health --> Worker1
    Probe_Health --> Worker2

    Worker1 --> PrimaryDB
    PrimaryDB -->|Continuous Stream| WAL_Arch
    WAL_Arch --> StandbyDB

    Worker1 --> CB
    CB -->|State: Closed (Normal)| ExtService["External Service (e.g. MISP Intel)"]

    alt Worker 2 Misses 3 Heartbeats
        Watchdog -->|SIGTERM -> SIGKILL| Worker2
        Watchdog -->|Spawn Replacement Worker| NewWorker["API Gateway Worker 2 (Restarted)"]
    end

    alt External Service Latency / 500s
        CB -->|Trip to Open State| Fallback["Degraded Mode: Return Cached Intel"]
    end

    alt Primary DB Fails
        StandbyDB -->|Promote to Primary (< 30s)| StandbyDB
        Worker1 -->|Reconnect Pool| StandbyDB
    end
```

---

## 3. Core Reliability Mechanisms

1. **Fault Isolation Across Engines:**
   - Security engines run in decoupled OS processes or independent worker containers.
   - A memory exhaustion or segmentation fault in the Suricata adapter or YARA compiler **cannot** crash the Central API Gateway or terminate the database connection pool.
2. **Watchdog Daemon:**
   - A standalone watchdog process monitors PID liveness and queries `http://127.0.0.1:8000/healthz/liveness` every 5 seconds.
   - If a worker becomes unresponsive (e.g. event loop blocked for $> 15\text{s}$), the watchdog captures a stack trace, terminates the frozen worker, and spawns a fresh replacement process.
3. **Graceful Degradation & Backpressure:**
   - If the Redis Stream backlog exceeds 100,000 unread events, the API Gateway enters *Degraded Mode*.
   - Low-priority informational heartbeats and benign file access events are sampled or dropped, while high-priority process execution alerts and network intrusion events are preserved with guaranteed delivery.
4. **Circuit Breakers for External Integrations:**
   - External network adapters (MISP, OpenCTI, VirusTotal API) are wrapped in 3-state circuit breakers (`Closed`, `Open`, `Half-Open`).
   - If an external API begins timing out or returning 5xx responses, the circuit trips to `Open`, immediately serving cached intelligence or skipping non-essential enrichment without blocking incoming telemetry streams.
5. **Safe Rollback & Zero-Downtime Deployments:**
   - Database migrations use Alembic with backward-compatible additive columns only.
   - Blue/Green or rolling container deployments guarantee that new versions are healthy before routing live traffic.
