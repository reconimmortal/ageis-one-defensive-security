# AEGIS ONE — Technology Stack & Evaluation Matrix

**Document Version:** 1.0.0  
**Status:** Approved (Ref: ADR-0001)

---

## 1. Finalized Core Technology Stack

| Layer / Role | Selected Technology | Version Baseline | Rationale & Trade-offs |
| :--- | :--- | :---: | :--- |
| **Backend Core** | Python + FastAPI | 3.11+ / 3.12 | High async throughput, native Pydantic typing, rapid AI/ML ecosystem integration. |
| **Relational DB** | PostgreSQL | 16+ | ACID reliability, JSONB telemetry querying, native Row-Level Security for multi-tenancy. |
| **Event Stream / Cache** | Redis | 7+ | In-memory pub/sub, sub-millisecond stream ingestion buffer. |
| **Web Console** | React + TypeScript + Vite | 18+ / TS 5+ | Robust enterprise UI ecosystem, fast HMR build velocity, strict typing. |
| **Sensor Probes** | Python Daemon + Native Win32/eBPF | 3.11+ | Cross-platform rapid development, unified sensor protocol, native C-bindings for kernel hooks. |
| **Defensive Integrations**| Suricata, Wazuh, YARA, ClamAV | Latest Stable | Mature open-source engines with active threat signature maintenance. |
| **Containerization** | Docker & Docker Compose | Docker 24+ | Hardened multi-stage OCI images, local and production parity. |
| **Observability** | OpenTelemetry + Prometheus | OTel 1.25+ | Vendor-neutral metrics and distributed tracing. |

---

## 2. Tooling Compatibility & Host Environment

- **Host Python:** `3.14.6` detected on host.
- **Compatibility Strategy:** Host Python 3.14 is very new; some compiled security wheels may be missing. The project specifies a Python 3.11/3.12 virtual environment baseline (`.venv/`) managed through modern package specifications (`pyproject.toml`).
- **Containerization Support:** Docker Desktop is installed and operational, allowing isolated PostgreSQL and Redis container instantiation without polluting the host environment.
