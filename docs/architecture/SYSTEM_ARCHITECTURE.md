# AEGIS ONE — System Architecture Specification

**Document Version:** 1.0.0  
**Status:** Approved  
**Alignment:** ADR-0001, ADR-0002, ADR-0003

---

## 1. Architectural Philosophy & Layered Model

AEGIS ONE is organized into five decoupled layers. Downstream layers communicate with upstream layers strictly through defined API contracts and asynchronous message schemas:

```mermaid
graph TD
    subgraph Layer 1: Central Management Plane
        UI["Web Console (React/TypeScript)"]
        GW["API Gateway (FastAPI)"]
        AUTH["Auth & RBAC Service"]
        AUDIT["Tamper-Evident Audit Service"]
        ASSET["Asset Inventory Service"]
    end

    subgraph Layer 2: Security Intelligence Plane
        BUS["Redis Event Stream Bus"]
        CORR["Correlation Engine (Sigma Rules)"]
        INTEL["Threat Intel Ingestion (STIX/TAXII)"]
        AI_ENG["Explainable AI Risk Engine"]
        HITL{"Human-in-the-Loop Gateway"}
    end

    subgraph Layer 3: Defensive Security Engines
        ENG_EP["Endpoint Security Engine"]
        ENG_NET["Network Security Engine"]
        ENG_ID["Identity Security Engine"]
        ENG_APP["Application Security Engine"]
        ENG_CLOUD["Cloud Security Engine"]
        ENG_DATA["Data Security Engine"]
    end

    subgraph Layer 4: Sensor & Agent Probes
        PROBE_WIN["Windows Probe (ETW/Win32)"]
        PROBE_LNX["Linux Probe (eBPF/auditd)"]
        PROBE_MAC["macOS Probe (EndpointSecurity)"]
    end

    subgraph Layer 5: External Defensive Adapters
        ADAPT_WAZUH["Wazuh Integration Adapter"]
        ADAPT_SURICATA["Suricata EVE Adapter"]
        ADAPT_YARA["ClamAV / YARA Adapter"]
    end

    UI -->|HTTPS / WSS| GW
    GW --> AUTH
    GW --> ASSET
    GW --> AUDIT
    GW --> BUS

    BUS --> CORR
    INTEL --> CORR
    CORR --> AI_ENG
    AI_ENG --> HITL

    BUS --> ENG_EP
    BUS --> ENG_NET
    BUS --> ENG_ID
    BUS --> ENG_APP
    BUS --> ENG_CLOUD
    BUS --> ENG_DATA

    ENG_EP -->|mTLS Telemetry| PROBE_WIN
    ENG_EP -->|mTLS Telemetry| PROBE_LNX
    ENG_EP -->|mTLS Telemetry| PROBE_MAC

    ENG_EP --> ADAPT_YARA
    ENG_EP --> ADAPT_WAZUH
    ENG_NET --> ADAPT_SURICATA
```

---

## 2. Component Layer Responsibilities

### Layer 1: Central Management Plane
- **Location:** `backend/` and `frontend/`
- **Role:** Handles operator interactions, policy definition, fleet inventory, tenant isolation, and administrative controls.
- **Security Boundaries:** Exposes public/internal HTTPS endpoints guarded by OAuth2/JWT and MFA. Interacts with the relational database via SQLAlchemy with Row-Level Security.

### Layer 2: Security Intelligence Plane
- **Location:** `ai_security/` and `backend/app/services/`
- **Role:** Asynchronously consumes raw telemetry events from the Redis event stream, enriches events with threat intelligence, evaluates Sigma detection rules, and computes risk scores.
- **Safety Control:** Hosts the Human-in-the-Loop (HITL) gateway. Automated remediations cannot bypass this verification gate.

### Layer 3: Defensive Security Engines
- **Location:** `security_engines/`
- **Role:** Independent domain-specific analyzers. Each engine implements the standard `BaseEngine` interface (`initialize`, `start`, `stop`, `health_check`, `process_event`).
- **Fault Tolerance:** Each engine runs in its own process or worker container. A crash in one engine does not affect any other engine.

### Layer 4: Sensor & Agent Probes
- **Location:** `agents/`
- **Role:** Lightweight background daemons deployed to host machines. Probes collect local telemetry (process events, file modifications, network sockets) and transmit batches over mTLS.
- **Offline Resilience:** Local SQLite circular buffer stores events during network disconnection, auto-draining upon re-establishing connection.

### Layer 5: External Defensive Adapters
- **Location:** `integrations/`
- **Role:** Provides bi-directional adapters for mature open defensive security engines:
  - **Suricata Adapter:** Ingests EVE JSON network alerts and manages IDS rules.
  - **Wazuh Adapter:** Communicates with Wazuh Manager API and agents.
  - **ClamAV/YARA Adapter:** Compiles YARA rules and streams file hashes/samples for malware identification.

---

## 3. Storage Architecture

- **Relational Data Store:** PostgreSQL 16+ stores structured configurations, user accounts, RBAC roles, tenant metadata, asset inventories, and incident cases.
- **Event Bus & Stream Cache:** Redis 7+ serves as the high-throughput asynchronous ingestion buffer between Layer 1 API Gateway and Layer 2/3 processing engines.
- **Cryptographic Storage:** Master encryption keys are managed through OS Keychain/Vault, using AES-256-GCM envelope encryption for all stored credentials and database fields.
