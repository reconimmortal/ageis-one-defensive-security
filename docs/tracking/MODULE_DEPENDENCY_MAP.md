# AEGIS ONE — Module Dependency Map

This map defines component relationships, dependency flow, and boundary rules to guarantee decoupling, fault isolation, and maintainability across the 5 architectural layers.

---

## 1. Architectural Layer Hierarchy

```mermaid
graph TD
    subgraph Layer 1: Central Management
        DASH[Web Management Console] --> GW[Central API Gateway]
        GW --> AUTH[Auth & RBAC Service]
        GW --> ASSET[Asset Inventory]
        GW --> AUDIT[Tamper-Evident Audit Log]
    end

    subgraph Layer 2: Security Intelligence
        INTEL[Threat Intelligence Hub] --> CORR[Event Correlation & Risk Engine]
        CORR --> AI[Explainable AI Engine]
        AI --> HITL{Human Approval Gate}
    end

    subgraph Layer 3: Security Engines
        ENG_EP[Endpoint Security Engine]
        ENG_NET[Network Security Engine]
        ENG_ID[Identity Security Engine]
        ENG_APP[Application & Web Engine]
        ENG_CLOUD[Cloud Security Engine]
        ENG_DATA[Data Security Engine]
    end

    subgraph Layer 4: Sensor & Agent Probes
        PROBE_WIN[Windows Sensor Probe]
        PROBE_LNX[Linux Sensor Probe]
        PROBE_MAC[macOS Sensor Probe]
        PROBE_CLOUD[Cloud Workload Probe]
    end

    subgraph Layer 5: External Defensive Integrations
        INT_WAZUH[Wazuh Adapter]
        INT_SURICATA[Suricata Adapter]
        INT_CLAM[ClamAV / YARA Adapter]
    end

    GW --> CORR
    CORR --> ENG_EP
    CORR --> ENG_NET
    CORR --> ENG_ID
    CORR --> ENG_APP
    CORR --> ENG_CLOUD
    CORR --> ENG_DATA

    ENG_EP --> PROBE_WIN
    ENG_EP --> PROBE_LNX
    ENG_EP --> PROBE_MAC
    ENG_CLOUD --> PROBE_CLOUD

    ENG_EP --> INT_CLAM
    ENG_EP --> INT_WAZUH
    ENG_NET --> INT_SURICATA
```

---

## 2. Dependency Rules & Isolation Constraints

1. **Downstream Never Imports Upstream:**
   - Probes and Sensor agents have **zero** dependency on Central Management internal logic.
   - Probes communicate strictly via serialized, versioned schemas (Protobuf/JSON) over secure mTLS.
2. **No Direct Database Access from Engines or Probes:**
   - Only the Central Management Layer data services hold direct database connections.
   - All other services interact through authenticated, rate-limited APIs.
3. **Pluggable Security Engines:**
   - Every Security Engine (Endpoint, Network, Identity, etc.) must implement a common lifecycle interface (`initialize`, `start`, `stop`, `health_check`, `process_event`).
   - Failure or crash in one engine must **never** degrade or crash another (fault isolation).
4. **Air-Gapped / Degraded Mode Capability:**
   - Probes must be capable of localized caching and buffering if connectivity to the Central API Gateway is temporarily severed.
