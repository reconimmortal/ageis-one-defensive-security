# AEGIS ONE — Security Event & Alert Pipeline Architecture

**Document Version:** 1.0.0  
**Phase:** Phase 2 (Technical Design)  
**Status:** In Review / Design Baseline  
**Standards:** Open Cybersecurity Schema Framework (OCSF), Sigma Detection Standard, MITRE ATT&CK

---

## 1. End-to-End Event Processing Lifecycle

The AEGIS ONE event pipeline processes raw security telemetry from tens of thousands of endpoints and network sensors into prioritized, actionable security incidents through eight discrete stages:

```mermaid
graph TD
    subgraph Stage 1: Collection
        EP_Win["Windows Sensor (ETW)"]
        EP_Lnx["Linux Sensor (eBPF)"]
        Net_Suri["Suricata IDS Sensor"]
    end

    subgraph Stage 2: Ingestion & Validation
        IngestGW["Telemetry API Gateway"]
        Val_Sig["mTLS & Schema Validation"]
    end

    subgraph Stage 3 & 4: Queue & Normalization
        StreamBus[("Redis Stream Bus: aegis:stream:telemetry")]
        NormWorker["Normalization Workers (OCSF Mapping)"]
    end

    subgraph Stage 5 & 6: Correlation & Prioritization
        SigmaEng["Sigma Rule Detection Engine"]
        YARAEng["YARA Hash & Signature Matcher"]
        RiskEng["Asset Risk & Temporal Correlator"]
    end

    subgraph Stage 7 & 8: Presentation & Escalation
        WS_Push["WebSocket Real-Time Alert Stream"]
        SOC_UI["SOC Analyst Dashboard"]
        HITL_Gate{"Human-in-the-Loop Gateway"}
        Remediation["Signed Remediation Action"]
    end

    EP_Win -->|Compressed Batch| IngestGW
    EP_Lnx -->|Compressed Batch| IngestGW
    Net_Suri -->|EVE JSON| IngestGW

    IngestGW --> Val_Sig
    Val_Sig --> StreamBus
    StreamBus --> NormWorker
    NormWorker --> SigmaEng
    NormWorker --> YARAEng

    SigmaEng --> RiskEng
    YARAEng --> RiskEng

    RiskEng -->|Priority Alert (Score >= 70)| WS_Push
    RiskEng -->|High Severity Incident| HITL_Gate

    WS_Push --> SOC_UI
    HITL_Gate -->|Operator Authorization| Remediation
    Remediation -->|Ed25519 Token| EP_Win
    Remediation -->|Ed25519 Token| EP_Lnx
```

---

## 2. Detailed Pipeline Stages

1. **Stage 1 (Collection):** Host probes collect process creation, DNS lookups, file modifications, and network connections. Benign high-frequency noise is filtered at the sensor level to minimize network bandwidth.
2. **Stage 2 (Validation):** Gateway validates client certificate (mTLS), confirms agent enrollment token, and verifies JSON schema conformance. Corrupt or unauthenticated packets are dropped at the edge.
3. **Stage 3 (Queue Ingestion):** Ingested batches are appended to Redis Stream `aegis:stream:telemetry`. Stream consumer groups distribute events across worker threads with automatic consumer failover.
4. **Stage 4 (Normalization):** Events are normalized into OCSF (Open Cybersecurity Schema Framework) standard formats, guaranteeing cross-platform consistency between Windows ETW, Linux eBPF, and Suricata network flows.
5. **Stage 5 (Correlation):**
   - **Signature Matching:** Fast YARA hashing and known IOC lookup.
   - **Behavioral Correlation:** Sigma rules evaluate multi-event logic (e.g. `cmd.exe` spawning `powershell.exe` downloading a base64 payload followed by external network connection within a 60-second sliding window).
6. **Stage 6 (Prioritization & Risk Scoring):** Alerts are scored dynamically:
   $$\text{Alert Score} = \text{Severity} \times \text{Confidence} \times \text{Asset Criticality Multiplier}$$
   Assets designated as domain controllers or database clusters receive higher risk weights.
7. **Stage 7 (Presentation):** Alerts exceeding threshold ($\ge 70$) are immediately pushed to active SOC dashboards via secure WebSockets (`/api/v1/telemetry/ws`).
8. **Stage 8 (Escalation & Response):** Critical alerts generate an incident case and formulate a proposed remediation. Destructive actions strictly require Human-in-the-Loop operator sign-off before dispatch.
