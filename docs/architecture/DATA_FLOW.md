# AEGIS ONE — Telemetry & Control Data Flow Specification

**Document Version:** 1.0.0  
**Status:** Approved

---

## 1. High-Level Data Flow Topology

AEGIS ONE maintains two distinct communication pipelines:
1. **Telemetry Pipeline (Upstream):** High-volume, asynchronous telemetry events streamed from sensors to intelligence engines.
2. **Control & Remediation Pipeline (Downstream):** Low-volume, cryptographically verified, human-authorized instructions dispatched to endpoints.

```mermaid
sequenceDiagram
    autonumber
    actor Operator as SOC Analyst
    participant UI as Web Console
    participant GW as API Gateway
    participant Redis as Redis Stream Bus
    participant Corr as Correlation Engine
    participant Agent as Host Endpoint Probe

    %% Telemetry Flow
    Note over Agent: Process execution or FIM event detected
    Agent->>GW: POST /api/v1/telemetry (mTLS + Agent Token)
    GW->>GW: Verify mTLS cert & rate limit
    GW->>Redis: Publish raw telemetry event
    Redis->>Corr: Consume telemetry event
    Corr->>Corr: Match Sigma rules & calculate risk score

    %% Alert Generation
    opt Risk Score >= 75
        Corr->>GW: Create Security Alert (ATT&CK Tagged)
        GW->>UI: Push Alert Notification (WebSocket)
    end

    %% Remediation Flow (HITL)
    Note over Operator: Analyst reviews alert & explanation
    Operator->>UI: Initiate Quarantine Remediation
    UI->>GW: POST /api/v1/remediation/authorize
    GW->>GW: Verify MFA & sign Action Token (Ed25519)
    GW->>Agent: POST /api/v1/agent/commands (Signed Action Token)
    Agent->>Agent: Verify cryptographic signature & execute
    Agent->>GW: Return Remediation Execution Evidence
    GW->>UI: Update Incident Audit Record
```

---

## 2. Ingestion & Event Processing Lifecycle

1. **Collection:** Probes capture local kernel/system events, filter benign noise at source, and pack telemetry into compressed JSON/Protobuf batches.
2. **Transport:** Transmitted via TLS 1.3 with mutual certificate verification (mTLS) to `POST /api/v1/telemetry`.
3. **Gateway Ingestion:** Gateway validates payload schema, verifies agent token, and pushes raw event to Redis Stream `aegis:stream:telemetry`.
4. **Normalization & Correlation:** Correlation workers consume events, enrich them with asset and threat intelligence context, and execute Sigma detection rules.
5. **Human-in-the-Loop Remediation:** If a critical threat is confirmed, the system drafts a remediation action. An operator must review the explanation and sign the action token before any probe executes a destructive command.
