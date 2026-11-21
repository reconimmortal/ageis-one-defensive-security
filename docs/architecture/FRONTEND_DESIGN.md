# AEGIS ONE — Frontend Architecture & Console Design

**Document Version:** 1.0.0  
**Phase:** Phase 2 (Technical Design)  
**Status:** In Review / Design Baseline  
**Target Runtime:** React 18+ / TypeScript 5+ / Vite / TailwindCSS

---

## 1. Executive Summary & Evaluation of React & TypeScript

The AEGIS ONE Web Management Console provides SOC analysts, IT administrators, and security executives with real-time operational visibility, threat triage, policy orchestration, and human-in-the-loop remediation controls.

### Evaluation of Frontend Candidates
| Criteria | React 18+ & TypeScript | Angular (v17+) | Vue 3 + TypeScript | Rationale for Selection |
| :--- | :--- | :--- | :--- | :--- |
| **Component Ecosystem**| **Vast:** Massive selection of accessible, enterprise cybersecurity dashboard widgets, graphing tools, and data grids. | Heavy: Rigid opinionated framework; slower adoption of specialized visual cyber widgets. | Moderate: Good reactivity, but smaller ecosystem of complex enterprise data tables. | React enables flexible composition of high-density telemetry dashboards (e.g. TanStack Table, Recharts, Cytoscape). |
| **Type Safety & Maintainability**| **Complete:** Strict TypeScript across DTO interfaces, query hooks, and UI props prevents runtime undefined errors. | Complete: Built-in TypeScript support. | High: TypeScript support is strong in Vue 3. | Strict TypeScript contracts mirror backend Pydantic models directly, ensuring zero schema drift. |
| **Build Velocity & HMR**| **Sub-second:** Vite-powered ESM compilation provides instant hot-module replacement. | Slower: Angular CLI compiler is resource intensive. | Sub-second: Vite native. | Vite maximizes developer productivity and generates optimized, hardened production bundles. |

---

## 2. Frontend Architecture Diagram

```mermaid
graph TD
    subgraph Browser Runtime
        subgraph Core Layer
            Router["App Router (React Router 6)"]
            AuthContext["Auth & Session Store (Zustand)"]
            QueryClient["Cache & API Client (TanStack Query)"]
            WSS["WebSocket Telemetry Stream Handler"]
        end

        subgraph View Modules [Feature-Sliced Views]
            V_Exec["Executive Posture Dashboard"]
            V_Sec["Security Threat Overview"]
            V_Asset["Asset & Device Inventory"]
            V_Endpoint["Endpoint Monitoring & FIM View"]
            V_Network["Network Traffic & IDS Alerts"]
            V_Alerts["Threat Triage & ATT&CK Matrix"]
            V_Incident["Incident Case Management"]
            V_Risk["Dynamic Risk Scorecard"]
            V_AI["AI Explainability & Prompt Guard"]
            V_Policy["Policy Distribution Console"]
            V_HITL["Human-in-the-Loop Remediation Portal"]
            V_Audit["Tamper-Evident Audit Viewer"]
            V_Health["System Health & Watchdog View"]
            V_Admin["Users, Roles & Tenant Management"]
        end

        subgraph UI Foundation
            DS["Design System (TailwindCSS / Radix UI)"]
            Grid["Virtualized High-Throughput Data Grid"]
            Charts["Telemetry Timeline & Graph Engine"]
        end
    end

    subgraph Backend Gateway
        APIGW["Central Management API (HTTPS / WSS)"]
    end

    Router --> V_Exec
    Router --> V_Sec
    Router --> V_Asset
    Router --> V_Endpoint
    Router --> V_Network
    Router --> V_Alerts
    Router --> V_Incident
    Router --> V_Risk
    Router --> V_AI
    Router --> V_Policy
    Router --> V_HITL
    Router --> V_Audit
    Router --> V_Health
    Router --> V_Admin

    V_Exec --> QueryClient
    V_Alerts --> WSS
    V_Endpoint --> WSS
    V_HITL --> QueryClient

    QueryClient -->|Authenticated REST API| APIGW
    WSS -->|Live Telemetry WebSockets| APIGW
    AuthContext --> QueryClient
```

---

## 3. Dedicated Enterprise Views & Responsibilities

1. **Executive Dashboard:** High-level posture scoring, MTTR/MTTD metrics, active critical threat count, compliance percentages (NIST CSF 2.0).
2. **Security Overview:** Real-time attack surface map, geographical telemetry events, top triggered Sigma rules, and active threat campaigns.
3. **Asset Inventory:** Searchable, virtualized inventory of all managed servers, workstations, mobile devices, and cloud containers.
4. **Endpoint Monitoring:** Detailed view of host processes, parent-child process trees, File Integrity Monitoring (FIM) diffs, and USB device logs.
5. **Network Security Monitoring:** IDS/IPS event feed, protocol anomalies, bandwidth spikes, and Suricata alert inspector.
6. **Threat Alerts & ATT&CK Matrix:** Interactive MITRE ATT&CK navigator displaying detected adversary techniques, alert prioritization, and raw payload hex/JSON viewers.
7. **Incident Management:** Case management console, evidence locker, analyst notes, containment status, and timeline reconstruction.
8. **AI Security Dashboard:** Dual-view panel:
   - *AI for Cyber:* Model explainability factors, anomaly confidence scores, false-positive feedback loops.
   - *Cyber for AI:* Prompt injection attempts, LLM token leakage blocks, model integrity verification.
9. **Human-in-the-Loop (HITL) Portal:** High-security modal portal requiring analyst biometric/TOTP confirmation to authorize destructive actions (quarantine, process termination, network isolation).
10. **System Health & Watchdogs:** Real-time heartbeat status of backend API, Redis stream queues, PostgreSQL latency, probe connection rates, and watchdog alerts.

---

## 4. Frontend Security Safeguards
- **XSS Mitigation:** Strict Content Security Policy (CSP), zero usage of `dangerouslySetInnerHTML`, all dynamic input escaped.
- **Token Security:** Access tokens stored in-memory (Zustand); refresh tokens stored in `httpOnly`, `Secure`, `SameSite=Strict` cookies to prevent token theft via script injection.
- **Session Auto-Lock:** Automatic UI lockout after 15 minutes of inactivity with blurred backdrop to prevent shoulder surfing.
