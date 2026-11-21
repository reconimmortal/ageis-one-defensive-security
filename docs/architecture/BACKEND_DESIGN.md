# AEGIS ONE — Backend Architecture & Service Design

**Document Version:** 1.0.0  
**Phase:** Phase 2 (Technical Design)  
**Status:** In Review / Design Baseline  
**Target Runtime:** Python 3.12+ / FastAPI / AsyncIO

---

## 1. Executive Summary & Evaluation of Python & FastAPI

AEGIS ONE utilizes a modular asynchronous backend architecture built on **Python 3.12+** and the **FastAPI** web framework.

### Evaluation of Backend Candidates
| Criteria | Python 3.12 + FastAPI | Go (Golang) | Node.js (NestJS) | Rationale for Selection |
| :--- | :--- | :--- | :--- | :--- |
| **Development Velocity** | **Very High:** Native type annotations, Pydantic data validation, automated OpenAPI docs. | Moderate: Verbose error handling and boilerplate. | High: TypeScript parity with frontend. | FastAPI allows rapid modeling of complex cybersecurity schemas without runtime overhead. |
| **Async I/O Throughput**| **High:** Built on Starlette and `uvloop`, handling 20,000+ req/sec on modern hardware. | Very High: Goroutines offer superior raw concurrency. | High: Event loop model with good async performance. | FastAPI handles high concurrent telemetry ingestion when backed by Redis streams. |
| **AI/ML & Cyber Ecosystem**| **Unrivaled:** Direct native access to PyTorch, ONNX, Scikit-learn, YARA, Sigma, and STIX/TAXII. | Weak: Limited native machine learning and threat modeling libraries. | Weak: ML bindings are wrappers around C++ or Python backends. | Direct integration with AI and security libraries eliminates complex cross-language IPC. |
| **Concurrency Management**| Multi-worker process model (`uvicorn` with `gunicorn`) mitigates GIL constraints. | Native multi-threaded goroutines. | Single-threaded event loop per worker. | Process-per-core architecture allows scaling across all host CPUs. |

---

## 2. Backend Architecture Diagram

```mermaid
graph TD
    subgraph Client Layer
        WebUI["Web Management Console"]
        Probes["Sensor Probes (Agents)"]
        ExtAPI["External SOC / SIEM Consumers"]
    end

    subgraph Central API Gateway [FastAPI Management Plane]
        GW["API Gateway & Reverse Proxy"]
        MW_RateLimit["Rate Limiter Middleware (Redis)"]
        MW_Auth["Authentication & mTLS Validator"]
        MW_Audit["Tamper-Evident Audit Middleware"]
        MW_CORS["Security Headers & CORS Enforcer"]
    end

    subgraph Core Services [Modular Service Layer]
        AuthSvc["Auth & Session Service"]
        RBACSvc["RBAC & Permission Service"]
        AssetSvc["Asset Management Service"]
        EventSvc["Security Event Ingestion Service"]
        AlertSvc["Alert & Correlation Service"]
        PolicySvc["Policy Management Service"]
        AuditSvc["Audit Logging Service"]
        ReportSvc["Reporting & Export Service"]
        RemedSvc["Human-in-the-Loop Remediation Service"]
    end

    subgraph Data & Message Plane
        RedisStream[("Redis 7+ Stream Bus")]
        PostgresDB[("PostgreSQL 16+ (RLS Active)")]
        SecretVault["OS Keychain / Vault (Envelope Encryption)"]
    end

    WebUI -->|HTTPS / WSS| GW
    Probes -->|mTLS HTTPS| GW
    ExtAPI -->|HTTPS (OAuth2)| GW

    GW --> MW_CORS
    MW_CORS --> MW_RateLimit
    MW_RateLimit --> MW_Auth
    MW_Auth --> MW_Audit

    MW_Audit --> AuthSvc
    MW_Audit --> RBACSvc
    MW_Audit --> AssetSvc
    MW_Audit --> EventSvc
    MW_Audit --> AlertSvc
    MW_Audit --> PolicySvc
    MW_Audit --> AuditSvc
    MW_Audit --> ReportSvc
    MW_Audit --> RemedSvc

    EventSvc -->|Publish Telemetry| RedisStream
    AlertSvc -->|Consume Events| RedisStream

    AuthSvc --> PostgresDB
    RBACSvc --> PostgresDB
    AssetSvc --> PostgresDB
    AlertSvc --> PostgresDB
    PolicySvc --> PostgresDB
    AuditSvc --> PostgresDB
    ReportSvc --> PostgresDB
    RemedSvc --> PostgresDB

    AuthSvc --> SecretVault
    RemedSvc --> SecretVault
```

---

## 3. Service Responsibilities & Boundaries

To preserve modularity, each core backend service possesses strict boundaries:

1. **Authentication Service (`AuthService`):**
   - Responsibilities: User login, password hashing (Argon2id), MFA token verification (TOTP), session issuance, and refresh token rotation.
   - Boundaries: Manages `User`, `UserMFA`, and `UserSession` models. Does not evaluate domain permissions.
2. **Authorization Service (`RBACService`):**
   - Responsibilities: Enforces Role-Based and Attribute-Based Access Control (RBAC/ABAC) via FastAPI dependency injection.
   - Roles: `SuperAdmin`, `SecurityAnalyst`, `IncidentResponder`, `ComplianceAuditor`, `ReadOnlyViewer`.
3. **Asset Management Service (`AssetService`):**
   - Responsibilities: Device registration, hardware profiling, OS fingerprinting, agent heartbeats, IP/MAC binding, and asset tagging.
   - Boundaries: Maintains the canonical state of all fleet devices.
4. **Security Event Ingestion Service (`EventService`):**
   - Responsibilities: Validates incoming telemetry payloads from sensor probes, enforces rate limits, normalizes events to ECS/OCSF format, and publishes raw batches to Redis Streams.
   - Performance Rule: Minimal processing in the request path; delegates correlation to background workers.
5. **Alert & Correlation Service (`AlertService`):**
   - Responsibilities: Evaluates detection rules (Sigma, YARA) against buffered events, correlates multi-event attack chains, assigns MITRE ATT&CK tags, and generates prioritized alerts.
6. **Policy Management Service (`PolicyService`):**
   - Responsibilities: Authors, versions, and distributes configuration policies (FIM paths, process allowlists, firewall baselines) to endpoint probes.
7. **Audit Logging Service (`AuditService`):**
   - Responsibilities: Records append-only, tamper-evident audit logs for all administrative mutations, user logons, and remediation commands. Computes running SHA-256 HMAC chains.
8. **Human-in-the-Loop Remediation Service (`RemediationService`):**
   - Responsibilities: Generates remediation approval tickets for destructive actions. Validates operator MFA, cryptographically signs Ed25519 action tokens, and dispatches instructions to probes.
9. **Reporting Service (`ReportService`):**
   - Responsibilities: Generates compliance audit summaries (NIST CSF, ISO 27001), threat landscape reports, and executive posture scorecards in PDF/JSON formats.
