# AEGIS ONE — REST & WebSocket API Specification

**Document Version:** 1.0.0  
**Phase:** Phase 2 (Technical Design)  
**Status:** In Review / Design Baseline  
**Standards:** OpenAPI 3.1, RFC 7807 (Problem Details), JSON:API

---

## 1. API Architecture Principles

1. **Explicit Versioning:** All endpoints are strictly prefixed with `/api/v1/`. Breaking schema changes require version increment (`/api/v2/`).
2. **Standardized Responses:** Successful responses return structured JSON with metadata. Error responses strictly adhere to **RFC 7807 Problem Details**.
3. **Defense in Depth:** All endpoints enforce token authentication, RBAC authorization, and input sanitization via Pydantic v2 schemas.
4. **Rate Limiting:** Global and per-route rate limiting enforced via Redis token bucket.
5. **No Secrets in Output:** Automatic filtering redacts credentials, private keys, and session secrets from all responses.

---

## 2. API Communication Flow

```mermaid
sequenceDiagram
    autonumber
    actor Client as Web Console / Probe
    participant GW as API Gateway (FastAPI)
    participant Limiter as Redis Rate Limiter
    participant Auth as Auth & RBAC Middleware
    participant Svc as Core Service
    participant Audit as Audit Logger
    participant DB as PostgreSQL (RLS)

    Client->>GW: HTTP Request (Method + /api/v1/resource + Bearer Token)
    GW->>Limiter: Check Token Bucket (IP / Client ID)
    alt Rate Limit Exceeded
        Limiter-->>Client: 429 Too Many Requests (RFC 7807 Problem Details)
    else Under Limit
        Limiter->>Auth: Validate JWT / mTLS Cert & Extract Tenant ID
        alt Invalid Token / Insufficient Role
            Auth-->>Client: 401 Unauthorized / 403 Forbidden
        else Authorized
            Auth->>DB: Set Local Tenant ID (`app.current_tenant_id`)
            Auth->>Svc: Invoke Service Method with Validated DTO
            Svc->>DB: Execute Parameterized Query
            DB-->>Svc: Return Records
            Svc->>Audit: Async Log Mutation Event (HMAC Chained)
            Svc-->>GW: Return Response DTO
            GW-->>Client: 200 OK / 201 Created (JSON Response)
        end
    end
```

---

## 3. Canonical API Route Inventory (Specifications)

### 3.1 Authentication & Session Routes (`/api/v1/auth`)
| Method | Endpoint | Description | Required RBAC Role | Error Codes |
| :--- | :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/auth/login` | Authenticate with email/password; returns session token or requires MFA. | Public | `400`, `401`, `429` |
| `POST` | `/api/v1/auth/mfa/verify` | Verify 6-digit TOTP token; issues final JWT access token. | Pre-Auth Token | `400`, `401` |
| `POST` | `/api/v1/auth/refresh` | Rotate and issue new access token using valid `httpOnly` refresh cookie. | Valid Refresh | `401` |
| `POST` | `/api/v1/auth/logout` | Revoke active session tokens and blacklist in Redis. | Any Authenticated | `401` |

### 3.2 Asset & Fleet Management (`/api/v1/assets`)
| Method | Endpoint | Description | Required RBAC Role | Error Codes |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/assets` | Paginated list of registered enterprise assets with posture filters. | `ReadOnlyViewer`+ | `401`, `403` |
| `GET` | `/api/v1/assets/{id}` | Detailed asset profile, hardware specs, network sockets, active alerts. | `ReadOnlyViewer`+ | `401`, `403`, `404` |
| `POST` | `/api/v1/assets/register` | Endpoint agent registration route; validates enrollment token and sets mTLS identity. | `AgentEnrollment` | `400`, `401` |
| `DELETE`| `/api/v1/assets/{id}` | De-enroll asset and revoke probe certificate. | `SuperAdmin` | `401`, `403`, `404` |

### 3.3 Security Event Telemetry Ingestion (`/api/v1/telemetry`)
| Method | Endpoint | Description | Required RBAC Role | Error Codes |
| :--- | :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/telemetry` | Ingest compressed batch of normalized endpoint/network telemetry events. | `EnrolledProbe` (mTLS) | `400`, `401`, `429` |
| `GET` | `/api/v1/telemetry/ws` | WebSocket stream pushing real-time normalized events to SOC console. | `SecurityAnalyst`+ | `401`, `403` |

### 3.4 Alerts & Incident Management (`/api/v1/alerts` & `/api/v1/incidents`)
| Method | Endpoint | Description | Required RBAC Role | Error Codes |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/alerts` | Filtered list of prioritized threat alerts with ATT&CK mappings. | `SecurityAnalyst`+ | `401`, `403` |
| `POST` | `/api/v1/incidents` | Create an incident case grouping correlated alerts. | `IncidentResponder`+ | `400`, `401`, `403` |
| `PATCH`| `/api/v1/incidents/{id}` | Update incident containment status, severity, or assignee. | `IncidentResponder`+ | `400`, `401`, `404` |

### 3.5 Human-in-the-Loop Remediation (`/api/v1/remediation`)
| Method | Endpoint | Description | Required RBAC Role | Error Codes |
| :--- | :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/remediation/request` | Submit an automated remediation recommendation for analyst review. | `InternalEngine` | `400` |
| `POST` | `/api/v1/remediation/authorize` | Human analyst approves action with TOTP verification; issues Ed25519 signed Action Token. | `IncidentResponder`+ | `400`, `401`, `403` |
| `GET` | `/api/v1/remediation/history` | Audit log of all authorized and rejected remediations. | `ComplianceAuditor`+ | `401`, `403` |

---

## 4. Standardized Error Response Format (RFC 7807)

All non-2xx responses adhere to the standard:
```json
{
  "type": "https://aegis-one.local/errors/unauthorized-action",
  "title": "Remediation Action Requires Multi-Factor Confirmation",
  "status": 403,
  "detail": "Action 'quarantine_host' on asset 'ep-win-042' requires verified operator MFA credentials.",
  "instance": "/api/v1/remediation/authorize",
  "timestamp": "2026-11-21T17:55:00Z",
  "error_code": "SEC_MFA_REQUIRED"
}
```
