# AEGIS ONE — Identity & Access Management (IAM) Design

**Document Version:** 1.0.0  
**Phase:** Phase 2 (Technical Design)  
**Status:** In Review / Design Baseline  
**Standards:** NIST SP 800-63B, OWASP ASVS v4.0.3, RFC 6238 (TOTP)

---

## 1. IAM Architecture & Threat Countermeasures

Identity and Access Management (IAM) is the primary defensive perimeter for the Central Management Plane. AEGIS ONE enforces zero-trust identity verification across users, administrators, and sensor probes:

1. **Password Hashing:** Passwords are never stored in plaintext. They are hashed using **Argon2id** with memory cost $m=65536\text{ KB}$, time cost $t=3$ iterations, and parallelism $p=4$ threads.
2. **Breached Password Checking:** Passwords are checked against k-anonymity SHA-1 hash prefixes of known breached passwords during registration and reset.
3. **Multi-Factor Authentication (MFA):** Mandatory for all non-read-only accounts. Supports RFC 6238 Time-based One-Time Passwords (TOTP) and WebAuthn / FIDO2 security keys.
4. **Short-Lived Access Tokens:** JSON Web Tokens (JWT) signed with Ed25519 with a strict 15–30 minute lifespan.
5. **Rotating Refresh Tokens:** Refresh tokens stored in encrypted `httpOnly`, `Secure`, `SameSite=Strict` cookies. Refresh tokens rotate on every use; reuse triggers immediate family revocation.
6. **Account Lockout & Brute-Force Protection:** 5 consecutive failed login attempts trigger an exponential backoff lockout (starting at 15 minutes), with email alerting and IP rate limiting.

---

## 2. Authentication & MFA Verification Flow

```mermaid
sequenceDiagram
    autonumber
    actor User as SOC Analyst
    participant UI as Web Management Console
    participant GW as API Gateway
    participant Auth as AuthService
    participant Redis as Redis Session Cache
    participant DB as PostgreSQL

    User->>UI: Enter Email & Password
    UI->>GW: POST /api/v1/auth/login (email, password)
    GW->>Auth: Validate Credentials
    Auth->>DB: Query User Record by Email
    DB-->>Auth: Return Password Hash & Salt
    Auth->>Auth: Verify Argon2id Hash
    alt Password Invalid
        Auth->>DB: Increment failed_logins count
        Auth-->>UI: 401 Unauthorized (Invalid Credentials)
    else Password Valid
        Auth->>Auth: Reset failed_logins count
        alt MFA Enabled
            Auth->>Redis: Store Temporary Pre-Auth Session (5 min TTL)
            Auth-->>UI: 200 OK (Requires MFA, returns pre_auth_token)
            User->>UI: Enter 6-digit TOTP Code
            UI->>GW: POST /api/v1/auth/mfa/verify (pre_auth_token, totp_code)
            GW->>Auth: Verify TOTP against User MFA Secret
            Auth->>Auth: Validate RFC 6238 TOTP
        end
        Auth->>Auth: Issue Ed25519 JWT Access Token (15 min)
        Auth->>Redis: Store Rotating Refresh Token (7 days)
        Auth-->>UI: 200 OK (Set-Cookie: refresh_token, Body: access_token)
        UI->>UI: Store access_token in memory & render Dashboard
    end
```

---

## 3. Role-Based Access Control (RBAC) Hierarchy

AEGIS ONE implements a least-privilege role matrix:

| Role Name | Scope & Responsibilities | Allowed Actions | Restricted Actions |
| :--- | :--- | :--- | :--- |
| **SuperAdmin** | Platform Owner / Enterprise Admin | Full administrative access, tenant management, user management, global policy authoring, system configuration. | Cannot bypass Human-in-the-Loop dual authorization if configured. |
| **SecurityAnalyst** | SOC Tier 1 & Tier 2 Analysts | View dashboards, triage alerts, investigate asset telemetry, annotate cases, initiate remediation requests. | Cannot directly execute destructive remediations; cannot modify system policies. |
| **IncidentResponder**| SOC Tier 3 & Incident Leads | Triage incidents, perform deep forensics, sign and authorize high-impact remediations (quarantine, kill, isolate). | Cannot delete audit logs; cannot modify tenant billing or user roles. |
| **ComplianceAuditor** | GRC & External Compliance Auditors | Read-only access to policies, compliance evidence, asset inventories, and audit logs. | Zero write permissions. Zero access to raw command execution. |
| **ReadOnlyViewer** | Executive / Observer | View high-level executive dashboards and aggregated posture metrics. | Zero access to raw telemetry or individual endpoint details. |
