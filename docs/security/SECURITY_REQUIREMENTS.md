# AEGIS ONE — Platform Security Requirements & Controls

**Document Version:** 1.0.0  
**Status:** Approved  
**Alignment:** OWASP ASVS v4.0.3 Level 2, NIST SSDF SP 800-218

---

## 1. Authentication & Session Management (ASVS V2 & V3)

- **SEC-AUTH-01:** Passwords must meet NIST SP 800-63B standards (minimum 12 characters, checked against HaveIBeenPwned breached password dictionary).
- **SEC-AUTH-02:** Passwords must be hashed using Argon2id with verified memory and iteration parameters.
- **SEC-AUTH-03:** Multi-Factor Authentication (MFA) via TOTP (RFC 6238) or FIDO2/WebAuthn is mandatory for all non-read-only administrative accounts.
- **SEC-AUTH-04:** JWT access tokens must have a lifetime $\le 30\text{ minutes}$. Refresh tokens must be rotated on every use and revocable.

---

## 2. Access Control & Authorization (ASVS V4)

- **SEC-AC-01:** Every incoming API request must be authorized server-side based on the user's role and tenant ID. Client-supplied role claims are never trusted blindly.
- **SEC-AC-02:** Multi-tenancy must be enforced at the database level via PostgreSQL Row-Level Security (RLS) so that cross-tenant data leakage is cryptographically prevented.
- **SEC-AC-03:** Least privilege: Sensor probes operate with the minimal OS permissions required for telemetry capture and do not maintain permanent administrative rights.

---

## 3. Cryptography & Secrets Management (ASVS V6)

- **SEC-CRY-01:** No secrets, API keys, or private certificates may be hardcoded or checked into version control.
- **SEC-CRY-02:** Secrets must be injected via environment variables and loaded through the centralized envelope encryption secrets manager (`backend/app/core/security.py`).
- **SEC-CRY-03:** Data at rest containing credentials, external API tokens, or PII must be encrypted using AES-256-GCM with a unique initialization vector (IV) per record.
- **SEC-CRY-04:** In-transit communications must enforce TLS 1.3 with modern cipher suites (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`).

---

## 4. Audit Logging & Self-Protection (ASVS V7 & V8)

- **SEC-LOG-01:** All authentication attempts, privilege escalations, policy modifications, and remediation commands must be recorded in an append-only audit log.
- **SEC-LOG-02:** Each audit entry must record timestamp (UTC), actor ID, IP address, tenant ID, action name, target asset, and outcome (success/failure).
- **SEC-LOG-03:** Audit logs must be cryptographically signed with a running SHA-256 HMAC chain to detect any tampering or log truncation.
