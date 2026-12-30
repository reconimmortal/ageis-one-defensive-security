# AEGIS ONE — DOM-D Application & Web Security Design

## 1. Scope & Non-Goals
**Scope:** Passive, deterministic assessment of locally registered FastAPI routes, explicitly provided HTTP response headers, explicitly provided application configuration flags, and optional WAF log events.  
**Non-Goals:** Active network scanning, live traffic interception, autonomous blocking, or automatic remediation.

## 2. Architecture & Reuse
`backend/app/services/app_security_service.py` orchestrates DOM-D assessments by reusing:
- `api_security_posture_service.analyze_api_posture` (route auth, `response_model`, HTTP methods)
- `waf_analysis_service.analyze_waf_events` (SQLi, XSS, path traversal, command injection, SSRF patterns)

## 3. Rules & Confidence Model
- **Confirmed findings (`confidence="confirmed"`):** Directly observed on local FastAPI routes (`API-POSTURE-*`), missing/misconfigured security headers (`APP-HDR-001`..`005`: CSP, HSTS, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), or unsafe explicit config (`APP-CFG-001`..`003`: `debug=True`, wildcard CORS `*`, insecure cookie flags).
- **Potential findings (`confidence="potential"`):** Heuristic matches from `waf_analysis_service` (`WAF-*`).

## 4. Finding Schema & Secret Redaction
Each `AppSecurityFinding` includes `finding_id`, `tenant_id`, `assessment_id`, `rule_id`, `severity`, `confidence`, `resource`, `evidence`, `rationale`, `remediation`, and `created_at`.  
`redact_secrets()` scrubs `Bearer` tokens, `password`/`secret`/`api_key`/`token` assignments, and `Cookie`/`Set-Cookie` values from evidence strings.

## 5. Authorization & Tenant Isolation
Registered under `/api/v1/app-security` in `backend/app/api/v1/router.py`:
- `GET /health` (`POLICIES_READ`)
- `POST /assessments` (`POLICIES_MANAGE`)
- `GET /findings` (`POLICIES_READ`)
- `GET /findings/{finding_id}` (`POLICIES_READ`)
- `GET /remediations` (`POLICIES_READ`)

All endpoints derive `tenant_id` exclusively from `require_tenant_id(current_user)` (JWT claim), never from the request body. Findings are stored and queried per `tenant_id`.

## 6. Threat Model & Limitations
- **Durable persistence:** Assessments and findings are persisted via SQLAlchemy (`app_security_assessments`, `app_security_findings`, migration `0013`) scoped by `tenant_id`.
- **Passive only:** Header and config checks evaluate only what is explicitly supplied in the assessment request.
