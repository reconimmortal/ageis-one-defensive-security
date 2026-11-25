# AEGIS ONE — Phase 9: Automated Orchestration & Playbooks Architecture

**Status:** Implemented & Verified  
**Phase:** Phase 9 (Milestones 9.1 – 9.9)  
**Safety Posture:** Dry-Run First • Strict Allowlist • Human Approval & Cryptographic `plan_digest` Binding

---

## 1. Overview

Phase 9 introduces a defensive, tenant-isolated orchestration engine connecting AEGIS ONE's internal security detections (SIEM, Threat Intel, Network NDR, Deception) to controlled, auditable workflows.

```
Trigger Intake ─► Condition Evaluator ─► Dry-Run Simulator ─► Human Approval Gate ─► Controlled Executor ─► Signed Outcome Dossier
  (authentic       (whitelisted ops,       (is_simulated=True,    (SoD: approver !=      (8 allowlisted        (HMAC-SHA256 signed,
   signals only)    AI advisory-only)       plan_digest SHA-256)   requester, single-use)  actions, 0 retries)    CSV formula-safe)
```

---

## 2. Mandatory Safety Boundaries

1. **Dry-Run by Default:** All orchestration runs start as `DRY_RUN_READY` with `is_simulated=True` and `execution_mode="DRY_RUN"`.
2. **Tenant Opt-In:** `TenantOrchestrationPolicy` defaults to `orchestration_enabled=False`, `dry_run_only=True`, `require_human_approval=True`, `require_sod=True`.
3. **Human Approval & Cryptographic Binding:** Live execution requires an `APPROVED` record in `orch_approvals` bound to the exact `plan_digest` (SHA-256) and consumed atomically (`APPROVED → CONSUMED`).
4. **Separation of Duties (SoD):** Approver cannot be the same user as the requester when `require_sod=True`.
5. **Closed 8-Action Allowlist (`AllowedActionType`):**
   - `READ_SIEM_CONTEXT` (read-only)
   - `READ_GRAPH_ATTACK_PATHS` (read-only)
   - `READ_NETWORK_INVESTIGATION` (read-only)
   - `SIEM_ANNOTATE_INCIDENT` (mutating, advisory triage)
   - `GRAPH_ADD_ANNOTATION` (mutating, advisory node note)
   - `NETWORK_FLAG_ASSET_ADVISORY` (mutating, advisory asset flag)
   - `DECEPTION_REVOKE_HONEYTOKEN` (mutating, revokes canary token)
   - `CREATE_ITSM_ADVISORY_TICKET` (mutating, stub ITSM advisory ticket)
6. **Zero Arbitrary Execution / No EndpointService:** No shell/eval/dynamic code execution; Phase 5 `EndpointService` is never invoked.
7. **Synthetic Mock Exclusion:** `TriggerIntakeService` rejects `is_authentic=False` signals; `NetworkDashboardService.get_authentic_alerts()` excludes UI fallback mock alerts.
8. **Zero Hidden Retries on Timeout:** Steps timing out transition to `TIMED_OUT_UNKNOWN` and halt the run immediately.
9. **SSRF & Secret Protection:** `SSRFGuard` blocks RFC1918, loopback, and cloud IMDS (`169.254.0.0/16`); connector secrets are wrapped with PBKDF2-HMAC and never returned in API responses.
10. **No Auto-Close of SIEM Incidents:** `OutcomeService` never closes SIEM incidents automatically.

---

## 3. Database Schema (Migration 0009)

Ten tenant-indexed tables in `backend/app/db/migrations/0009_phase9_orchestration_up.sql`:
- `orch_tenant_policies`
- `orch_playbooks`
- `orch_playbook_versions`
- `orch_trigger_events`
- `orch_execution_runs`
- `orch_approvals`
- `orch_step_attempts`
- `orch_connectors`
- `orch_execution_outcomes`
- `orch_audit_evidence`

---

## 4. Starter Templates (`TPL-001` – `TPL-007`)

- `TPL-001`: High-Severity Alert Triage
- `TPL-002`: Threat Intel IoC Match Response
- `TPL-003`: Network Anomaly Investigation
- `TPL-004`: Deception Honeytoken Interaction Response
- `TPL-005`: Critical Asset Lateral Movement Advisory
- `TPL-006`: Multi-Domain Correlated Incident Enrichment
- `TPL-007`: Analyst-Initiated Evidence Collection
