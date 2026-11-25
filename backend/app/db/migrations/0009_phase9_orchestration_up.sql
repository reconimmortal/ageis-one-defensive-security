-- AEGIS ONE Phase 9 — Orchestration Database Migration (UP)
-- Migration: 0009_phase9_orchestration_up.sql
-- Creates all tables for the Automated Orchestration & Playbooks engine.
-- Compatible with SQLite (testing) and PostgreSQL (production).
-- Uses portable column types: TEXT, INTEGER, REAL, BOOLEAN (0/1), DATETIME.

CREATE TABLE IF NOT EXISTS orch_tenant_policies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL UNIQUE,
    orchestration_enabled INTEGER NOT NULL DEFAULT 0,
    dry_run_only INTEGER NOT NULL DEFAULT 1,
    require_human_approval INTEGER NOT NULL DEFAULT 1,
    require_sod INTEGER NOT NULL DEFAULT 1,
    approval_ttl_seconds INTEGER NOT NULL DEFAULT 3600,
    max_concurrent_runs INTEGER NOT NULL DEFAULT 3,
    allowed_action_types TEXT NOT NULL DEFAULT '[]',
    emergency_halt INTEGER NOT NULL DEFAULT 0,
    emergency_halt_at TEXT,
    emergency_halt_by TEXT,
    updated_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_by TEXT
);

CREATE INDEX IF NOT EXISTS ix_orch_policies_tenant ON orch_tenant_policies (tenant_id);

CREATE TABLE IF NOT EXISTS orch_playbooks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    playbook_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    lifecycle_state TEXT NOT NULL DEFAULT 'DRAFT',
    trigger_domain TEXT NOT NULL DEFAULT 'MANUAL',
    is_system_template INTEGER NOT NULL DEFAULT 0,
    template_id TEXT,
    created_by TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now')),
    published_at TEXT,
    published_by TEXT
);

CREATE INDEX IF NOT EXISTS ix_orch_playbooks_tenant ON orch_playbooks (tenant_id);
CREATE INDEX IF NOT EXISTS ix_orch_playbooks_tenant_state ON orch_playbooks (tenant_id, lifecycle_state);

CREATE TABLE IF NOT EXISTS orch_playbook_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    version_id TEXT NOT NULL UNIQUE,
    playbook_id TEXT NOT NULL REFERENCES orch_playbooks(playbook_id),
    tenant_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    definition_json TEXT NOT NULL,
    lifecycle_state TEXT NOT NULL,
    created_by TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    signature TEXT
);

CREATE INDEX IF NOT EXISTS ix_orch_pb_versions_playbook ON orch_playbook_versions (playbook_id);
CREATE INDEX IF NOT EXISTS ix_orch_pb_versions_tenant ON orch_playbook_versions (tenant_id);

CREATE TABLE IF NOT EXISTS orch_trigger_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    trigger_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    source_domain TEXT NOT NULL,
    source_event_id TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    severity TEXT,
    confidence REAL,
    epistemic_category TEXT NOT NULL DEFAULT 'OBSERVED_FACT',
    is_authentic INTEGER NOT NULL DEFAULT 1,
    raw_payload_json TEXT NOT NULL DEFAULT '{}',
    received_at TEXT NOT NULL DEFAULT (datetime('now')),
    source_event_ts TEXT,
    matched_playbook_id TEXT,
    status TEXT NOT NULL DEFAULT 'PENDING'
);

CREATE INDEX IF NOT EXISTS ix_orch_triggers_tenant ON orch_trigger_events (tenant_id);
CREATE INDEX IF NOT EXISTS ix_orch_triggers_tenant_domain_event ON orch_trigger_events (tenant_id, source_domain, source_event_id);
CREATE INDEX IF NOT EXISTS ix_orch_triggers_digest ON orch_trigger_events (payload_digest);

CREATE TABLE IF NOT EXISTS orch_execution_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    playbook_id TEXT NOT NULL,
    playbook_version INTEGER NOT NULL,
    trigger_id TEXT NOT NULL,
    approval_id TEXT,
    plan_digest TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'DRY_RUN_READY',
    is_dry_run INTEGER NOT NULL DEFAULT 1,
    execution_mode TEXT NOT NULL DEFAULT 'DRY_RUN',
    initiated_by TEXT,
    started_at TEXT,
    completed_at TEXT,
    dry_run_preview_json TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS ix_orch_runs_tenant ON orch_execution_runs (tenant_id);
CREATE INDEX IF NOT EXISTS ix_orch_runs_tenant_status ON orch_execution_runs (tenant_id, status);

CREATE TABLE IF NOT EXISTS orch_approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    approval_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    plan_digest TEXT NOT NULL,
    evidence_digest TEXT NOT NULL DEFAULT '',
    target_scope_summary TEXT,
    requested_by TEXT NOT NULL,
    requested_at TEXT NOT NULL DEFAULT (datetime('now')),
    approver_email TEXT,
    approver_id TEXT,
    decided_at TEXT,
    decision_reason TEXT,
    status TEXT NOT NULL DEFAULT 'PENDING',
    expires_at TEXT,
    consumed_at TEXT,
    revoked_at TEXT,
    revoked_by TEXT
);

CREATE INDEX IF NOT EXISTS ix_orch_approvals_tenant ON orch_approvals (tenant_id);
CREATE INDEX IF NOT EXISTS ix_orch_approvals_run ON orch_approvals (run_id);
CREATE INDEX IF NOT EXISTS ix_orch_approvals_tenant_status ON orch_approvals (tenant_id, status);

CREATE TABLE IF NOT EXISTS orch_step_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    attempt_id TEXT NOT NULL UNIQUE,
    run_id TEXT NOT NULL REFERENCES orch_execution_runs(run_id),
    tenant_id TEXT NOT NULL,
    step_id TEXT NOT NULL,
    action_type TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING',
    started_at TEXT,
    completed_at TEXT,
    result_summary TEXT,
    error_detail TEXT,
    is_mutating INTEGER NOT NULL DEFAULT 0,
    requires_approval INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS ix_orch_steps_run ON orch_step_attempts (run_id);
CREATE INDEX IF NOT EXISTS ix_orch_steps_tenant ON orch_step_attempts (tenant_id);

CREATE TABLE IF NOT EXISTS orch_connectors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    connector_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    domain TEXT NOT NULL,
    auth_mode TEXT NOT NULL DEFAULT 'NONE',
    base_url TEXT,
    is_active INTEGER NOT NULL DEFAULT 1,
    is_stub INTEGER NOT NULL DEFAULT 1,
    health_status TEXT NOT NULL DEFAULT 'UNKNOWN',
    last_health_check TEXT,
    circuit_breaker_open INTEGER NOT NULL DEFAULT 0,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    secret_ciphertext TEXT,
    registered_by TEXT,
    registered_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS ix_orch_connectors_tenant ON orch_connectors (tenant_id);

CREATE TABLE IF NOT EXISTS orch_execution_outcomes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    outcome_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    run_id TEXT NOT NULL REFERENCES orch_execution_runs(run_id),
    playbook_id TEXT NOT NULL,
    overall_status TEXT NOT NULL,
    steps_succeeded INTEGER NOT NULL DEFAULT 0,
    steps_failed INTEGER NOT NULL DEFAULT 0,
    steps_skipped INTEGER NOT NULL DEFAULT 0,
    steps_timed_out INTEGER NOT NULL DEFAULT 0,
    analyst_feedback TEXT,
    analyst_notes TEXT,
    evidence_links_json TEXT NOT NULL DEFAULT '[]',
    dossier_digest TEXT,
    recorded_at TEXT NOT NULL DEFAULT (datetime('now')),
    recorded_by TEXT
);

CREATE INDEX IF NOT EXISTS ix_orch_outcomes_tenant ON orch_execution_outcomes (tenant_id);
CREATE INDEX IF NOT EXISTS ix_orch_outcomes_run ON orch_execution_outcomes (run_id);

CREATE TABLE IF NOT EXISTS orch_audit_evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    run_id TEXT,
    approval_id TEXT,
    event_type TEXT NOT NULL,
    actor_email TEXT,
    detail_json TEXT NOT NULL DEFAULT '{}',
    recorded_at TEXT NOT NULL DEFAULT (datetime('now')),
    hmac_chain TEXT
);

CREATE INDEX IF NOT EXISTS ix_orch_audit_tenant ON orch_audit_evidence (tenant_id);
CREATE INDEX IF NOT EXISTS ix_orch_audit_tenant_run ON orch_audit_evidence (tenant_id, run_id);
