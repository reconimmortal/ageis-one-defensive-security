"""
AEGIS ONE — Phase 9 Orchestration ORM Models
SQLAlchemy 2.0 async ORM definitions for persistent orchestration state.

All tables carry tenant_id as an indexed column for isolation.
Uses portable column types (VARCHAR/TEXT/INTEGER/REAL/BOOLEAN/DATETIME)
compatible with both SQLite (testing) and PostgreSQL (production).
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class OrchTenantPolicy(Base):
    __tablename__ = "orch_tenant_policies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    orchestration_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    dry_run_only: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    require_human_approval: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    require_sod: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    approval_ttl_seconds: Mapped[int] = mapped_column(Integer, default=3600, nullable=False)
    max_concurrent_runs: Mapped[int] = mapped_column(Integer, default=3, nullable=False)
    allowed_action_types: Mapped[str] = mapped_column(Text, default="[]", nullable=False)  # JSON array
    emergency_halt: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    emergency_halt_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    emergency_halt_by: Mapped[str | None] = mapped_column(String(256), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)
    updated_by: Mapped[str | None] = mapped_column(String(256), nullable=True)


class OrchPlaybook(Base):
    __tablename__ = "orch_playbooks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    playbook_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    lifecycle_state: Mapped[str] = mapped_column(String(32), default="DRAFT", nullable=False)
    trigger_domain: Mapped[str] = mapped_column(String(32), default="MANUAL", nullable=False)
    is_system_template: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    template_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(256), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)
    published_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    published_by: Mapped[str | None] = mapped_column(String(256), nullable=True)

    __table_args__ = (Index("ix_orch_playbooks_tenant_state", "tenant_id", "lifecycle_state"),)


class OrchPlaybookVersion(Base):
    __tablename__ = "orch_playbook_versions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    version_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    playbook_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("orch_playbooks.playbook_id"), nullable=False, index=True
    )
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    definition_json: Mapped[str] = mapped_column(Text, nullable=False)  # JSON snapshot
    lifecycle_state: Mapped[str] = mapped_column(String(32), nullable=False)
    created_by: Mapped[str | None] = mapped_column(String(256), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)
    signature: Mapped[str | None] = mapped_column(String(128), nullable=True)


class OrchTriggerEvent(Base):
    __tablename__ = "orch_trigger_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    trigger_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    source_domain: Mapped[str] = mapped_column(String(32), nullable=False)
    source_event_id: Mapped[str] = mapped_column(String(256), nullable=False)
    payload_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str | None] = mapped_column(String(32), nullable=True)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    epistemic_category: Mapped[str] = mapped_column(String(32), default="OBSERVED_FACT", nullable=False)
    is_authentic: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    raw_payload_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    received_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)
    source_event_ts: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    matched_playbook_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="PENDING", nullable=False)

    __table_args__ = (
        Index("ix_orch_triggers_tenant_domain_event", "tenant_id", "source_domain", "source_event_id"),
        Index("ix_orch_triggers_digest", "payload_digest"),
    )


class OrchExecutionRun(Base):
    __tablename__ = "orch_execution_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    playbook_id: Mapped[str] = mapped_column(String(64), nullable=False)
    playbook_version: Mapped[int] = mapped_column(Integer, nullable=False)
    trigger_id: Mapped[str] = mapped_column(String(64), nullable=False)
    approval_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    plan_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="DRY_RUN_READY", nullable=False)
    is_dry_run: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    execution_mode: Mapped[str] = mapped_column(String(32), default="DRY_RUN", nullable=False)
    initiated_by: Mapped[str | None] = mapped_column(String(256), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    dry_run_preview_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)

    __table_args__ = (Index("ix_orch_runs_tenant_status", "tenant_id", "status"),)


class OrchApproval(Base):
    __tablename__ = "orch_approvals"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    approval_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    run_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    plan_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_digest: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    target_scope_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    requested_by: Mapped[str] = mapped_column(String(256), nullable=False)
    requested_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)
    approver_email: Mapped[str | None] = mapped_column(String(256), nullable=True)
    approver_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    decision_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="PENDING", nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    revoked_by: Mapped[str | None] = mapped_column(String(256), nullable=True)

    __table_args__ = (Index("ix_orch_approvals_tenant_status", "tenant_id", "status"),)


class OrchStepAttempt(Base):
    __tablename__ = "orch_step_attempts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    attempt_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    run_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("orch_execution_runs.run_id"), nullable=False, index=True
    )
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    step_id: Mapped[str] = mapped_column(String(64), nullable=False)
    action_type: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="PENDING", nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    result_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    error_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_mutating: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    requires_approval: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class OrchConnector(Base):
    __tablename__ = "orch_connectors"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    connector_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    domain: Mapped[str] = mapped_column(String(32), nullable=False)
    auth_mode: Mapped[str] = mapped_column(String(32), default="NONE", nullable=False)
    base_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_stub: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    health_status: Mapped[str] = mapped_column(String(32), default="UNKNOWN", nullable=False)
    last_health_check: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    circuit_breaker_open: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # secret_ciphertext intentionally stored as opaque string — never returned in API responses
    secret_ciphertext: Mapped[str | None] = mapped_column(Text, nullable=True)
    registered_by: Mapped[str | None] = mapped_column(String(256), nullable=True)
    registered_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)


class OrchExecutionOutcome(Base):
    __tablename__ = "orch_execution_outcomes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    outcome_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    run_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("orch_execution_runs.run_id"), nullable=False, index=True
    )
    playbook_id: Mapped[str] = mapped_column(String(64), nullable=False)
    overall_status: Mapped[str] = mapped_column(String(32), nullable=False)
    steps_succeeded: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    steps_failed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    steps_skipped: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    steps_timed_out: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    analyst_feedback: Mapped[str | None] = mapped_column(Text, nullable=True)
    analyst_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence_links_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    dossier_digest: Mapped[str | None] = mapped_column(String(128), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)
    recorded_by: Mapped[str | None] = mapped_column(String(256), nullable=True)


class OrchAuditEvidence(Base):
    __tablename__ = "orch_audit_evidence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    evidence_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    run_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    approval_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_email: Mapped[str | None] = mapped_column(String(256), nullable=True)
    detail_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, nullable=False)
    hmac_chain: Mapped[str | None] = mapped_column(String(128), nullable=True)

    __table_args__ = (Index("ix_orch_audit_tenant_run", "tenant_id", "run_id"),)
