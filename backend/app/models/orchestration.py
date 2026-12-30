"""
AEGIS ONE — Phase 9 Orchestration Models
Pydantic schemas for the Automated Orchestration & Playbooks engine.

Safety boundaries enforced at model layer:
- AllowedActionType is a closed enum — no arbitrary action injection
- All models use extra="forbid" to prevent schema pollution
- Sensitive fields are excluded from serialization
- All tenant-scoped entities carry tenant_id as first-class field
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator, model_validator

# ---------------------------------------------------------------------------
# Core Enumerations
# ---------------------------------------------------------------------------


class PlaybookLifecycleState(str, Enum):
    DRAFT = "DRAFT"
    VALIDATING = "VALIDATING"
    PUBLISHED = "PUBLISHED"
    DISABLED = "DISABLED"
    RETIRED = "RETIRED"


class RunStatus(str, Enum):
    DRY_RUN_READY = "DRY_RUN_READY"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    EXECUTING = "EXECUTING"
    SUCCEEDED = "SUCCEEDED"
    PARTIAL_SUCCESS = "PARTIAL_SUCCESS"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    TIMED_OUT_UNKNOWN = "TIMED_OUT_UNKNOWN"
    INTERRUPTED_REQUIRES_REVIEW = "INTERRUPTED_REQUIRES_REVIEW"


class ApprovalStatus(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    CANCELLED = "CANCELLED"
    CONSUMED = "CONSUMED"
    REVOKED = "REVOKED"


class StepStatus(str, Enum):
    PENDING = "PENDING"
    EXECUTING = "EXECUTING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"
    TIMED_OUT_UNKNOWN = "TIMED_OUT_UNKNOWN"


class AllowedActionType(str, Enum):
    """Closed allowlist — ONLY these 8 action types may execute."""

    READ_SIEM_CONTEXT = "READ_SIEM_CONTEXT"
    READ_GRAPH_ATTACK_PATHS = "READ_GRAPH_ATTACK_PATHS"
    READ_NETWORK_INVESTIGATION = "READ_NETWORK_INVESTIGATION"
    SIEM_ANNOTATE_INCIDENT = "SIEM_ANNOTATE_INCIDENT"
    GRAPH_ADD_ANNOTATION = "GRAPH_ADD_ANNOTATION"
    NETWORK_FLAG_ASSET_ADVISORY = "NETWORK_FLAG_ASSET_ADVISORY"
    DECEPTION_REVOKE_HONEYTOKEN = "DECEPTION_REVOKE_HONEYTOKEN"
    CREATE_ITSM_ADVISORY_TICKET = "CREATE_ITSM_ADVISORY_TICKET"


class EpistemicCategory(str, Enum):
    OBSERVED_FACT = "OBSERVED_FACT"
    INFERRED = "INFERRED"
    AI_ADVISORY = "AI_ADVISORY"
    SIMULATED_DRY_RUN = "SIMULATED_DRY_RUN"
    SYNTHETIC_DECOY = "SYNTHETIC_DECOY"


class TriggerSourceDomain(str, Enum):
    SIEM = "SIEM"
    THREAT_INTEL = "THREAT_INTEL"
    NETWORK = "NETWORK"
    DECEPTION = "DECEPTION"
    MANUAL = "MANUAL"


class ConnectorDomain(str, Enum):
    SIEM = "SIEM"
    GRAPH = "GRAPH"
    NETWORK = "NETWORK"
    DECEPTION = "DECEPTION"
    ITSM = "ITSM"
    STUB = "STUB"


class ConnectorAuthMode(str, Enum):
    NONE = "NONE"
    API_KEY = "API_KEY"
    BEARER_TOKEN = "BEARER_TOKEN"  # nosec B105 - Enum identifier for auth mode, not a credential  # noqa: S105
    HMAC_SIGNED = "HMAC_SIGNED"


class ConditionOperator(str, Enum):
    EQ = "eq"
    NEQ = "neq"
    GT = "gt"
    GTE = "gte"
    LT = "lt"
    LTE = "lte"
    IN = "in"
    CONTAINS = "contains"


class ConditionMatchResult(str, Enum):
    CONDITION_NOT_MET = "CONDITION_NOT_MET"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    MATCHED = "MATCHED"
    MATCHED_WITH_AI_ADVISORY = "MATCHED_WITH_AI_ADVISORY"


# ---------------------------------------------------------------------------
# Tenant Orchestration Policy
# ---------------------------------------------------------------------------


class TenantOrchestrationPolicy(BaseModel):
    model_config = {"extra": "forbid"}

    tenant_id: str
    orchestration_enabled: bool = False
    dry_run_only: bool = True  # Default: never live execute
    require_human_approval: bool = True  # Default: always require approval
    require_sod: bool = True  # Separation of duties: approver != requester
    approval_ttl_seconds: int = Field(default=3600, ge=60, le=86400)
    max_concurrent_runs: int = Field(default=3, ge=1, le=10)
    allowed_action_types: List[AllowedActionType] = Field(default_factory=list)
    emergency_halt: bool = False
    emergency_halt_at: Optional[datetime] = None
    emergency_halt_by: Optional[str] = None
    updated_at: datetime = Field(default_factory=datetime.utcnow)
    updated_by: Optional[str] = None


# ---------------------------------------------------------------------------
# Playbook Step & Definition
# ---------------------------------------------------------------------------


class ConditionRule(BaseModel):
    model_config = {"extra": "forbid"}

    field: str
    operator: ConditionOperator
    value: Any


class PlaybookStep(BaseModel):
    model_config = {"extra": "forbid"}

    step_id: str
    name: str
    action_type: AllowedActionType
    parameters: Dict[str, Any] = Field(default_factory=dict)
    requires_approval: bool = True
    is_mutating: bool = False
    timeout_seconds: int = Field(default=30, ge=1, le=120)
    description: Optional[str] = None
    epistemic_category: EpistemicCategory = EpistemicCategory.OBSERVED_FACT

    @field_validator("action_type")
    @classmethod
    def action_must_be_allowlisted(cls, v: AllowedActionType) -> AllowedActionType:
        if v not in AllowedActionType.__members__.values():
            raise ValueError(f"Action type {v} is not in the allowlist")
        return v


class PlaybookDefinition(BaseModel):
    model_config = {"extra": "forbid"}

    playbook_id: str = Field(default_factory=lambda: str(uuid4()))
    tenant_id: str
    name: str
    description: Optional[str] = None
    version: int = 1
    lifecycle_state: PlaybookLifecycleState = PlaybookLifecycleState.DRAFT
    steps: List[PlaybookStep] = Field(default_factory=list)
    trigger_domain: TriggerSourceDomain = TriggerSourceDomain.MANUAL
    trigger_conditions: List[ConditionRule] = Field(default_factory=list)
    is_system_template: bool = False
    template_id: Optional[str] = None
    created_by: Optional[str] = None
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)
    published_at: Optional[datetime] = None
    published_by: Optional[str] = None
    max_steps: int = Field(default=20, ge=1, le=20)

    @field_validator("steps")
    @classmethod
    def validate_step_count(cls, v: List[PlaybookStep]) -> List[PlaybookStep]:
        if len(v) > 20:
            raise ValueError("Playbook may not exceed 20 steps")
        return v


class PlaybookVersion(BaseModel):
    model_config = {"extra": "forbid"}

    version_id: str = Field(default_factory=lambda: str(uuid4()))
    playbook_id: str
    tenant_id: str
    version: int
    definition_snapshot: PlaybookDefinition
    lifecycle_state: PlaybookLifecycleState
    created_by: Optional[str] = None
    created_at: datetime = Field(default_factory=datetime.utcnow)
    signature: Optional[str] = None  # HMAC of canonical JSON


# ---------------------------------------------------------------------------
# Trigger Envelope
# ---------------------------------------------------------------------------


class TriggerEnvelope(BaseModel):
    model_config = {"extra": "forbid"}

    trigger_id: str = Field(default_factory=lambda: str(uuid4()))
    tenant_id: str
    source_domain: TriggerSourceDomain
    source_event_id: str
    payload_digest: str  # SHA-256 of canonical payload JSON
    severity: Optional[str] = None
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    epistemic_category: EpistemicCategory = EpistemicCategory.OBSERVED_FACT
    is_authentic: bool = True  # False for synthetic/mock signals
    raw_payload: Dict[str, Any] = Field(default_factory=dict)
    received_at: datetime = Field(default_factory=datetime.utcnow)
    source_event_ts: Optional[datetime] = None
    matched_playbook_id: Optional[str] = None
    status: str = "PENDING"


# ---------------------------------------------------------------------------
# Condition Evaluation
# ---------------------------------------------------------------------------


class ConditionEvaluationResult(BaseModel):
    model_config = {"extra": "forbid"}

    trigger_id: str
    playbook_id: str
    tenant_id: str
    result: ConditionMatchResult
    matched_conditions: List[str] = Field(default_factory=list)
    unmet_conditions: List[str] = Field(default_factory=list)
    evidence_digest: str = ""
    ai_advisory_note: Optional[str] = None  # AI output — advisory only, never gates
    evaluated_at: datetime = Field(default_factory=datetime.utcnow)


# ---------------------------------------------------------------------------
# Dry Run Preview
# ---------------------------------------------------------------------------


class PlannedStep(BaseModel):
    model_config = {"extra": "forbid"}

    step_id: str
    name: str
    action_type: AllowedActionType
    is_mutating: bool
    requires_approval: bool
    parameters_preview: Dict[str, Any] = Field(default_factory=dict)
    epistemic_category: EpistemicCategory = EpistemicCategory.SIMULATED_DRY_RUN
    estimated_blast_radius: Optional[str] = None


class DryRunPreview(BaseModel):
    model_config = {"extra": "forbid"}

    run_id: str = Field(default_factory=lambda: str(uuid4()))
    tenant_id: str
    playbook_id: str
    playbook_version: int
    trigger_id: str
    planned_steps: List[PlannedStep] = Field(default_factory=list)
    plan_digest: str  # SHA-256 canonical: {tenant_id, playbook_id, version, steps, target_scope, evidence_digest}
    is_simulated: bool = True
    execution_mode: str = "DRY_RUN"
    epistemic_category: EpistemicCategory = EpistemicCategory.SIMULATED_DRY_RUN
    target_scope: Dict[str, Any] = Field(default_factory=dict)
    evidence_digest: str = ""
    blast_radius_summary: Optional[str] = None
    rbac_feasibility_notes: List[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=datetime.utcnow)

    @model_validator(mode="after")
    def assert_simulated(self) -> "DryRunPreview":
        if self.is_simulated is not True:
            raise ValueError("DryRunPreview must always have is_simulated=True")
        if self.execution_mode != "DRY_RUN":
            raise ValueError("DryRunPreview must always have execution_mode=DRY_RUN")
        return self


# ---------------------------------------------------------------------------
# Approval Record
# ---------------------------------------------------------------------------


class ApprovalRecord(BaseModel):
    model_config = {"extra": "forbid"}

    approval_id: str = Field(default_factory=lambda: str(uuid4()))
    tenant_id: str
    run_id: str
    plan_digest: str
    evidence_digest: str = ""
    target_scope_summary: Optional[str] = None
    requested_by: str
    requested_at: datetime = Field(default_factory=datetime.utcnow)
    approver_email: Optional[str] = None
    approver_id: Optional[str] = None
    decided_at: Optional[datetime] = None
    decision_reason: Optional[str] = None
    status: ApprovalStatus = ApprovalStatus.PENDING
    expires_at: Optional[datetime] = None
    consumed_at: Optional[datetime] = None
    revoked_at: Optional[datetime] = None
    revoked_by: Optional[str] = None


# ---------------------------------------------------------------------------
# Execution Run & Step Attempt
# ---------------------------------------------------------------------------


class StepAttempt(BaseModel):
    model_config = {"extra": "forbid"}

    attempt_id: str = Field(default_factory=lambda: str(uuid4()))
    run_id: str
    tenant_id: str
    step_id: str
    action_type: AllowedActionType
    status: StepStatus = StepStatus.PENDING
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    result_summary: Optional[str] = None
    error_detail: Optional[str] = None
    is_mutating: bool = False
    requires_approval: bool = True


class ExecutionRun(BaseModel):
    model_config = {"extra": "forbid"}

    run_id: str = Field(default_factory=lambda: str(uuid4()))
    tenant_id: str
    playbook_id: str
    playbook_version: int
    trigger_id: str
    approval_id: Optional[str] = None
    plan_digest: str
    status: RunStatus = RunStatus.DRY_RUN_READY
    is_dry_run: bool = True
    execution_mode: str = "DRY_RUN"
    initiated_by: Optional[str] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    step_attempts: List[StepAttempt] = Field(default_factory=list)
    dry_run_preview: Optional[DryRunPreview] = None
    created_at: datetime = Field(default_factory=datetime.utcnow)


# ---------------------------------------------------------------------------
# Connector Registration
# ---------------------------------------------------------------------------


class ConnectorRegistration(BaseModel):
    model_config = {"extra": "forbid"}

    connector_id: str = Field(default_factory=lambda: str(uuid4()))
    tenant_id: str
    name: str
    domain: ConnectorDomain
    auth_mode: ConnectorAuthMode = ConnectorAuthMode.NONE
    base_url: Optional[str] = None
    is_active: bool = True
    is_stub: bool = True  # Default: stub mode; live connectors require explicit authorization
    health_status: str = "UNKNOWN"
    last_health_check: Optional[datetime] = None
    circuit_breaker_open: bool = False
    consecutive_failures: int = 0
    registered_by: Optional[str] = None
    registered_at: datetime = Field(default_factory=datetime.utcnow)
    # NOTE: secret fields intentionally absent from this model — stored encrypted server-side only


# ---------------------------------------------------------------------------
# Execution Outcome
# ---------------------------------------------------------------------------


class ExecutionOutcome(BaseModel):
    model_config = {"extra": "forbid"}

    outcome_id: str = Field(default_factory=lambda: str(uuid4()))
    tenant_id: str
    run_id: str
    playbook_id: str
    overall_status: RunStatus
    steps_succeeded: int = 0
    steps_failed: int = 0
    steps_skipped: int = 0
    steps_timed_out: int = 0
    analyst_feedback: Optional[str] = None
    analyst_notes: Optional[str] = None
    evidence_links: List[str] = Field(default_factory=list)
    dossier_digest: Optional[str] = None  # HMAC of exported report
    # NOTE: NEVER auto-closes SIEM incidents — only advisory annotations
    recorded_at: datetime = Field(default_factory=datetime.utcnow)
    recorded_by: Optional[str] = None


# ---------------------------------------------------------------------------
# Utility: compute plan_digest
# ---------------------------------------------------------------------------


def compute_plan_digest(
    tenant_id: str,
    playbook_id: str,
    version: int,
    steps: List[PlaybookStep],
    target_scope: Dict[str, Any],
    evidence_digest: str,
) -> str:
    """Canonical SHA-256 digest binding an execution plan to its parameters."""
    canonical = {
        "tenant_id": tenant_id,
        "playbook_id": playbook_id,
        "version": version,
        "steps": [{"step_id": s.step_id, "action_type": s.action_type.value} for s in steps],
        "target_scope": target_scope,
        "evidence_digest": evidence_digest,
    }
    payload = json.dumps(canonical, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()
