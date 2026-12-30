"""
AEGIS ONE — Phase 9 Playbook Templates
Seven pre-built, locked system templates covering common defensive workflows.

All templates:
- are_system_template=True (cannot be modified by tenants)
- tenant_id="system"
- lifecycle_state=PUBLISHED
- require_approval=True on all mutating steps
- use only AllowedActionType values
"""

from __future__ import annotations

from datetime import datetime
from typing import Dict, List, Optional
from uuid import uuid4

from backend.app.models.orchestration import (
    AllowedActionType,
    ConditionOperator,
    ConditionRule,
    EpistemicCategory,
    PlaybookDefinition,
    PlaybookLifecycleState,
    PlaybookStep,
    TriggerSourceDomain,
)

# ---------------------------------------------------------------------------
# System Template Definitions
# ---------------------------------------------------------------------------

_SYSTEM_TEMPLATES: Dict[str, PlaybookDefinition] = {}


def _make_step(
    step_id: str,
    name: str,
    action_type: AllowedActionType,
    is_mutating: bool = False,
    requires_approval: bool = True,
    timeout_seconds: int = 30,
    description: Optional[str] = None,
    parameters: Optional[dict] = None,
) -> PlaybookStep:
    return PlaybookStep(
        step_id=step_id,
        name=name,
        action_type=action_type,
        is_mutating=is_mutating,
        requires_approval=requires_approval,
        timeout_seconds=timeout_seconds,
        description=description or "",
        parameters=parameters or {},
        epistemic_category=EpistemicCategory.OBSERVED_FACT,
    )


def _make_template(
    tpl_id: str,
    name: str,
    description: str,
    trigger_domain: TriggerSourceDomain,
    trigger_conditions: List[ConditionRule],
    steps: List[PlaybookStep],
) -> PlaybookDefinition:
    return PlaybookDefinition(
        playbook_id=tpl_id,
        tenant_id="system",
        name=name,
        description=description,
        version=1,
        lifecycle_state=PlaybookLifecycleState.PUBLISHED,
        steps=steps,
        trigger_domain=trigger_domain,
        trigger_conditions=trigger_conditions,
        is_system_template=True,
        template_id=tpl_id,
        created_by="system",
        created_at=datetime(2026, 1, 1),
        updated_at=datetime(2026, 1, 1),
        published_at=datetime(2026, 1, 1),
        published_by="system",
    )


# TPL-001: High-Severity Alert Triage
_SYSTEM_TEMPLATES["TPL-001"] = _make_template(
    tpl_id="TPL-001",
    name="High-Severity Alert Triage",
    description="On a HIGH or CRITICAL SIEM alert: gather SIEM context, review attack paths, annotate the incident with triage status.",
    trigger_domain=TriggerSourceDomain.SIEM,
    trigger_conditions=[
        ConditionRule(field="severity", operator=ConditionOperator.IN, value=["HIGH", "CRITICAL"]),
        ConditionRule(field="confidence", operator=ConditionOperator.GTE, value=0.7),
    ],
    steps=[
        _make_step(
            "s1",
            "Read SIEM Incident Context",
            AllowedActionType.READ_SIEM_CONTEXT,
            is_mutating=False,
            requires_approval=False,
        ),
        _make_step(
            "s2",
            "Read Attack Path Graph",
            AllowedActionType.READ_GRAPH_ATTACK_PATHS,
            is_mutating=False,
            requires_approval=False,
        ),
        _make_step(
            "s3",
            "Annotate Incident as Triaged",
            AllowedActionType.SIEM_ANNOTATE_INCIDENT,
            is_mutating=True,
            requires_approval=True,
            parameters={"annotation": "Triaged via TPL-001 — awaiting analyst review"},
        ),
    ],
)

# TPL-002: Threat Intel IoC Match Response
_SYSTEM_TEMPLATES["TPL-002"] = _make_template(
    tpl_id="TPL-002",
    name="Threat Intel IoC Match Response",
    description="On a THREAT_INTEL IoC match: gather context, annotate related SIEM incident, create advisory ticket.",
    trigger_domain=TriggerSourceDomain.THREAT_INTEL,
    trigger_conditions=[
        ConditionRule(field="confidence", operator=ConditionOperator.GTE, value=0.8),
    ],
    steps=[
        _make_step(
            "s1",
            "Read SIEM Context for IoC",
            AllowedActionType.READ_SIEM_CONTEXT,
            is_mutating=False,
            requires_approval=False,
        ),
        _make_step(
            "s2",
            "Read Network Investigation",
            AllowedActionType.READ_NETWORK_INVESTIGATION,
            is_mutating=False,
            requires_approval=False,
        ),
        _make_step(
            "s3",
            "Annotate SIEM Incident",
            AllowedActionType.SIEM_ANNOTATE_INCIDENT,
            is_mutating=True,
            requires_approval=True,
            parameters={"annotation": "IoC match confirmed — advisory from TPL-002"},
        ),
        _make_step(
            "s4",
            "Create ITSM Advisory Ticket",
            AllowedActionType.CREATE_ITSM_ADVISORY_TICKET,
            is_mutating=True,
            requires_approval=True,
            parameters={"priority": "HIGH", "summary": "IoC match advisory — analyst review required"},
        ),
    ],
)

# TPL-003: Network Anomaly Investigation
_SYSTEM_TEMPLATES["TPL-003"] = _make_template(
    tpl_id="TPL-003",
    name="Network Anomaly Investigation",
    description="On a NETWORK detection: gather network context, review attack paths, flag asset for advisory review.",
    trigger_domain=TriggerSourceDomain.NETWORK,
    trigger_conditions=[
        ConditionRule(field="severity", operator=ConditionOperator.IN, value=["HIGH", "CRITICAL"]),
        ConditionRule(field="is_authentic", operator=ConditionOperator.EQ, value=True),
    ],
    steps=[
        _make_step(
            "s1",
            "Read Network Investigation",
            AllowedActionType.READ_NETWORK_INVESTIGATION,
            is_mutating=False,
            requires_approval=False,
        ),
        _make_step(
            "s2",
            "Read Attack Paths",
            AllowedActionType.READ_GRAPH_ATTACK_PATHS,
            is_mutating=False,
            requires_approval=False,
        ),
        _make_step(
            "s3",
            "Flag Asset for Advisory Review",
            AllowedActionType.NETWORK_FLAG_ASSET_ADVISORY,
            is_mutating=True,
            requires_approval=True,
            parameters={"reason": "Network anomaly detected — advisory flag via TPL-003"},
        ),
    ],
)

# TPL-004: Deception Honeytoken Interaction Response
_SYSTEM_TEMPLATES["TPL-004"] = _make_template(
    tpl_id="TPL-004",
    name="Deception Honeytoken Interaction Response",
    description="On deception honeytoken interaction: gather SIEM context, annotate incident, revoke the honeytoken.",
    trigger_domain=TriggerSourceDomain.DECEPTION,
    trigger_conditions=[
        ConditionRule(field="epistemic_category", operator=ConditionOperator.EQ, value="SYNTHETIC_DECOY"),
    ],
    steps=[
        _make_step(
            "s1", "Read SIEM Context", AllowedActionType.READ_SIEM_CONTEXT, is_mutating=False, requires_approval=False
        ),
        _make_step(
            "s2",
            "Annotate SIEM Incident",
            AllowedActionType.SIEM_ANNOTATE_INCIDENT,
            is_mutating=True,
            requires_approval=True,
            parameters={"annotation": "Honeytoken interaction detected — advisory from TPL-004"},
        ),
        _make_step(
            "s3",
            "Revoke Compromised Honeytoken",
            AllowedActionType.DECEPTION_REVOKE_HONEYTOKEN,
            is_mutating=True,
            requires_approval=True,
            parameters={"reason": "Honeytoken interacted with — revoked by TPL-004"},
        ),
    ],
)

# TPL-005: Critical Asset Lateral Movement Advisory
_SYSTEM_TEMPLATES["TPL-005"] = _make_template(
    tpl_id="TPL-005",
    name="Critical Asset Lateral Movement Advisory",
    description="On graph-detected lateral movement path involving a critical asset: gather all context, add graph annotation, create advisory ticket.",
    trigger_domain=TriggerSourceDomain.SIEM,
    trigger_conditions=[
        ConditionRule(field="severity", operator=ConditionOperator.EQ, value="CRITICAL"),
        ConditionRule(field="confidence", operator=ConditionOperator.GTE, value=0.85),
    ],
    steps=[
        _make_step(
            "s1", "Read SIEM Context", AllowedActionType.READ_SIEM_CONTEXT, is_mutating=False, requires_approval=False
        ),
        _make_step(
            "s2",
            "Read Attack Paths",
            AllowedActionType.READ_GRAPH_ATTACK_PATHS,
            is_mutating=False,
            requires_approval=False,
        ),
        _make_step(
            "s3",
            "Add Lateral Movement Annotation",
            AllowedActionType.GRAPH_ADD_ANNOTATION,
            is_mutating=True,
            requires_approval=True,
            parameters={"label": "LATERAL_MOVEMENT_ADVISORY", "note": "Annotated by TPL-005"},
        ),
        _make_step(
            "s4",
            "Create ITSM Critical Advisory Ticket",
            AllowedActionType.CREATE_ITSM_ADVISORY_TICKET,
            is_mutating=True,
            requires_approval=True,
            parameters={"priority": "CRITICAL", "summary": "Lateral movement advisory — immediate analyst attention"},
        ),
    ],
)

# TPL-006: Multi-Domain Correlated Incident Enrichment
_SYSTEM_TEMPLATES["TPL-006"] = _make_template(
    tpl_id="TPL-006",
    name="Multi-Domain Correlated Incident Enrichment",
    description="Gather enrichment from SIEM, graph, and network for correlated incidents across multiple domains.",
    trigger_domain=TriggerSourceDomain.MANUAL,
    trigger_conditions=[],
    steps=[
        _make_step(
            "s1",
            "Read SIEM Incident Context",
            AllowedActionType.READ_SIEM_CONTEXT,
            is_mutating=False,
            requires_approval=False,
        ),
        _make_step(
            "s2",
            "Read Attack Path Graph",
            AllowedActionType.READ_GRAPH_ATTACK_PATHS,
            is_mutating=False,
            requires_approval=False,
        ),
        _make_step(
            "s3",
            "Read Network Investigation",
            AllowedActionType.READ_NETWORK_INVESTIGATION,
            is_mutating=False,
            requires_approval=False,
        ),
        _make_step(
            "s4",
            "Annotate SIEM with Enrichment Summary",
            AllowedActionType.SIEM_ANNOTATE_INCIDENT,
            is_mutating=True,
            requires_approval=True,
            parameters={"annotation": "Multi-domain enrichment complete — see advisory for details"},
        ),
    ],
)

# TPL-007: Analyst-Initiated Evidence Collection
_SYSTEM_TEMPLATES["TPL-007"] = _make_template(
    tpl_id="TPL-007",
    name="Analyst-Initiated Evidence Collection",
    description="Manual analyst-triggered evidence gather: collect SIEM context, attack paths, and network investigation for dossier creation.",
    trigger_domain=TriggerSourceDomain.MANUAL,
    trigger_conditions=[],
    steps=[
        _make_step(
            "s1", "Read SIEM Context", AllowedActionType.READ_SIEM_CONTEXT, is_mutating=False, requires_approval=False
        ),
        _make_step(
            "s2",
            "Read Attack Paths",
            AllowedActionType.READ_GRAPH_ATTACK_PATHS,
            is_mutating=False,
            requires_approval=False,
        ),
        _make_step(
            "s3",
            "Read Network Investigation",
            AllowedActionType.READ_NETWORK_INVESTIGATION,
            is_mutating=False,
            requires_approval=False,
        ),
    ],
)


# ---------------------------------------------------------------------------
# Template Registry Accessors
# ---------------------------------------------------------------------------


def get_all_templates() -> Dict[str, PlaybookDefinition]:
    """Return all system templates (read-only)."""
    return dict(_SYSTEM_TEMPLATES)


def get_template(tpl_id: str) -> Optional[PlaybookDefinition]:
    """Return a specific system template by ID, or None."""
    return _SYSTEM_TEMPLATES.get(tpl_id)


def instantiate_template(tpl_id: str, tenant_id: str, actor_email: str) -> PlaybookDefinition:
    """
    Create a tenant-specific draft copy of a system template.
    The copy is owned by the tenant, starts in DRAFT state, and can be customized.
    """
    template = _SYSTEM_TEMPLATES.get(tpl_id)
    if template is None:
        raise ValueError(f"System template '{tpl_id}' not found")

    new_id = str(uuid4())
    now = datetime.utcnow()

    return PlaybookDefinition(
        playbook_id=new_id,
        tenant_id=tenant_id,
        name=f"{template.name} (from {tpl_id})",
        description=template.description,
        version=1,
        lifecycle_state=PlaybookLifecycleState.DRAFT,
        steps=list(template.steps),
        trigger_domain=template.trigger_domain,
        trigger_conditions=list(template.trigger_conditions),
        is_system_template=False,
        template_id=tpl_id,
        created_by=actor_email,
        created_at=now,
        updated_at=now,
    )
