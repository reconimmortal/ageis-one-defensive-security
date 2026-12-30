"""AEGIS ONE — Module 19: Incident Response Lab Service.

Structured, tenant-scoped, recommendation-only incident response lifecycle.
Sensitive containment actions require explicit Human-in-the-Loop approval.
Zero autonomous firewall, routing, isolation, or credential changes.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, Field

IRState = Literal[
    "NEW",
    "TRIAGED",
    "INVESTIGATING",
    "CONTAINMENT_PENDING",
    "CONTAINED",
    "RECOVERY",
    "CLOSED",
]
IRSeverity = Literal["low", "medium", "high", "critical"]

_ALLOWED_TRANSITIONS: Dict[IRState, set[IRState]] = {
    "NEW": {"TRIAGED", "CLOSED"},
    "TRIAGED": {"INVESTIGATING", "CLOSED"},
    "INVESTIGATING": {"CONTAINMENT_PENDING", "RECOVERY", "CLOSED"},
    "CONTAINMENT_PENDING": {"CONTAINED", "INVESTIGATING"},
    "CONTAINED": {"RECOVERY"},
    "RECOVERY": {"CLOSED", "INVESTIGATING"},
    "CLOSED": set(),
}


class IRTimelineEntry(BaseModel):
    timestamp: str
    actor: str
    action: str
    note: str


class IRIncident(BaseModel):
    incident_id: str
    tenant_id: str
    title: str
    severity: IRSeverity
    state: IRState
    affected_assets: List[str]
    iocs: List[str]
    mitre_techniques: List[str]
    containment_recommendation: str
    hitl_approval_required: bool = True
    hitl_approved: bool = False
    timeline: List[IRTimelineEntry] = Field(default_factory=list)
    created_at: str
    updated_at: str


class CreateIRIncidentRequest(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    severity: IRSeverity = "medium"
    affected_assets: List[str] = Field(default_factory=list)
    iocs: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    containment_recommendation: str = Field(
        default="Recommendation-only: verify evidence and obtain HITL approval before containment.",
        max_length=1000,
    )


class IRLabService:
    def __init__(self) -> None:
        self._incidents: Dict[str, Dict[str, IRIncident]] = {}

    def create_incident(self, tenant_id: str, actor: str, req: CreateIRIncidentRequest) -> IRIncident:
        now = datetime.now(timezone.utc).isoformat()
        inc = IRIncident(
            incident_id=str(uuid.uuid4()),
            tenant_id=tenant_id,
            title=req.title,
            severity=req.severity,
            state="NEW",
            affected_assets=req.affected_assets,
            iocs=req.iocs,
            mitre_techniques=req.mitre_techniques,
            containment_recommendation=req.containment_recommendation,
            hitl_approval_required=True,
            hitl_approved=False,
            timeline=[IRTimelineEntry(timestamp=now, actor=actor, action="created", note="Incident created.")],
            created_at=now,
            updated_at=now,
        )
        self._incidents.setdefault(tenant_id, {})[inc.incident_id] = inc
        return inc

    def list_incidents(self, tenant_id: str) -> List[IRIncident]:
        return list(self._incidents.get(tenant_id, {}).values())

    def get_incident(self, tenant_id: str, incident_id: str) -> Optional[IRIncident]:
        return self._incidents.get(tenant_id, {}).get(incident_id)

    def transition(
        self,
        tenant_id: str,
        incident_id: str,
        target_state: IRState,
        actor: str,
        note: str = "",
        hitl_approved: bool = False,
    ) -> IRIncident:
        inc = self.get_incident(tenant_id, incident_id)
        if not inc:
            raise KeyError("Incident not found.")
        if target_state not in _ALLOWED_TRANSITIONS[inc.state]:
            raise ValueError(f"Invalid transition from {inc.state} to {target_state}.")
        if target_state == "CONTAINED" and not (inc.hitl_approved or hitl_approved):
            raise PermissionError("Human-in-the-Loop approval is required before transitioning to CONTAINED.")

        now = datetime.now(timezone.utc).isoformat()
        inc.state = target_state
        if hitl_approved:
            inc.hitl_approved = True
        inc.updated_at = now
        inc.timeline.append(
            IRTimelineEntry(
                timestamp=now,
                actor=actor,
                action=f"transition:{target_state}",
                note=note or f"State changed to {target_state}.",
            )
        )
        return inc


ir_lab_service = IRLabService()
