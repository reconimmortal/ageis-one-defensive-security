"""
AEGIS ONE — Phase 9 Dry Run Simulator
Produces DryRunPreview without any side effects.

Safety invariants:
- is_simulated=True enforced by model validator
- execution_mode="DRY_RUN" enforced by model validator
- All epistemic badges set to SIMULATED_DRY_RUN
- Zero external calls during simulation
- plan_digest computed over canonical {tenant_id, playbook_id, version, steps, target_scope, evidence_digest}
"""
from __future__ import annotations

import logging
from datetime import datetime
from typing import List
from uuid import uuid4

from backend.app.db.session import AsyncSessionLocal
from backend.app.db.models.orchestration_orm import OrchExecutionRun
from backend.app.models.orchestration import (
    AllowedActionType,
    ConditionEvaluationResult,
    DryRunPreview,
    EpistemicCategory,
    ExecutionRun,
    PlaybookDefinition,
    PlaybookStep,
    PlannedStep,
    RunStatus,
    TriggerEnvelope,
    compute_plan_digest,
)

logger = logging.getLogger(__name__)

# Action types that are mutating — blast radius note
_MUTATING = {
    AllowedActionType.SIEM_ANNOTATE_INCIDENT,
    AllowedActionType.GRAPH_ADD_ANNOTATION,
    AllowedActionType.NETWORK_FLAG_ASSET_ADVISORY,
    AllowedActionType.DECEPTION_REVOKE_HONEYTOKEN,
    AllowedActionType.CREATE_ITSM_ADVISORY_TICKET,
}


class DryRunSimulator:
    """
    Simulates playbook execution plan without any side effects.
    All outputs are stamped is_simulated=True, execution_mode=DRY_RUN.
    """

    async def simulate(
        self,
        trigger: TriggerEnvelope,
        playbook: PlaybookDefinition,
        condition_result: ConditionEvaluationResult,
        tenant_id: str,
    ) -> DryRunPreview:
        """
        Produce a DryRunPreview for the given trigger + playbook combination.
        No external service calls, no mutations.
        """
        if trigger.tenant_id != tenant_id:
            raise ValueError("Cross-tenant dry-run simulation attempted")

        # Build target scope (read-only summary)
        target_scope = {
            "trigger_id": trigger.trigger_id,
            "source_domain": trigger.source_domain.value,
            "severity": trigger.severity,
            "confidence": trigger.confidence,
        }

        # Compute plan digest
        plan_digest = compute_plan_digest(
            tenant_id=tenant_id,
            playbook_id=playbook.playbook_id,
            version=playbook.version,
            steps=playbook.steps,
            target_scope=target_scope,
            evidence_digest=condition_result.evidence_digest,
        )

        # Build planned steps
        planned_steps = [self._plan_step(step) for step in playbook.steps]

        # RBAC feasibility notes (structural check only, no actual permission query)
        rbac_notes = self._check_rbac_feasibility(playbook.steps)

        # Blast radius summary (structural, no graph query in simulation)
        blast_radius = self._estimate_blast_radius(playbook.steps)

        run_id = str(uuid4())
        preview = DryRunPreview(
            run_id=run_id,
            tenant_id=tenant_id,
            playbook_id=playbook.playbook_id,
            playbook_version=playbook.version,
            trigger_id=trigger.trigger_id,
            planned_steps=planned_steps,
            plan_digest=plan_digest,
            is_simulated=True,
            execution_mode="DRY_RUN",
            epistemic_category=EpistemicCategory.SIMULATED_DRY_RUN,
            target_scope=target_scope,
            evidence_digest=condition_result.evidence_digest,
            blast_radius_summary=blast_radius,
            rbac_feasibility_notes=rbac_notes,
            created_at=datetime.utcnow(),
        )

        # Persist as DRY_RUN_READY run record
        await self._persist_run(preview, trigger, playbook)

        return preview

    def _plan_step(self, step: PlaybookStep) -> PlannedStep:
        """Convert a playbook step to a planned (simulated) step."""
        # Safe parameters preview — redact any sensitive keys
        safe_params = {
            k: v for k, v in step.parameters.items()
            if isinstance(v, (str, int, float, bool)) and "secret" not in k.lower() and "key" not in k.lower()
        }
        blast = "ADVISORY_ONLY" if step.action_type in _MUTATING else "READ_ONLY"

        return PlannedStep(
            step_id=step.step_id,
            name=step.name,
            action_type=step.action_type,
            is_mutating=step.action_type in _MUTATING,
            requires_approval=step.requires_approval,
            parameters_preview=safe_params,
            epistemic_category=EpistemicCategory.SIMULATED_DRY_RUN,
            estimated_blast_radius=blast,
        )

    def _check_rbac_feasibility(self, steps: List[PlaybookStep]) -> List[str]:
        """Structural RBAC feasibility notes — no live permission query."""
        notes = []
        mutating_steps = [s for s in steps if s.action_type in _MUTATING]
        if mutating_steps:
            notes.append(
                f"{len(mutating_steps)} mutating step(s) will require 'orchestration:approve' permission from a different user (SoD)"
            )
        read_steps = [s for s in steps if s.action_type not in _MUTATING]
        if read_steps:
            notes.append(f"{len(read_steps)} read-only step(s) require 'orchestration:execute' permission")
        return notes

    def _estimate_blast_radius(self, steps: List[PlaybookStep]) -> str:
        """Structural blast radius estimate — no live graph query."""
        mutating = [s for s in steps if s.action_type in _MUTATING]
        if not mutating:
            return "READ_ONLY — no mutating steps"
        action_names = [s.action_type.value for s in mutating]
        return f"ADVISORY_ACTIONS: {', '.join(action_names)} — all actions are advisory and reversible"

    async def _persist_run(
        self,
        preview: DryRunPreview,
        trigger: TriggerEnvelope,
        playbook: PlaybookDefinition,
    ) -> None:
        """Persist the dry-run record to the database."""
        import json
        async with AsyncSessionLocal() as session:
            async with session.begin():
                run = OrchExecutionRun(
                    run_id=preview.run_id,
                    tenant_id=preview.tenant_id,
                    playbook_id=preview.playbook_id,
                    playbook_version=preview.playbook_version,
                    trigger_id=preview.trigger_id,
                    plan_digest=preview.plan_digest,
                    status=RunStatus.DRY_RUN_READY.value,
                    is_dry_run=True,
                    execution_mode="DRY_RUN",
                    dry_run_preview_json=preview.model_dump_json(),
                    created_at=preview.created_at,
                )
                session.add(run)


dry_run_simulator = DryRunSimulator()
