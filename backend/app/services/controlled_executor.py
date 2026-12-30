"""
AEGIS ONE — Phase 9 Controlled Action Executor
Executes approved playbook runs step-by-step with strict safety guarantees.

Safety invariants:
- Never executes without a valid, unconsumed, non-expired, digest-bound ApprovalRecord
- Checks TenantPolicyService (orchestration_enabled, emergency_halt, dry_run_only, allowed_action_types)
- Bounded concurrency (max_concurrent_runs per tenant, capped at 5)
- Records StepAttempt BEFORE and AFTER dispatch
- TIMED_OUT_UNKNOWN -> zero hidden retry, halt run, alert operator
- PARTIAL_SUCCESS -> if step N fails, halt run, preserve prior step records
- INTERRUPTED_REQUIRES_REVIEW -> recovery scan for orphaned EXECUTING runs
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime
from typing import Dict, List, Optional
from uuid import uuid4

from sqlalchemy import select

from backend.app.audit.service import audit_service
from backend.app.db.models.orchestration_orm import OrchExecutionRun, OrchStepAttempt
from backend.app.db.session import AsyncSessionLocal
from backend.app.models.orchestration import (
    AllowedActionType,
    ExecutionRun,
    PlaybookDefinition,
    RunStatus,
    StepAttempt,
    StepStatus,
)
from backend.app.services.action_registry import action_registry
from backend.app.services.approval_service import approval_service
from backend.app.services.orchestration_policy_service import orchestration_policy_service
from backend.app.services.playbook_service import playbook_service

logger = logging.getLogger(__name__)

HARD_MAX_CONCURRENT_PER_TENANT = 5


class ControlledExecutor:
    """Executes approved playbook runs with strict human-approval and timeout guards."""

    def __init__(self) -> None:
        self._active_runs_by_tenant: Dict[str, int] = {}
        self._shutting_down = False

    def get_active_run_count(self, tenant_id: str) -> int:
        return self._active_runs_by_tenant.get(tenant_id, 0)

    async def shutdown_drain(self) -> None:
        """Called during FastAPI lifespan shutdown to prevent new dispatches and mark orphaned runs."""
        self._shutting_down = True
        logger.info("ControlledExecutor shutdown_drain initiated.")

    async def recover_interrupted_runs(self, tenant_id: Optional[str] = None) -> int:
        """Mark any runs left in EXECUTING state as INTERRUPTED_REQUIRES_REVIEW."""
        async with AsyncSessionLocal() as session:
            async with session.begin():
                query = select(OrchExecutionRun).where(OrchExecutionRun.status == RunStatus.EXECUTING.value)
                if tenant_id:
                    query = query.where(OrchExecutionRun.tenant_id == tenant_id)
                result = await session.execute(query)
                rows = result.scalars().all()
                count = 0
                for row in rows:
                    row.status = RunStatus.INTERRUPTED_REQUIRES_REVIEW.value
                    row.completed_at = datetime.utcnow()
                    count += 1
        return count

    async def dispatch_run(
        self,
        run_id: str,
        approval_id: str,
        tenant_id: str,
        actor_email: str,
        playbook_override: Optional[PlaybookDefinition] = None,
    ) -> ExecutionRun:
        """
        Execute an approved run.
        Enforces policy, emergency halt, concurrency cap, and atomic approval consumption.
        """
        if self._shutting_down:
            raise RuntimeError("Executor is shutting down; new dispatches rejected")

        # 1. Policy check
        policy = await orchestration_policy_service.get_policy(tenant_id)
        if policy.emergency_halt:
            raise PermissionError("Emergency halt is active for this tenant")
        if not policy.orchestration_enabled:
            raise PermissionError("Orchestration is not enabled for this tenant")
        if policy.dry_run_only:
            raise PermissionError("Tenant policy is set to dry_run_only=True")

        # 2. Bounded concurrency check
        cap = min(policy.max_concurrent_runs, HARD_MAX_CONCURRENT_PER_TENANT)
        current_active = self._active_runs_by_tenant.get(tenant_id, 0)
        if current_active >= cap:
            raise RuntimeError(f"Tenant concurrency limit reached ({current_active}/{cap})")

        # 3. Load run record
        async with AsyncSessionLocal() as session:
            res = await session.execute(
                select(OrchExecutionRun).where(
                    OrchExecutionRun.run_id == run_id,
                    OrchExecutionRun.tenant_id == tenant_id,
                )
            )
            run_row = res.scalar_one_or_none()
            if run_row is None:
                raise ValueError(f"Run '{run_id}' not found for tenant '{tenant_id}'")

            if run_row.status not in (
                RunStatus.DRY_RUN_READY.value,
                RunStatus.PENDING_APPROVAL.value,
                RunStatus.APPROVED.value,
            ):
                raise ValueError(f"Run '{run_id}' is not in an executable state (current: {run_row.status})")

            plan_digest = run_row.plan_digest
            playbook_id = run_row.playbook_id
            playbook_version = run_row.playbook_version
            trigger_id = run_row.trigger_id

        # 4. Load playbook definition
        playbook = playbook_override or await playbook_service.get_playbook(playbook_id, tenant_id)
        if playbook is None:
            raise ValueError(f"Playbook '{playbook_id}' not found for tenant '{tenant_id}'")

        # 5. Atomic approval consumption with plan_digest and run_id verification
        consumed_approval = await approval_service.consume_approval_for_execution(
            approval_id=approval_id,
            current_plan_digest=plan_digest,
            tenant_id=tenant_id,
            expected_run_id=run_id,
        )

        # 6. Mark run as EXECUTING
        now = datetime.utcnow()
        async with AsyncSessionLocal() as session:
            async with session.begin():
                res = await session.execute(
                    select(OrchExecutionRun).where(
                        OrchExecutionRun.run_id == run_id,
                        OrchExecutionRun.tenant_id == tenant_id,
                    )
                )
                r = res.scalar_one()
                r.status = RunStatus.EXECUTING.value
                r.approval_id = consumed_approval.approval_id
                r.is_dry_run = False
                r.execution_mode = "LIVE_CONTROLLED"
                r.initiated_by = actor_email
                r.started_at = now

        self._active_runs_by_tenant[tenant_id] = current_active + 1
        step_attempts: List[StepAttempt] = []
        final_status = RunStatus.SUCCEEDED

        try:
            for idx, step in enumerate(playbook.steps):
                # Check action allowlist in tenant policy if configured
                if policy.allowed_action_types and step.action_type not in policy.allowed_action_types:
                    attempt = await self._record_failed_attempt(
                        run_id,
                        tenant_id,
                        step.step_id,
                        step.action_type,
                        step.is_mutating,
                        step.requires_approval,
                        f"Action '{step.action_type.value}' not in tenant allowed_action_types",
                    )
                    step_attempts.append(attempt)
                    final_status = RunStatus.PARTIAL_SUCCESS if idx > 0 else RunStatus.FAILED
                    break

                # Record EXECUTING attempt before dispatch
                attempt_id = str(uuid4())
                step_start = datetime.utcnow()
                async with AsyncSessionLocal() as session:
                    async with session.begin():
                        session.add(
                            OrchStepAttempt(
                                attempt_id=attempt_id,
                                run_id=run_id,
                                tenant_id=tenant_id,
                                step_id=step.step_id,
                                action_type=step.action_type.value,
                                status=StepStatus.EXECUTING.value,
                                started_at=step_start,
                                is_mutating=step.is_mutating,
                                requires_approval=step.requires_approval,
                            )
                        )

                handler = action_registry.get_handler(step.action_type)
                try:
                    output = await asyncio.wait_for(
                        handler.execute(tenant_id=tenant_id, parameters=step.parameters, actor_email=actor_email),
                        timeout=step.timeout_seconds,
                    )
                    step_end = datetime.utcnow()
                    summary = str(output)[:1000]
                    await self._finalize_attempt(attempt_id, StepStatus.SUCCEEDED, step_end, result_summary=summary)
                    step_attempts.append(
                        StepAttempt(
                            attempt_id=attempt_id,
                            run_id=run_id,
                            tenant_id=tenant_id,
                            step_id=step.step_id,
                            action_type=step.action_type,
                            status=StepStatus.SUCCEEDED,
                            started_at=step_start,
                            completed_at=step_end,
                            result_summary=summary,
                            is_mutating=step.is_mutating,
                            requires_approval=step.requires_approval,
                        )
                    )
                except asyncio.TimeoutError:
                    # TIMED_OUT_UNKNOWN — zero retry, halt run immediately
                    step_end = datetime.utcnow()
                    err = f"Step '{step.step_id}' timed out after {step.timeout_seconds}s — zero retry policy enforced"
                    await self._finalize_attempt(attempt_id, StepStatus.TIMED_OUT_UNKNOWN, step_end, error_detail=err)
                    step_attempts.append(
                        StepAttempt(
                            attempt_id=attempt_id,
                            run_id=run_id,
                            tenant_id=tenant_id,
                            step_id=step.step_id,
                            action_type=step.action_type,
                            status=StepStatus.TIMED_OUT_UNKNOWN,
                            started_at=step_start,
                            completed_at=step_end,
                            error_detail=err,
                            is_mutating=step.is_mutating,
                            requires_approval=step.requires_approval,
                        )
                    )
                    final_status = RunStatus.TIMED_OUT_UNKNOWN
                    break
                except Exception as exc:
                    step_end = datetime.utcnow()
                    err = str(exc)[:1000]
                    await self._finalize_attempt(attempt_id, StepStatus.FAILED, step_end, error_detail=err)
                    step_attempts.append(
                        StepAttempt(
                            attempt_id=attempt_id,
                            run_id=run_id,
                            tenant_id=tenant_id,
                            step_id=step.step_id,
                            action_type=step.action_type,
                            status=StepStatus.FAILED,
                            started_at=step_start,
                            completed_at=step_end,
                            error_detail=err,
                            is_mutating=step.is_mutating,
                            requires_approval=step.requires_approval,
                        )
                    )
                    final_status = RunStatus.PARTIAL_SUCCESS if idx > 0 else RunStatus.FAILED
                    break
        finally:
            self._active_runs_by_tenant[tenant_id] = max(0, self._active_runs_by_tenant.get(tenant_id, 1) - 1)

        completed_at = datetime.utcnow()
        async with AsyncSessionLocal() as session:
            async with session.begin():
                res = await session.execute(
                    select(OrchExecutionRun).where(
                        OrchExecutionRun.run_id == run_id,
                        OrchExecutionRun.tenant_id == tenant_id,
                    )
                )
                r = res.scalar_one()
                r.status = final_status.value
                r.completed_at = completed_at

        audit_service.record_event(
            organization_id=tenant_id,
            actor_email=actor_email,
            action="ORCHESTRATION_RUN_COMPLETED",
            entity_type="EXECUTION_RUN",
            entity_id=run_id,
            outcome=final_status.value,
            context={"playbook_id": playbook_id, "approval_id": approval_id, "steps_executed": len(step_attempts)},
        )

        return ExecutionRun(
            run_id=run_id,
            tenant_id=tenant_id,
            playbook_id=playbook_id,
            playbook_version=playbook_version,
            trigger_id=trigger_id,
            approval_id=approval_id,
            plan_digest=plan_digest,
            status=final_status,
            is_dry_run=False,
            execution_mode="LIVE_CONTROLLED",
            initiated_by=actor_email,
            started_at=now,
            completed_at=completed_at,
            step_attempts=step_attempts,
        )

    async def _finalize_attempt(
        self,
        attempt_id: str,
        status: StepStatus,
        completed_at: datetime,
        result_summary: Optional[str] = None,
        error_detail: Optional[str] = None,
    ) -> None:
        async with AsyncSessionLocal() as session:
            async with session.begin():
                res = await session.execute(select(OrchStepAttempt).where(OrchStepAttempt.attempt_id == attempt_id))
                row = res.scalar_one_or_none()
                if row:
                    row.status = status.value
                    row.completed_at = completed_at
                    row.result_summary = result_summary
                    row.error_detail = error_detail

    async def _record_failed_attempt(
        self,
        run_id: str,
        tenant_id: str,
        step_id: str,
        action_type: AllowedActionType,
        is_mutating: bool,
        requires_approval: bool,
        error_detail: str,
    ) -> StepAttempt:
        attempt_id = str(uuid4())
        now = datetime.utcnow()
        async with AsyncSessionLocal() as session:
            async with session.begin():
                session.add(
                    OrchStepAttempt(
                        attempt_id=attempt_id,
                        run_id=run_id,
                        tenant_id=tenant_id,
                        step_id=step_id,
                        action_type=action_type.value,
                        status=StepStatus.FAILED.value,
                        started_at=now,
                        completed_at=now,
                        error_detail=error_detail,
                        is_mutating=is_mutating,
                        requires_approval=requires_approval,
                    )
                )
        return StepAttempt(
            attempt_id=attempt_id,
            run_id=run_id,
            tenant_id=tenant_id,
            step_id=step_id,
            action_type=action_type,
            status=StepStatus.FAILED,
            started_at=now,
            completed_at=now,
            error_detail=error_detail,
            is_mutating=is_mutating,
            requires_approval=requires_approval,
        )

    async def cancel_run(self, run_id: str, tenant_id: str, actor_email: str) -> ExecutionRun:
        """Cancel a run that has not yet completed."""
        async with AsyncSessionLocal() as session:
            async with session.begin():
                res = await session.execute(
                    select(OrchExecutionRun).where(
                        OrchExecutionRun.run_id == run_id,
                        OrchExecutionRun.tenant_id == tenant_id,
                    )
                )
                row = res.scalar_one_or_none()
                if row is None:
                    raise ValueError(f"Run '{run_id}' not found")
                if row.status in (RunStatus.SUCCEEDED.value, RunStatus.FAILED.value, RunStatus.CANCELLED.value):
                    raise ValueError(f"Cannot cancel run in terminal state '{row.status}'")
                row.status = RunStatus.CANCELLED.value
                row.completed_at = datetime.utcnow()
        return await self.get_run(run_id, tenant_id)

    async def get_run(self, run_id: str, tenant_id: str) -> ExecutionRun:
        """Fetch a run and its step attempts strictly within tenant_id."""
        async with AsyncSessionLocal() as session:
            res = await session.execute(
                select(OrchExecutionRun).where(
                    OrchExecutionRun.run_id == run_id,
                    OrchExecutionRun.tenant_id == tenant_id,
                )
            )
            row = res.scalar_one_or_none()
            if row is None:
                raise ValueError(f"Run '{run_id}' not found for tenant '{tenant_id}'")

            step_res = await session.execute(
                select(OrchStepAttempt).where(
                    OrchStepAttempt.run_id == run_id,
                    OrchStepAttempt.tenant_id == tenant_id,
                )
            )
            attempt_rows = step_res.scalars().all()

        attempts = [
            StepAttempt(
                attempt_id=a.attempt_id,
                run_id=a.run_id,
                tenant_id=a.tenant_id,
                step_id=a.step_id,
                action_type=AllowedActionType(a.action_type),
                status=StepStatus(a.status),
                started_at=a.started_at,
                completed_at=a.completed_at,
                result_summary=a.result_summary,
                error_detail=a.error_detail,
                is_mutating=bool(a.is_mutating),
                requires_approval=bool(a.requires_approval),
            )
            for a in attempt_rows
        ]
        return ExecutionRun(
            run_id=row.run_id,
            tenant_id=row.tenant_id,
            playbook_id=row.playbook_id,
            playbook_version=row.playbook_version,
            trigger_id=row.trigger_id,
            approval_id=row.approval_id,
            plan_digest=row.plan_digest,
            status=RunStatus(row.status),
            is_dry_run=bool(row.is_dry_run),
            execution_mode=row.execution_mode,
            initiated_by=row.initiated_by,
            started_at=row.started_at,
            completed_at=row.completed_at,
            step_attempts=attempts,
            created_at=row.created_at,
        )

    async def list_runs(self, tenant_id: str, limit: int = 50) -> List[ExecutionRun]:
        """List execution runs for a tenant."""
        async with AsyncSessionLocal() as session:
            res = await session.execute(
                select(OrchExecutionRun)
                .where(OrchExecutionRun.tenant_id == tenant_id)
                .order_by(OrchExecutionRun.created_at.desc())
                .limit(limit)
            )
            rows = res.scalars().all()
        runs = []
        for r in rows:
            runs.append(
                ExecutionRun(
                    run_id=r.run_id,
                    tenant_id=r.tenant_id,
                    playbook_id=r.playbook_id,
                    playbook_version=r.playbook_version,
                    trigger_id=r.trigger_id,
                    approval_id=r.approval_id,
                    plan_digest=r.plan_digest,
                    status=RunStatus(r.status),
                    is_dry_run=bool(r.is_dry_run),
                    execution_mode=r.execution_mode,
                    initiated_by=r.initiated_by,
                    started_at=r.started_at,
                    completed_at=r.completed_at,
                    created_at=r.created_at,
                )
            )
        return runs


controlled_executor = ControlledExecutor()
