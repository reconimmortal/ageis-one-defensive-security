"""Unit tests for DryRunSimulator and ApprovalService."""
import asyncio

import pytest

from backend.app.models.orchestration import (
    AllowedActionType,
    ApprovalStatus,
    ConditionEvaluationResult,
    ConditionMatchResult,
    PlaybookDefinition,
    PlaybookStep,
    TenantOrchestrationPolicy,
    TriggerEnvelope,
    TriggerSourceDomain,
)
from backend.app.services.approval_service import approval_service
from backend.app.services.controlled_executor import controlled_executor
from backend.app.services.dry_run_simulator import dry_run_simulator
from backend.app.services.orchestration_policy_service import orchestration_policy_service
from backend.app.services.playbook_service import playbook_service
from backend.app.services.playbook_templates import get_template


@pytest.mark.asyncio
async def test_dry_run_and_approval_sod_and_digest_binding():
    tpl = get_template("TPL-001")
    assert tpl is not None

    trigger = TriggerEnvelope(
        tenant_id="t1",
        source_domain=TriggerSourceDomain.SIEM,
        source_event_id="ev-100",
        payload_digest="1" * 64,
        severity="HIGH",
        confidence=0.9,
        is_authentic=True,
    )
    cond = ConditionEvaluationResult(
        trigger_id=trigger.trigger_id,
        playbook_id=tpl.playbook_id,
        tenant_id="t1",
        result=ConditionMatchResult.MATCHED,
        evidence_digest="2" * 64,
    )
    preview = await dry_run_simulator.simulate(trigger, tpl, cond, "t1")
    assert preview.is_simulated is True
    assert preview.execution_mode == "DRY_RUN"
    assert len(preview.planned_steps) == 3

    app = await approval_service.request_approval(
        run_id=preview.run_id,
        plan_digest=preview.plan_digest,
        target_scope_summary="test scope",
        evidence_digest=preview.evidence_digest,
        requested_by="analyst@aegis.local",
        tenant_id="t1",
    )
    assert app.status == ApprovalStatus.PENDING

    # Self-approval blocked by SoD
    with pytest.raises(PermissionError, match="Separation of duties"):
        await approval_service.decide_approval(
            approval_id=app.approval_id,
            approver_email="analyst@aegis.local",
            approver_id="u1",
            decision="approve",
            reason="self",
            tenant_id="t1",
            require_sod=True,
        )

    # Distinct operator approves
    approved = await approval_service.decide_approval(
        approval_id=app.approval_id,
        approver_email="operator@aegis.local",
        approver_id="u2",
        decision="approve",
        reason="verified",
        tenant_id="t1",
        require_sod=True,
    )
    assert approved.status == ApprovalStatus.APPROVED

    # Tampered digest rejected
    with pytest.raises(ValueError, match="APPROVAL_DIGEST_MISMATCH"):
        await approval_service.consume_approval_for_execution(app.approval_id, "f" * 64, "t1")

    # Valid digest consumes atomically (single-use)
    consumed = await approval_service.consume_approval_for_execution(app.approval_id, preview.plan_digest, "t1")
    assert consumed.status == ApprovalStatus.CONSUMED

    # Reuse fails
    with pytest.raises(ValueError, match="not APPROVED"):
        await approval_service.consume_approval_for_execution(app.approval_id, preview.plan_digest, "t1")


@pytest.mark.asyncio
async def test_concurrent_approval_consumption_allows_only_one():
    app = await approval_service.request_approval(
        run_id="run-race-1",
        plan_digest="a" * 64,
        target_scope_summary="race test",
        evidence_digest="b" * 64,
        requested_by="analyst@aegis.local",
        tenant_id="t-race",
    )
    await approval_service.decide_approval(
        app.approval_id, "operator@aegis.local", "op1", "approve", "ok", "t-race"
    )

    results = await asyncio.gather(
        approval_service.consume_approval_for_execution(app.approval_id, "a" * 64, "t-race", expected_run_id="run-race-1"),
        approval_service.consume_approval_for_execution(app.approval_id, "a" * 64, "t-race", expected_run_id="run-race-1"),
        return_exceptions=True,
    )
    successes = [r for r in results if not isinstance(r, Exception)]
    failures = [r for r in results if isinstance(r, Exception)]
    assert len(successes) == 1
    assert len(failures) == 1


@pytest.mark.asyncio
async def test_approval_bound_to_specific_run_id_even_with_identical_plan_digest():
    tenant = "t-runbind"
    await orchestration_policy_service.update_policy(
        tenant,
        TenantOrchestrationPolicy(
            tenant_id=tenant,
            orchestration_enabled=True,
            dry_run_only=False,
            allowed_action_types=[AllowedActionType.READ_SIEM_CONTEXT],
        ),
        "admin@aegis.local",
    )
    pb = await playbook_service.create_playbook_draft(
        PlaybookDefinition(
            tenant_id=tenant,
            name="Run Binding Test",
            steps=[PlaybookStep(step_id="s1", name="Read", action_type=AllowedActionType.READ_SIEM_CONTEXT, requires_approval=False)],
        ),
        "analyst@aegis.local",
    )
    trigger = TriggerEnvelope(
        tenant_id=tenant,
        source_domain=TriggerSourceDomain.MANUAL,
        source_event_id="ev-bind",
        payload_digest="c" * 64,
        is_authentic=True,
    )
    cond = ConditionEvaluationResult(
        trigger_id=trigger.trigger_id,
        playbook_id=pb.playbook_id,
        tenant_id=tenant,
        result=ConditionMatchResult.MATCHED,
        evidence_digest="d" * 64,
    )
    run_a = await dry_run_simulator.simulate(trigger, pb, cond, tenant)
    run_b = await dry_run_simulator.simulate(trigger, pb, cond, tenant)
    assert run_a.run_id != run_b.run_id
    assert run_a.plan_digest == run_b.plan_digest

    app_a = await approval_service.request_approval(
        run_id=run_a.run_id,
        plan_digest=run_a.plan_digest,
        target_scope_summary="run A",
        evidence_digest=run_a.evidence_digest,
        requested_by="analyst@aegis.local",
        tenant_id=tenant,
    )
    await approval_service.decide_approval(
        app_a.approval_id, "operator@aegis.local", "op1", "approve", "for A only", tenant
    )

    # Attempting to use run A's approval to execute run B must fail before dispatch
    with pytest.raises(ValueError, match="APPROVAL_RUN_MISMATCH"):
        await controlled_executor.dispatch_run(run_b.run_id, app_a.approval_id, tenant, "operator@aegis.local")


def test_dry_run_preview_invariant_enforced_including_python_o():
    import subprocess
    import sys

    from pydantic import ValidationError

    from backend.app.models.orchestration import DryRunPreview

    valid = DryRunPreview(
        trigger_id="trig-1",
        playbook_id="pb-1",
        playbook_version=1,
        tenant_id="t1",
        plan_digest="a" * 64,
    )
    assert valid.is_simulated is True
    assert valid.execution_mode == "DRY_RUN"

    with pytest.raises(ValidationError, match="is_simulated=True"):
        DryRunPreview(
            trigger_id="trig-1",
            playbook_id="pb-1",
            playbook_version=1,
            tenant_id="t1",
            plan_digest="a" * 64,
            is_simulated=False,
        )

    with pytest.raises(ValidationError, match="execution_mode=DRY_RUN"):
        DryRunPreview(
            trigger_id="trig-1",
            playbook_id="pb-1",
            playbook_version=1,
            tenant_id="t1",
            plan_digest="a" * 64,
            execution_mode="LIVE",
        )

    proc = subprocess.run(  # noqa: S603  # safe static call – no external input
        [
            sys.executable,
            "-O",
            "-c",
            (
                "from backend.app.models.orchestration import DryRunPreview; "
                "DryRunPreview(trigger_id='t', playbook_id='p', playbook_version=1, "
                "tenant_id='t1', plan_digest='a'*64, is_simulated=False)"
            ),
        ],
        capture_output=True,
        text=True,
        check=False,  # noqa: S603 – safe static subprocess call in test
    )
    assert proc.returncode != 0
    assert "is_simulated=True" in proc.stderr
