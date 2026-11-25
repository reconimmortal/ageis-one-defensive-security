"""Integration tests: end-to-end Phase 9 workflow across SIEM, Deception, Approvals, and Outcomes."""
import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from backend.app.db.migrations.manager import migration_manager
from backend.app.models.deception import HoneytokenCreateRequest, HoneytokenStatus, HoneytokenType
from backend.app.models.orchestration import (
    AllowedActionType,
    PlaybookDefinition,
    PlaybookStep,
    RunStatus,
    TenantOrchestrationPolicy,
)
from backend.app.services.approval_service import approval_service
from backend.app.services.condition_evaluator import condition_evaluator
from backend.app.services.controlled_executor import controlled_executor
from backend.app.services.deception_service import deception_service
from backend.app.services.dry_run_simulator import dry_run_simulator
from backend.app.services.orchestration_policy_service import orchestration_policy_service
from backend.app.services.outcome_service import outcome_service
from backend.app.services.playbook_service import playbook_service
from backend.app.services.trigger_intake_service import trigger_intake_service


@pytest_asyncio.fixture(autouse=True)
async def isolated_integration_db(monkeypatch):
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    await migration_manager.apply_phase9_migration(engine)
    session_factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

    import backend.app.db.session as db_session
    import backend.app.services.orchestration_policy_service as pol_svc
    import backend.app.services.playbook_service as pb_svc
    import backend.app.services.trigger_intake_service as trig_svc
    import backend.app.services.dry_run_simulator as dry_svc
    import backend.app.services.approval_service as app_svc
    import backend.app.services.controlled_executor as exec_svc
    import backend.app.connectors.registry as conn_reg
    import backend.app.services.outcome_service as out_svc

    for mod in (db_session, pol_svc, pb_svc, trig_svc, dry_svc, app_svc, exec_svc, conn_reg, out_svc):
        if hasattr(mod, "AsyncSessionLocal"):
            monkeypatch.setattr(mod, "AsyncSessionLocal", session_factory)

    yield engine
    await engine.dispose()


@pytest.mark.asyncio
async def test_end_to_end_deception_honeytoken_revocation_workflow():
    tenant = "tenant-e2e"

    # 1. Create a synthetic honeytoken in Phase 8.7 DeceptionService
    token = deception_service.create_honeytoken(
        tenant_id=tenant,
        request=HoneytokenCreateRequest(
            label="E2E Canary Key",
            token_type=HoneytokenType.AWS_KEY,
            decoy_location_hint="/etc/canary",
        ),
        user_id="analyst@aegis.local",
    )
    assert token.status == HoneytokenStatus.ACTIVE

    # 2. Configure tenant policy
    await orchestration_policy_service.update_policy(
        tenant,
        TenantOrchestrationPolicy(
            tenant_id=tenant,
            orchestration_enabled=True,
            dry_run_only=False,
            require_human_approval=True,
            require_sod=True,
            allowed_action_types=[
                AllowedActionType.READ_SIEM_CONTEXT,
                AllowedActionType.DECEPTION_REVOKE_HONEYTOKEN,
            ],
        ),
        "admin@aegis.local",
    )

    # 3. Create & publish playbook targeting the honeytoken
    pb = await playbook_service.create_playbook_draft(
        PlaybookDefinition(
            tenant_id=tenant,
            name="Revoke Triggered Honeytoken",
            steps=[
                PlaybookStep(step_id="s1", name="Read SIEM", action_type=AllowedActionType.READ_SIEM_CONTEXT, requires_approval=False),
                PlaybookStep(
                    step_id="s2",
                    name="Revoke Honeytoken",
                    action_type=AllowedActionType.DECEPTION_REVOKE_HONEYTOKEN,
                    parameters={"honeytoken_id": token.id},
                    is_mutating=True,
                    requires_approval=True,
                ),
            ],
        ),
        "analyst@aegis.local",
    )
    await playbook_service.publish_version(pb.playbook_id, tenant, "admin@aegis.local")

    # 4. Adapt deception interaction into trigger intake
    trig = trigger_intake_service.adapt_deception_interaction({
        "tenant_id": tenant,
        "interaction_id": "int-e2e-1",
        "honeytoken_id": token.id,
    })
    assert (await trigger_intake_service.submit_trigger(trig))["status"] == "QUEUED"

    # 5. Condition evaluation + Dry-run simulation
    cond = await condition_evaluator.evaluate(trig, pb, tenant)
    preview = await dry_run_simulator.simulate(trig, pb, cond, tenant)
    assert preview.is_simulated is True

    # 6. Human approval with SoD
    approval = await approval_service.request_approval(
        run_id=preview.run_id,
        plan_digest=preview.plan_digest,
        target_scope_summary="Revoke canary honeytoken",
        evidence_digest=preview.evidence_digest,
        requested_by="analyst@aegis.local",
        tenant_id=tenant,
    )
    await approval_service.decide_approval(
        approval.approval_id, "operator@aegis.local", "op-1", "approve", "Confirmed decoy hit", tenant
    )

    # 7. Controlled execution
    run = await controlled_executor.dispatch_run(preview.run_id, approval.approval_id, tenant, "operator@aegis.local")
    assert run.status == RunStatus.SUCCEEDED

    # Verify honeytoken was actually revoked in DeceptionService
    updated_token = deception_service.get_honeytoken(tenant, token.id)
    assert updated_token is not None
    assert updated_token.status == HoneytokenStatus.REVOKED

    # 8. Record outcome & generate signed dossier
    outcome = await outcome_service.record_outcome(run.run_id, tenant, "analyst@aegis.local", analyst_feedback="EFFECTIVE")
    assert outcome.steps_succeeded == 2
    dossier = await outcome_service.generate_report(run.run_id, tenant)
    assert "hmac_signature" in dossier
