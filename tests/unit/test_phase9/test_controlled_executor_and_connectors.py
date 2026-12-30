"""Unit tests for ControlledExecutor, ConnectorRegistry, and SSRFGuard."""
import pytest

from backend.app.connectors.base import SSRFBlockedError, SSRFGuard
from backend.app.connectors.registry import connector_registry
from backend.app.models.orchestration import (
    AllowedActionType,
    ConditionEvaluationResult,
    ConditionMatchResult,
    ConnectorAuthMode,
    ConnectorDomain,
    PlaybookDefinition,
    PlaybookStep,
    RunStatus,
    TenantOrchestrationPolicy,
    TriggerEnvelope,
    TriggerSourceDomain,
)
from backend.app.services.approval_service import approval_service
from backend.app.services.controlled_executor import controlled_executor
from backend.app.services.dry_run_simulator import dry_run_simulator
from backend.app.services.orchestration_policy_service import orchestration_policy_service
from backend.app.services.playbook_service import playbook_service


@pytest.mark.asyncio
async def test_controlled_execution_and_emergency_halt():
    tenant = "t-exec"
    # Default policy blocks live execution
    pb = await playbook_service.create_playbook_draft(
        PlaybookDefinition(
            tenant_id=tenant,
            name="Safe Read + ITSM",
            steps=[
                PlaybookStep(step_id="s1", name="Read SIEM", action_type=AllowedActionType.READ_SIEM_CONTEXT, requires_approval=False),
                PlaybookStep(step_id="s2", name="ITSM Ticket", action_type=AllowedActionType.CREATE_ITSM_ADVISORY_TICKET, is_mutating=True, requires_approval=True),
            ],
        ),
        "analyst@aegis.local",
    )
    await playbook_service.publish_version(pb.playbook_id, tenant, "admin@aegis.local")

    trigger = TriggerEnvelope(
        tenant_id=tenant,
        source_domain=TriggerSourceDomain.MANUAL,
        source_event_id="ev-exec-1",
        payload_digest="3" * 64,
        is_authentic=True,
    )
    cond = ConditionEvaluationResult(
        trigger_id=trigger.trigger_id,
        playbook_id=pb.playbook_id,
        tenant_id=tenant,
        result=ConditionMatchResult.MATCHED,
        evidence_digest="4" * 64,
    )
    preview = await dry_run_simulator.simulate(trigger, pb, cond, tenant)
    app = await approval_service.request_approval(
        run_id=preview.run_id,
        plan_digest=preview.plan_digest,
        target_scope_summary="exec test",
        evidence_digest=preview.evidence_digest,
        requested_by="analyst@aegis.local",
        tenant_id=tenant,
    )
    await approval_service.decide_approval(
        app.approval_id, "operator@aegis.local", "op1", "approve", "ok", tenant
    )

    # Without enabling orchestration in policy -> PermissionError
    with pytest.raises(PermissionError):
        await controlled_executor.dispatch_run(preview.run_id, app.approval_id, tenant, "operator@aegis.local")

    # Enable orchestration + live mode
    await orchestration_policy_service.update_policy(
        tenant,
        TenantOrchestrationPolicy(
            tenant_id=tenant,
            orchestration_enabled=True,
            dry_run_only=False,
            allowed_action_types=[AllowedActionType.READ_SIEM_CONTEXT, AllowedActionType.CREATE_ITSM_ADVISORY_TICKET],
        ),
        "admin@aegis.local",
    )

    run = await controlled_executor.dispatch_run(preview.run_id, app.approval_id, tenant, "operator@aegis.local")
    assert run.status == RunStatus.SUCCEEDED
    assert len(run.step_attempts) == 2

    # Emergency halt disables orchestration
    await orchestration_policy_service.emergency_halt(tenant, "admin@aegis.local")
    assert await orchestration_policy_service.is_halt_active(tenant) is True


@pytest.mark.asyncio
async def test_ssrf_guard_and_connector_secret_masking():
    # IMDS and RFC1918 blocked
    for bad_url in [
        "http://169.254.169.254/latest/meta-data",
        "http://127.0.0.1:8080/admin",
        "http://10.0.0.5/api",
        "http://192.168.1.1/api",
        "https://localhost/hook",
    ]:
        with pytest.raises(SSRFBlockedError):
            SSRFGuard.validate_url(bad_url)

    conn = await connector_registry.register(
        tenant_id="t-conn",
        name="Mock ITSM",
        domain=ConnectorDomain.ITSM,
        auth_mode=ConnectorAuthMode.API_KEY,
        base_url="https://93.184.216.34/api",
        secret="super-secret-value-123",
        actor_email="admin@aegis.local",
    )
    # Secret must never appear in returned model
    dumped = conn.model_dump_json()
    assert "super-secret-value-123" not in dumped
    assert conn.is_stub is True

    # Cross-tenant lookup returns None
    assert await connector_registry.get_connector(conn.connector_id, "other-tenant") is None


@pytest.mark.asyncio
async def test_graph_add_annotation_handler_uses_asset_node_type():
    from backend.app.models.graph import GraphNodeType
    from backend.app.services.action_registry import action_registry
    from backend.app.services.security_graph_service import security_graph_service

    tenant = "t-graph-annot"
    handler = action_registry.get_handler(AllowedActionType.GRAPH_ADD_ANNOTATION)
    assert handler.is_mutating is True

    result = await handler.execute(
        tenant_id=tenant,
        parameters={
            "node_id": "asset-lateral-01",
            "label": "LATERAL_MOVEMENT_ADVISORY",
            "note": "Annotated by TPL-005",
        },
        actor_email="operator@aegis.local",
    )
    assert result["annotated"] is True
    assert result["node_id"] == "asset-lateral-01"
    assert result["label"] == "LATERAL_MOVEMENT_ADVISORY"

    node = security_graph_service.get_node("asset-lateral-01", tenant_id=tenant)
    assert node is not None
    assert node.node_type == GraphNodeType.ASSET
    assert node.properties["advisory_note"] == "Annotated by TPL-005"
    assert security_graph_service.get_node("asset-lateral-01", tenant_id="other-tenant") is None
