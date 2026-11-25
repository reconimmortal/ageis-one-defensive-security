"""Unit tests for OutcomeService: signed dossiers, CSV formula safety, tenant isolation."""
import pytest

from backend.app.models.orchestration import (
    ConditionEvaluationResult,
    ConditionMatchResult,
    TriggerEnvelope,
    TriggerSourceDomain,
)
from backend.app.services.dry_run_simulator import dry_run_simulator
from backend.app.services.outcome_service import outcome_service
from backend.app.services.playbook_templates import get_template


@pytest.mark.asyncio
async def test_outcome_csv_sanitization_and_signed_dossier():
    tpl = get_template("TPL-007")
    assert tpl is not None
    trigger = TriggerEnvelope(
        tenant_id="t-out",
        source_domain=TriggerSourceDomain.MANUAL,
        source_event_id="ev-out-1",
        payload_digest="7" * 64,
        is_authentic=True,
    )
    cond = ConditionEvaluationResult(
        trigger_id=trigger.trigger_id,
        playbook_id=tpl.playbook_id,
        tenant_id="t-out",
        result=ConditionMatchResult.MATCHED,
        evidence_digest="8" * 64,
    )
    preview = await dry_run_simulator.simulate(trigger, tpl, cond, "t-out")

    outcome = await outcome_service.record_outcome(
        run_id=preview.run_id,
        tenant_id="t-out",
        actor_email="analyst@aegis.local",
        analyst_feedback="=CMD|'/C calc'!A0",
        analyst_notes="+SUM(1,2) injection test",
    )
    assert outcome.dossier_digest is not None

    csv_text = await outcome_service.export_csv("t-out")
    # Formula injection neutralized with leading quote
    assert "'=CMD" in csv_text
    assert "'+SUM" in csv_text

    # Cross-tenant isolation
    assert await outcome_service.get_outcome(preview.run_id, "other-tenant") is None

    dossier = await outcome_service.generate_report(preview.run_id, "t-out")
    assert "hmac_signature" in dossier
    html_doc = await outcome_service.export_html(preview.run_id, "t-out")
    assert "AEGIS ONE Orchestration Evidence Dossier" in html_doc
