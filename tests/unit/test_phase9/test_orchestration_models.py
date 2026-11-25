"""Unit tests for Phase 9 Pydantic models, enums, and safety invariants."""
import pytest
from pydantic import ValidationError

from backend.app.models.orchestration import (
    AllowedActionType,
    DryRunPreview,
    PlaybookDefinition,
    PlaybookStep,
    TenantOrchestrationPolicy,
    compute_plan_digest,
)


def test_allowed_action_type_allowlist_size():
    assert len(AllowedActionType) == 8


def test_extra_fields_forbidden():
    with pytest.raises(ValidationError):
        TenantOrchestrationPolicy(tenant_id="t1", unexpected_field="evil")


def test_step_rejects_unlisted_action():
    with pytest.raises(ValidationError):
        PlaybookStep(
            step_id="s1",
            name="Arbitrary Shell",
            action_type="SHELL_EXEC",
        )


def test_playbook_max_steps_enforced():
    steps = [
        PlaybookStep(step_id=f"s{i}", name=f"Step {i}", action_type=AllowedActionType.READ_SIEM_CONTEXT)
        for i in range(21)
    ]
    with pytest.raises(ValidationError):
        PlaybookDefinition(tenant_id="t1", name="Too many steps", steps=steps)


def test_dry_run_preview_must_be_simulated():
    with pytest.raises(ValidationError):
        DryRunPreview(
            tenant_id="t1",
            playbook_id="pb1",
            playbook_version=1,
            trigger_id="tr1",
            plan_digest="a" * 64,
            is_simulated=False,
        )


def test_compute_plan_digest_deterministic():
    steps = [PlaybookStep(step_id="s1", name="Read", action_type=AllowedActionType.READ_SIEM_CONTEXT)]
    d1 = compute_plan_digest("t1", "pb1", 1, steps, {"k": "v"}, "ev1")
    d2 = compute_plan_digest("t1", "pb1", 1, steps, {"k": "v"}, "ev1")
    d3 = compute_plan_digest("t2", "pb1", 1, steps, {"k": "v"}, "ev1")
    assert d1 == d2
    assert d1 != d3
    assert len(d1) == 64
