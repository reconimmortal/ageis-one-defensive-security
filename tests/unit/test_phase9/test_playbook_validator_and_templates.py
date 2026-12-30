"""Unit tests for playbook validator, service lifecycle, and starter templates."""
import pytest

from backend.app.models.orchestration import (
    AllowedActionType,
    PlaybookDefinition,
    PlaybookLifecycleState,
    PlaybookStep,
)
from backend.app.services.playbook_service import playbook_service
from backend.app.services.playbook_templates import (
    get_all_templates,
    instantiate_template,
)
from backend.app.services.playbook_validator import validate_playbook_structure


def test_all_7_templates_exist_and_validate():
    templates = get_all_templates()
    assert len(templates) == 7
    for tpl_id in [f"TPL-00{i}" for i in range(1, 8)]:
        assert tpl_id in templates
        tpl = templates[tpl_id]
        assert tpl.is_system_template is True
        assert tpl.tenant_id == "system"
        res = validate_playbook_structure(tpl)
        assert res.valid, f"{tpl_id} failed validation: {res.errors}"


def test_validator_rejects_mutating_step_without_approval():
    pb = PlaybookDefinition(
        tenant_id="t1",
        name="Unsafe Playbook",
        steps=[
            PlaybookStep(
                step_id="s1",
                name="Annotate without approval",
                action_type=AllowedActionType.SIEM_ANNOTATE_INCIDENT,
                is_mutating=True,
                requires_approval=False,
            )
        ],
    )
    res = validate_playbook_structure(pb)
    assert res.valid is False
    assert any("requires_approval=True" in e for e in res.errors)


def test_validator_rejects_duplicate_step_ids():
    pb = PlaybookDefinition(
        tenant_id="t1",
        name="Dup Steps",
        steps=[
            PlaybookStep(step_id="dup", name="A", action_type=AllowedActionType.READ_SIEM_CONTEXT),
            PlaybookStep(step_id="dup", name="B", action_type=AllowedActionType.READ_SIEM_CONTEXT),
        ],
    )
    res = validate_playbook_structure(pb)
    assert res.valid is False


@pytest.mark.asyncio
async def test_playbook_lifecycle_and_signed_import_export():
    draft = instantiate_template("TPL-001", "tenant-a", "analyst@aegis.local")
    created = await playbook_service.create_playbook_draft(draft, "analyst@aegis.local")
    assert created.lifecycle_state == PlaybookLifecycleState.DRAFT

    # Cross-tenant isolation
    assert await playbook_service.get_playbook(created.playbook_id, "tenant-b") is None

    published = await playbook_service.publish_version(created.playbook_id, "tenant-a", "admin@aegis.local")
    assert published.lifecycle_state == PlaybookLifecycleState.PUBLISHED

    exported = await playbook_service.export_signed_json(created.playbook_id, "tenant-a")
    imported = await playbook_service.import_signed_json(exported, "tenant-b", "admin@b.local")
    assert imported.tenant_id == "tenant-b"
    assert imported.lifecycle_state == PlaybookLifecycleState.DRAFT

    # Tampered signature rejected
    exported["signature"] = "0" * 64
    with pytest.raises(ValueError, match="signature verification failed"):
        await playbook_service.import_signed_json(exported, "tenant-b", "admin@b.local")


@pytest.mark.asyncio
async def test_publish_version_returns_published_and_raises_if_missing_after_commit(monkeypatch):
    tenant = "tenant-pub-hardening"
    draft = instantiate_template("TPL-001", tenant, "analyst@aegis.local")
    created = await playbook_service.create_playbook_draft(draft, "analyst@aegis.local")

    published = await playbook_service.publish_version(created.playbook_id, tenant, "admin@aegis.local")
    assert published is not None
    assert published.playbook_id == created.playbook_id
    assert published.lifecycle_state == PlaybookLifecycleState.PUBLISHED

    draft2 = instantiate_template("TPL-001", tenant, "analyst@aegis.local")
    created2 = await playbook_service.create_playbook_draft(draft2, "analyst@aegis.local")

    orig_get = playbook_service.get_playbook
    calls = {"count": 0}

    async def _get_then_none(playbook_id: str, tid: str):
        calls["count"] += 1
        if calls["count"] == 1:
            return await orig_get(playbook_id, tid)
        return None

    monkeypatch.setattr(playbook_service, "get_playbook", _get_then_none)
    with pytest.raises(ValueError, match="not found.*after publish"):
        await playbook_service.publish_version(created2.playbook_id, tenant, "admin@aegis.local")
