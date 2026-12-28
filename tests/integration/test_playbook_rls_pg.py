"""PostgreSQL integration tests for PlaybookService RLS, CRUD, lifecycle, and rollback."""

import uuid

import pytest
from sqlalchemy import delete, text
from sqlalchemy.exc import IntegrityError

from backend.app.db.models.orchestration_orm import OrchPlaybook, OrchPlaybookVersion
from backend.app.db.session import AsyncSessionLocal, engine, set_rls_tenant
from backend.app.models.orchestration import PlaybookLifecycleState
from backend.app.services.playbook_service import PlaybookService, playbook_service
from backend.app.services.playbook_templates import get_all_templates, instantiate_template


async def _pg_check() -> tuple[bool, str]:
    if engine.dialect.name != "postgresql":
        return False, f"Engine dialect is '{engine.dialect.name}', not 'postgresql'"
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return True, ""
    except Exception as exc:
        return False, str(exc)


async def _ensure_tenant(tenant_id: str) -> None:
    async with AsyncSessionLocal() as session:
        async with session.begin():
            await session.execute(
                text(
                    "INSERT INTO iam_tenants (id, display_name, status, plan_tier, created_by) "
                    "VALUES (:tid, :name, 'ACTIVE', 'enterprise', 'test_playbook_rls_pg') "
                    "ON CONFLICT (id) DO NOTHING"
                ),
                {"tid": tenant_id, "name": f"Test Tenant {tenant_id}"},
            )


async def _cleanup_tenant(tenant_id: str) -> None:
    async with AsyncSessionLocal() as session:
        async with session.begin():
            await set_rls_tenant(session, tenant_id)
            await session.execute(delete(OrchPlaybookVersion).where(OrchPlaybookVersion.tenant_id == tenant_id))
            await session.execute(delete(OrchPlaybook).where(OrchPlaybook.tenant_id == tenant_id))
            await session.execute(text("DELETE FROM iam_tenants WHERE id = :tid"), {"tid": tenant_id})


@pytest.mark.asyncio
async def test_pg_playbook_crud_lifecycle_and_rls_isolation() -> None:
    ok, err = await _pg_check()
    if not ok:
        pytest.skip(f"Live PostgreSQL unavailable: {err}")

    templates = list(get_all_templates().keys())
    assert templates, "Expected at least one system playbook template"
    tpl_id = templates[0]

    tenant_a = f"t-pb-a-{uuid.uuid4().hex[:8]}"
    tenant_b = f"t-pb-b-{uuid.uuid4().hex[:8]}"
    actor_a = f"analyst@{tenant_a}.local"
    actor_b = f"analyst@{tenant_b}.local"

    try:
        await _ensure_tenant(tenant_a)
        await _ensure_tenant(tenant_b)

        # Create (DRAFT)
        draft = instantiate_template(tpl_id, tenant_a, actor_a)
        created = await playbook_service.create_playbook_draft(draft, actor_a)
        assert created.playbook_id == draft.playbook_id
        assert created.tenant_id == tenant_a
        assert created.lifecycle_state == PlaybookLifecycleState.DRAFT

        # Get & List for Tenant A
        fetched_a = await playbook_service.get_playbook(created.playbook_id, tenant_a)
        assert fetched_a is not None
        assert fetched_a.playbook_id == created.playbook_id

        listed_a = await playbook_service.list_playbooks(tenant_a)
        assert any(p.playbook_id == created.playbook_id for p in listed_a)

        # Tenant B isolation: cannot read or list Tenant A's playbook
        assert await playbook_service.get_playbook(created.playbook_id, tenant_b) is None
        listed_b = await playbook_service.list_playbooks(tenant_b)
        assert all(p.playbook_id != created.playbook_id for p in listed_b)

        # Cross-tenant modification denial
        with pytest.raises(ValueError, match="not found"):
            await playbook_service.publish_version(created.playbook_id, tenant_b, actor_b)
        await playbook_service.disable_playbook(created.playbook_id, tenant_b, actor_b)
        await playbook_service.retire_playbook(created.playbook_id, tenant_b, actor_b)
        still_draft = await playbook_service.get_playbook(created.playbook_id, tenant_a)
        assert still_draft is not None
        assert still_draft.lifecycle_state == PlaybookLifecycleState.DRAFT

        # Publish
        published = await playbook_service.publish_version(created.playbook_id, tenant_a, actor_a)
        assert published.lifecycle_state == PlaybookLifecycleState.PUBLISHED

        # Version history
        versions_a = await playbook_service.get_version_history(created.playbook_id, tenant_a)
        assert len(versions_a) >= 1
        assert versions_a[0].playbook_id == created.playbook_id
        assert versions_a[0].signature is not None
        assert await playbook_service.get_version_history(created.playbook_id, tenant_b) == []

        # Persistence across fresh service instance (simulated backend restart)
        fresh_service = PlaybookService()
        reloaded = await fresh_service.get_playbook(created.playbook_id, tenant_a)
        assert reloaded is not None
        assert reloaded.lifecycle_state == PlaybookLifecycleState.PUBLISHED

        # Disable
        await playbook_service.disable_playbook(created.playbook_id, tenant_a, actor_a)
        disabled = await playbook_service.get_playbook(created.playbook_id, tenant_a)
        assert disabled is not None
        assert disabled.lifecycle_state == PlaybookLifecycleState.DISABLED

        # Retire (terminal state)
        await playbook_service.retire_playbook(created.playbook_id, tenant_a, actor_a)
        retired = await playbook_service.get_playbook(created.playbook_id, tenant_a)
        assert retired is not None
        assert retired.lifecycle_state == PlaybookLifecycleState.RETIRED

        with pytest.raises(ValueError, match="retired"):
            await playbook_service.publish_version(created.playbook_id, tenant_a, actor_a)

        # Transaction rollback safety on duplicate playbook_id
        with pytest.raises(IntegrityError):
            await playbook_service.create_playbook_draft(draft, actor_a)
    finally:
        await _cleanup_tenant(tenant_a)
        await _cleanup_tenant(tenant_b)
