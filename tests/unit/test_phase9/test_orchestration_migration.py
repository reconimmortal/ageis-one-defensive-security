"""Unit tests for Phase 9 migration 0009 up and down."""
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from backend.app.db.migrations.manager import migration_manager


@pytest.mark.asyncio
async def test_phase9_migration_up_and_rollback():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    executed_up = await migration_manager.apply_phase9_migration(engine)
    assert len(executed_up) >= 10

    async with engine.connect() as conn:
        res = await conn.execute(
            text("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'orch_%'")
        )
        tables = {row[0] for row in res.fetchall()}

    expected = {
        "orch_tenant_policies",
        "orch_playbooks",
        "orch_playbook_versions",
        "orch_trigger_events",
        "orch_execution_runs",
        "orch_approvals",
        "orch_step_attempts",
        "orch_connectors",
        "orch_execution_outcomes",
        "orch_audit_evidence",
    }
    assert expected.issubset(tables)

    executed_down = await migration_manager.rollback_phase9_migration(engine)
    assert len(executed_down) == 10

    async with engine.connect() as conn:
        res = await conn.execute(
            text("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'orch_%'")
        )
        remaining = {row[0] for row in res.fetchall()}
    assert remaining == set()
    await engine.dispose()
