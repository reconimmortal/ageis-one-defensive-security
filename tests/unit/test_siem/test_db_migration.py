"""AEGIS ONE Phase 6 — Database Migration & Rollback Unit Tests.
"""

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import create_async_engine

from backend.app.db.migrations.manager import migration_manager

# Helper for safe dynamic table name usage (S608 mitigation)
_ALLOWED_TABLES = {"siem_events", "siem_alerts", "siem_incidents", "siem_rules"}

def _validate_table(name: str) -> str:
    """Validate that *name* is an expected table identifier."""
    if name not in _ALLOWED_TABLES:
        raise ValueError(f"Unexpected table name '{name}' used in test SQL.")
    return name

@pytest.mark.asyncio
async def test_migration_upgrade_and_rollback_lifecycle():
    """Test safe execution of forward migration followed by clean rollback on async SQLite."""
    test_engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)

    try:
        # 1. Apply forward migration
        executed_up = await migration_manager.apply_phase6_migration(test_engine)
        assert len(executed_up) > 0

        # Verify tables exist
        async with test_engine.connect() as conn:
            for tbl in ["siem_events", "siem_alerts", "siem_incidents", "siem_rules"]:
                _validate_table(tbl)
                res = await conn.execute(text(f"SELECT COUNT(*) FROM {tbl}"))  # noqa: S608
                assert res.scalar() == 0

        # 2. Apply rollback (downgrade)
        executed_down = await migration_manager.rollback_phase6_migration(test_engine)
        assert len(executed_down) > 0

        # Verify tables were cleanly dropped
        async with test_engine.connect() as conn:
            for tbl in ["siem_events", "siem_alerts", "siem_incidents", "siem_rules"]:
                with pytest.raises(DBAPIError):
                    await conn.execute(text(f"SELECT COUNT(*) FROM {tbl}"))  # noqa: S608

    finally:
        await test_engine.dispose()
