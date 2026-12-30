"""Unit tests for persistent HMAC-chained AuditService (H-01)."""

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from backend.app.audit.service import AuditService
from backend.app.db.migrations.manager import migration_manager


@pytest.mark.asyncio
async def test_audit_ledger_persists_across_service_restart(tmp_path):
    """Verify audit entries persist to SQLite via migration 0011 and reload with intact HMAC chain."""
    db_file = tmp_path / "audit_persist.db"
    db_url = f"sqlite+aiosqlite:///{db_file.as_posix()}"

    engine = create_async_engine(db_url, future=True)
    try:
        await migration_manager.apply_phase11_audit_migration(engine)

        svc1 = AuditService(db_url=db_url)
        e1 = svc1.record_event(
            organization_id="tenant-a",
            actor_email="alice@example.com",
            action="LOGIN_SUCCESS",
            entity_type="USER",
            entity_id="usr-1",
            context={"method": "password"},
        )
        e2 = svc1.record_event(
            organization_id="tenant-b",
            actor_email="bob@example.com",
            action="POLICY_CREATED",
            entity_type="POLICY",
            entity_id="pol-1",
        )
        assert e2.prev_hash == e1.hmac_signature

        # Simulate process restart with a fresh AuditService instance
        svc2 = AuditService()
        loaded = await svc2.aload_from_db(engine)
        assert loaded == 2

        entries = svc2.get_entries()
        assert [e.id for e in entries] == [e1.id, e2.id]
        assert entries[0].context == {"method": "password"}

        ok, msg, count = svc2.verify_chain_integrity()
        assert ok is True, msg
        assert count == 2

        # Appending after reload continues the chain cleanly
        e3 = svc2.record_event(
            organization_id="tenant-a",
            actor_email="alice@example.com",
            action="LOGOUT",
            entity_type="USER",
            entity_id="usr-1",
        )
        assert e3.prev_hash == e2.hmac_signature

        svc3 = AuditService(db_url=db_url)
        assert svc3.load_from_db() == 3
        ok3, msg3, count3 = svc3.verify_chain_integrity()
        assert ok3 is True, msg3
        assert count3 == 3
    finally:
        await engine.dispose()
