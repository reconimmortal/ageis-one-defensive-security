"""Shared isolated SQLite database fixture for Phase 9 unit tests."""
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from backend.app.db.migrations.manager import migration_manager


@pytest_asyncio.fixture(autouse=True)
async def isolated_orch_db(monkeypatch):
    """Create a fresh in-memory SQLite DB with Phase 9 schema for each test."""
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    await migration_manager.apply_phase9_migration(engine)

    session_factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

    # Patch AsyncSessionLocal in all Phase 9 service modules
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
