"""PostgreSQL 16 Row-Level Security (RLS) enforcement tests.

Skips cleanly when TEST_DATABASE_URL is absent; never falls back to SQLite.
Tests run under a non-superuser, NOBYPASSRLS, non-table-owner role.
"""

from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import create_async_engine

_TEST_DB_URL = os.environ.get("TEST_DATABASE_URL", "")
_RLS_ROLE = os.environ.get("TEST_RLS_ROLE", "aegis_rls_tester")

pytestmark = pytest.mark.skipif(
    not _TEST_DB_URL or not _TEST_DB_URL.startswith("postgresql"),
    reason="TEST_DATABASE_URL for PostgreSQL 16 is not set",
)


@pytest.mark.asyncio
async def test_pg_rls_cross_tenant_isolation_enforced() -> None:
    """Verify PostgreSQL RLS blocks cross-tenant read, write, update, and delete."""
    engine = create_async_engine(_TEST_DB_URL)
    now = datetime.now(timezone.utc)
    node_a = f"rls-a-{uuid.uuid4().hex[:8]}"
    node_b = f"rls-b-{uuid.uuid4().hex[:8]}"

    try:
        # 1. Verify test role is non-superuser and NOBYPASSRLS
        async with engine.begin() as conn:
            await conn.execute(text(f"SET LOCAL ROLE {_RLS_ROLE}"))
            role_row = (
                await conn.execute(
                    text(
                        "SELECT rolname, rolsuper, rolbypassrls "
                        "FROM pg_roles WHERE rolname = current_user"
                    )
                )
            ).one()
            assert role_row.rolname == _RLS_ROLE
            assert role_row.rolsuper is False
            assert role_row.rolbypassrls is False

            # Insert Tenant A and Tenant B rows under their respective tenant contexts
            await conn.execute(text("SELECT set_config('app.current_tenant_id', 'tenant-a', true)"))
            await conn.execute(
                text(
                    "INSERT INTO fleet_nodes "
                    "(id, node_id, tenant_id, hostname, platform, agent_version, "
                    "posture_status, approval_gate, notes, last_seen_at, created_at, updated_at) "
                    "VALUES (:id, :nid, 'tenant-a', 'host-a', 'linux', '1.0', "
                    "'healthy', 'human_approval_required', '', :now, :now, :now)"
                ),
                {"id": str(uuid.uuid4()), "nid": node_a, "now": now},
            )

            await conn.execute(text("SELECT set_config('app.current_tenant_id', 'tenant-b', true)"))
            await conn.execute(
                text(
                    "INSERT INTO fleet_nodes "
                    "(id, node_id, tenant_id, hostname, platform, agent_version, "
                    "posture_status, approval_gate, notes, last_seen_at, created_at, updated_at) "
                    "VALUES (:id, :nid, 'tenant-b', 'host-b', 'linux', '1.0', "
                    "'healthy', 'human_approval_required', '', :now, :now, :now)"
                ),
                {"id": str(uuid.uuid4()), "nid": node_b, "now": now},
            )

            # 2. Tenant A can read its own row, but NOT Tenant B's row
            await conn.execute(text("SELECT set_config('app.current_tenant_id', 'tenant-a', true)"))
            rows_a = (
                await conn.execute(
                    text("SELECT node_id FROM fleet_nodes WHERE node_id IN (:a, :b)"),
                    {"a": node_a, "b": node_b},
                )
            ).scalars().all()
            assert rows_a == [node_a]

            # 3. Tenant A cannot update or delete Tenant B's row
            upd = await conn.execute(
                text("UPDATE fleet_nodes SET hostname = 'pwned' WHERE node_id = :b"),
                {"b": node_b},
            )
            assert upd.rowcount == 0
            dele = await conn.execute(
                text("DELETE FROM fleet_nodes WHERE node_id = :b"),
                {"b": node_b},
            )
            assert dele.rowcount == 0

            # 4. Tenant A cannot insert a row for Tenant B (WITH CHECK violation)
            with pytest.raises(DBAPIError):
                await conn.execute(
                    text(
                        "INSERT INTO fleet_nodes "
                        "(id, node_id, tenant_id, hostname, platform, agent_version, "
                        "posture_status, approval_gate, notes, last_seen_at, created_at, updated_at) "
                        "VALUES (:id, :nid, 'tenant-b', 'spoof', 'linux', '1.0', "
                        "'healthy', 'human_approval_required', '', :now, :now, :now)"
                    ),
                    {"id": str(uuid.uuid4()), "nid": f"spoof-{uuid.uuid4().hex[:6]}", "now": now},
                )

            # Rollback aborted subtransaction? No, pytest.raises caught DBAPIError on this conn,
            # so rollback the transaction cleanly and verify fail-closed + cleanup in fresh txns.
            await conn.rollback()
    finally:
        # Clean up any test rows if committed
        async with engine.begin() as conn:
            await conn.execute(text("SELECT set_config('app.current_tenant_id', 'tenant-a', true)"))
            await conn.execute(text("DELETE FROM fleet_nodes WHERE node_id = :a"), {"a": node_a})
            await conn.execute(text("SELECT set_config('app.current_tenant_id', 'tenant-b', true)"))
            await conn.execute(text("DELETE FROM fleet_nodes WHERE node_id = :b"), {"b": node_b})
        await engine.dispose()


@pytest.mark.asyncio
async def test_pg_rls_missing_tenant_context_fails_closed() -> None:
    """Verify unset app.current_tenant_id returns 0 rows under NOBYPASSRLS role."""
    engine = create_async_engine(_TEST_DB_URL)
    try:
        async with engine.begin() as conn:
            await conn.execute(text(f"SET LOCAL ROLE {_RLS_ROLE}"))
            await conn.execute(text("SELECT set_config('app.current_tenant_id', '', true)"))
            rows = (await conn.execute(text("SELECT node_id FROM fleet_nodes"))).scalars().all()
            assert rows == []
    finally:
        await engine.dispose()
