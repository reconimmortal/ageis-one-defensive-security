"""Unit tests for Phase 8.1 Database Forward and Rollback Migrations.

Verifies:
- Strict pruned scope: ONLY network_adapters and network_assets are created.
- Deferred tables (network_flow_rollups, dns_security_logs) are NOT created.
- Multi-tenant isolation at the database constraint level.
- Partial unique indexes (IP+MAC vs IP only).
- Check constraints (lifecycle_status state machine).
- Safe forward migration, rollback (downgrade), and migration failure handling.
- PostgreSQL and SQLite cross-engine dialect compatibility.
"""

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import create_async_engine

from backend.app.db.migrations.manager import MigrationManager, migration_manager

# Helper for safe dynamic table name usage (S608 mitigation)
_ALLOWED_TABLES = {"network_adapters", "network_assets", "network_flow_rollups", "dns_security_logs"}

def _validate_table(name: str) -> str:
    """Validate that *name* is an expected table identifier."""
    if name not in _ALLOWED_TABLES:
        raise ValueError(f"Unexpected table name '{name}' used in test SQL.")
    return name

@pytest.mark.asyncio
async def test_phase8_migration_upgrade_and_rollback_lifecycle():
    """Test safe execution of forward migration followed by clean rollback on async SQLite."""
    test_engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)

    try:
        # 1. Apply forward migration
        executed_up = await migration_manager.apply_phase8_migration(test_engine)
        assert len(executed_up) > 0

        # Verify ONLY the 2 Milestone 8.1 tables exist and have 0 rows
        async with test_engine.connect() as conn:
            for tbl in ["network_adapters", "network_assets"]:
                _validate_table(tbl)
                res = await conn.execute(text(f"SELECT COUNT(*) FROM {tbl}"))  # noqa: S608  # noqa: S608
                assert res.scalar() == 0

            # Verify deferred tables do NOT exist in Milestone 8.1
            for deferred_tbl in ["network_flow_rollups", "dns_security_logs"]:
                _validate_table(deferred_tbl)
                with pytest.raises(DBAPIError):
                    await conn.execute(text(f"SELECT COUNT(*) FROM {deferred_tbl}"))  # noqa: S608

        # 2. Test multi-tenant isolation and partial unique indexes on network_assets
        async with test_engine.begin() as conn:
            # Insert valid asset in tenant_a
            await conn.execute(
                text(
                    "INSERT INTO network_assets (asset_id, tenant_id, ip_address, mac_address, first_seen_at, last_seen_at, lifecycle_status) "
                    "VALUES ('ast_1', 'tenant_a', '10.0.0.1', '00:11:22:33:44:55', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'DISCOVERED')"
                )
            )
            # Insert identical IP & MAC in tenant_b -> MUST SUCCEED (strict multi-tenant boundary)
            await conn.execute(
                text(
                    "INSERT INTO network_assets (asset_id, tenant_id, ip_address, mac_address, first_seen_at, last_seen_at, lifecycle_status) "
                    "VALUES ('ast_2', 'tenant_b', '10.0.0.1', '00:11:22:33:44:55', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'DISCOVERED')"
                )
            )

        # Attempting duplicate (tenant_id, ip_address, mac_address) in same tenant must raise IntegrityError
        with pytest.raises(IntegrityError):
            async with test_engine.begin() as conn:
                await conn.execute(
                    text(
                        "INSERT INTO network_assets (asset_id, tenant_id, ip_address, mac_address, first_seen_at, last_seen_at, lifecycle_status) "
                        "VALUES ('ast_3', 'tenant_a', '10.0.0.1', '00:11:22:33:44:55', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'DISCOVERED')"
                    )
                )

        # Test partial unique index for assets with NULL MAC:
        async with test_engine.begin() as conn:
            await conn.execute(
                text(
                    "INSERT INTO network_assets (asset_id, tenant_id, ip_address, mac_address, first_seen_at, last_seen_at, lifecycle_status) "
                    "VALUES ('ast_null_1', 'tenant_a', '10.0.0.2', NULL, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'DISCOVERED')"
                )
            )

        # Duplicate (tenant_a, '10.0.0.2', NULL) must raise IntegrityError
        with pytest.raises(IntegrityError):
            async with test_engine.begin() as conn:
                await conn.execute(
                    text(
                        "INSERT INTO network_assets (asset_id, tenant_id, ip_address, mac_address, first_seen_at, last_seen_at, lifecycle_status) "
                        "VALUES ('ast_null_2', 'tenant_a', '10.0.0.2', NULL, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'DISCOVERED')"
                    )
                )

        # 3. Test lifecycle CHECK constraint
        with pytest.raises(IntegrityError):
            async with test_engine.begin() as conn:
                await conn.execute(
                    text(
                        "INSERT INTO network_assets (asset_id, tenant_id, ip_address, last_seen_at, lifecycle_status) "
                        "VALUES ('ast_invalid', 'tenant_a', '10.0.0.99', CURRENT_TIMESTAMP, 'INVALID_LIFECYCLE')"
                    )
                )

        # 4. Test network_adapters uniqueness constraint
        async with test_engine.begin() as conn:
            await conn.execute(
                text(
                    "INSERT INTO network_adapters (adapter_id, tenant_id, adapter_name, adapter_type, telemetry_scope, api_key_hash) "
                    "VALUES ('adp_1', 'tenant_a', 'sensor-01', 'SURICATA_EVE', 'TELEMETRY_NETWORK_WIDE', 'hash123')"
                )
            )
            # Same adapter name in different tenant -> MUST SUCCEED
            await conn.execute(
                text(
                    "INSERT INTO network_adapters (adapter_id, tenant_id, adapter_name, adapter_type, telemetry_scope, api_key_hash) "
                    "VALUES ('adp_2', 'tenant_b', 'sensor-01', 'SURICATA_EVE', 'TELEMETRY_NETWORK_WIDE', 'hash456')"
                )
            )

        # Duplicate adapter name in same tenant -> MUST FAIL
        with pytest.raises(IntegrityError):
            async with test_engine.begin() as conn:
                await conn.execute(
                    text(
                        "INSERT INTO network_adapters (adapter_id, tenant_id, adapter_name, adapter_type, telemetry_scope, api_key_hash) "
                        "VALUES ('adp_3', 'tenant_a', 'sensor-01', 'ZEEK_LOG', 'TELEMETRY_LOCAL', 'hash789')"
                    )
                )

        # 5. Apply rollback (downgrade)
        executed_down = await migration_manager.rollback_phase8_migration(test_engine)
        assert len(executed_down) > 0

        # Verify tables were cleanly dropped without syntax error or orphaned schema
        async with test_engine.connect() as conn:
            for tbl in ["network_adapters", "network_assets"]:
                _validate_table(tbl)
                with pytest.raises(DBAPIError):
                    await conn.execute(text(f"SELECT COUNT(*) FROM {tbl}"))  # noqa: S608

        # 6. Verify safe idempotency of rollback when tables are already absent
        executed_down_again = await migration_manager.rollback_phase8_migration(test_engine)
        assert len(executed_down_again) > 0

    finally:
        await test_engine.dispose()

@pytest.mark.asyncio
async def test_phase8_migration_failure_handling():
    """Verify that migration manager handles missing files and syntax errors with safe exceptions."""
    test_engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)

    try:
        # Verify missing migration script raises FileNotFoundError
        with pytest.raises(FileNotFoundError):
            migration_manager.get_migration_sql("non_existent_migration_script.sql")

        # Verify execution of invalid SQL raises DBAPIError
        class FaultyMigrationManager(MigrationManager):
            def get_migration_sql(self, script_name: str) -> str:
                return "INVALID SQL STATEMENT THAT FAILS TO EXECUTE;"

        faulty_manager = FaultyMigrationManager()
        with pytest.raises(DBAPIError):
            await faulty_manager.apply_phase8_migration(test_engine)

    finally:
        await test_engine.dispose()

def test_phase8_sql_script_dialect_syntax():
    """Verify raw SQL migration script syntax loads and matches expected DDL constraints."""
    up_sql = migration_manager.get_migration_sql("0008_phase8_network_ndr_up.sql")
    down_sql = migration_manager.get_migration_sql("0008_phase8_network_ndr_down.sql")

    # Up script checks
    assert "CREATE TABLE IF NOT EXISTS network_adapters" in up_sql
    assert "CREATE TABLE IF NOT EXISTS network_assets" in up_sql
    assert "chk_net_lifecycle" in up_sql
    assert "uq_net_assets_tenant_ip_mac" in up_sql
    assert "uq_net_assets_tenant_ip_only" in up_sql
    assert "uq_adapters_tenant_name" in up_sql
    assert "idx_adapters_key_hash" in up_sql
    assert "expires_at TIMESTAMP WITH TIME ZONE" in up_sql
    assert "CREATE TABLE IF NOT EXISTS network_flow_rollups" not in up_sql
    assert "CREATE TABLE IF NOT EXISTS dns_security_logs" not in up_sql

    # Down script checks
    assert "DROP TABLE IF EXISTS network_assets CASCADE;" in down_sql
    assert "DROP TABLE IF EXISTS network_adapters CASCADE;" in down_sql

def test_postgresql_compatibility_dialect_inspection():
    """Verify Phase 8 SQL scripts follow PostgreSQL standard DDL syntax."""
    up_sql = migration_manager.get_migration_sql("0008_phase8_network_ndr_up.sql")
    down_sql = migration_manager.get_migration_sql("0008_phase8_network_ndr_down.sql")

    pg_expected_types = [
        "VARCHAR(64)",
        "VARCHAR(128)",
        "VARCHAR(32)",
        "VARCHAR(45)",
        "VARCHAR(17)",
        "VARCHAR(255)",
        "BOOLEAN",
        "FLOAT",
        "JSON",
        "TIMESTAMP WITH TIME ZONE",
    ]
    for dtype in pg_expected_types:
        assert dtype in up_sql, f"Expected PostgreSQL compatible data type '{dtype}' in UP migration."

    assert "CASCADE" in down_sql
