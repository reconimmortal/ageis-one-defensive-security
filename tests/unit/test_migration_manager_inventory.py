"""Focused tests for MigrationManager schema inventory & 0013-0023 registration."""

from __future__ import annotations

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from backend.app.db.migrations.manager import (
    EXPECTED_SCHEMA_INVENTORY,
    MIGRATIONS_DIR,
    MigrationManager,
)

VERSIONS_0013_TO_0023 = [f"{i:04d}" for i in range(13, 24)]


def test_expected_schema_inventory_includes_0006_to_0023() -> None:
    """EXPECTED_SCHEMA_INVENTORY must register all migrations 0006 through 0023."""
    expected_versions = {f"{i:04d}" for i in range(6, 24)}
    assert expected_versions.issubset(EXPECTED_SCHEMA_INVENTORY.keys())


@pytest.mark.parametrize("version", VERSIONS_0013_TO_0023)
@pytest.mark.parametrize("direction", ["up", "down"])
@pytest.mark.parametrize("dialect", ["sqlite", "postgresql"])
def test_migrations_0013_to_0023_scripts_discoverable(
    version: str, direction: str, dialect: str
) -> None:
    """Every 0013-0023 migration script must be discoverable by MigrationManager."""
    mgr = MigrationManager()
    suffix = "pg" if dialect == "postgresql" else "sqlite"
    matches = list(MIGRATIONS_DIR.glob(f"{version}_*_{direction}_{suffix}.sql"))
    assert len(matches) == 1, f"Expected 1 script for {version} {direction} {dialect}, found {matches}"
    sql = mgr.get_migration_sql(matches[0].name)
    assert isinstance(sql, str) and len(sql.strip()) > 0


@pytest.mark.asyncio
async def test_migrations_0013_to_0023_apply_and_rollback_sqlite(tmp_path) -> None:
    """Applying 0013-0023 in order and rolling back in reverse order succeeds on SQLite."""
    db_file = tmp_path / "test_migrations_0013_0023.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_file}")
    mgr = MigrationManager()
    try:
        for version in VERSIONS_0013_TO_0023:
            await mgr.execute_migration(engine, version, "up")

        async with engine.connect() as conn:
            rows = await conn.execute(
                text("SELECT name FROM sqlite_master WHERE type='table'")
            )
            tables = {r[0] for r in rows.fetchall()}

        for version in VERSIONS_0013_TO_0023:
            assert EXPECTED_SCHEMA_INVENTORY[version].issubset(tables)

        for version in reversed(VERSIONS_0013_TO_0023):
            await mgr.execute_migration(engine, version, "down")
    finally:
        await engine.dispose()
