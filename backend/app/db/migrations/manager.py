"""AEGIS ONE Phase 6 — Safe Database Migration & Rollback Manager.

Provides idempotent schema migration management with strict rollback support.
"""

import os
from pathlib import Path
from typing import List, Tuple
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

MIGRATIONS_DIR = Path(__file__).parent


class MigrationManager:
    """Manages transactional forward schema migrations and safe rollbacks."""

    def __init__(self, migrations_dir: Path = MIGRATIONS_DIR):
        self.migrations_dir = migrations_dir

    def get_migration_sql(self, script_name: str) -> str:
        file_path = self.migrations_dir / script_name
        if not file_path.exists():
            raise FileNotFoundError(f"Migration script '{script_name}' not found at {file_path}")
        return file_path.read_text(encoding="utf-8")

    async def apply_phase6_migration(self, engine: AsyncEngine) -> List[str]:
        """Apply Phase 6 SIEM table creation forward migration."""
        sql_content = self.get_migration_sql("0006_phase6_siem_tables_up.sql")
        statements = [stmt.strip() for stmt in sql_content.split(";") if stmt.strip()]

        executed = []
        async with engine.begin() as conn:
            for stmt in statements:
                # Clean postgres specifics if running on sqlite
                clean_stmt = stmt
                if "sqlite" in engine.url.drivername:
                    clean_stmt = clean_stmt.replace("TIMESTAMP WITH TIME ZONE", "DATETIME")
                    clean_stmt = clean_stmt.replace("CASCADE", "")
                await conn.execute(text(clean_stmt))
                executed.append(clean_stmt[:50] + "...")
        return executed

    async def rollback_phase6_migration(self, engine: AsyncEngine) -> List[str]:
        """Rollback Phase 6 SIEM tables cleanly (downgrade)."""
        sql_content = self.get_migration_sql("0006_phase6_siem_tables_down.sql")
        statements = [stmt.strip() for stmt in sql_content.split(";") if stmt.strip()]

        executed = []
        async with engine.begin() as conn:
            for stmt in statements:
                clean_stmt = stmt
                if "sqlite" in engine.url.drivername:
                    clean_stmt = clean_stmt.replace("CASCADE", "")
                await conn.execute(text(clean_stmt))
                executed.append(clean_stmt[:50] + "...")
        return executed

    async def apply_phase7_migration(self, engine: AsyncEngine) -> List[str]:
        """Apply Phase 7 Threat Intel and Security Graph forward migration."""
        sql_content = self.get_migration_sql("0007_phase7_threat_intel_and_graph_up.sql")
        statements = [stmt.strip() for stmt in sql_content.split(";") if stmt.strip()]

        executed = []
        async with engine.begin() as conn:
            for stmt in statements:
                clean_stmt = stmt
                if "sqlite" in engine.url.drivername:
                    clean_stmt = clean_stmt.replace("TIMESTAMP WITH TIME ZONE", "DATETIME")
                    clean_stmt = clean_stmt.replace("CASCADE", "")
                await conn.execute(text(clean_stmt))
                executed.append(clean_stmt[:50] + "...")
        return executed

    async def rollback_phase7_migration(self, engine: AsyncEngine) -> List[str]:
        """Rollback Phase 7 Threat Intel and Security Graph tables cleanly (downgrade)."""
        sql_content = self.get_migration_sql("0007_phase7_threat_intel_and_graph_down.sql")
        statements = [stmt.strip() for stmt in sql_content.split(";") if stmt.strip()]

        executed = []
        async with engine.begin() as conn:
            for stmt in statements:
                clean_stmt = stmt
                if "sqlite" in engine.url.drivername:
                    clean_stmt = clean_stmt.replace("CASCADE", "")
                await conn.execute(text(clean_stmt))
                executed.append(clean_stmt[:50] + "...")
        return executed

    async def apply_phase8_migration(self, engine: AsyncEngine) -> List[str]:
        """Apply Phase 8.1 Network Security and Asset Discovery forward migration."""
        sql_content = self.get_migration_sql("0008_phase8_network_ndr_up.sql")
        statements = [stmt.strip() for stmt in sql_content.split(";") if stmt.strip()]

        executed = []
        async with engine.begin() as conn:
            for stmt in statements:
                clean_stmt = stmt
                if "sqlite" in engine.url.drivername:
                    clean_stmt = clean_stmt.replace("TIMESTAMP WITH TIME ZONE", "DATETIME")
                    clean_stmt = clean_stmt.replace("CASCADE", "")
                await conn.execute(text(clean_stmt))
                executed.append(clean_stmt[:50] + "...")
        return executed

    async def rollback_phase8_migration(self, engine: AsyncEngine) -> List[str]:
        """Rollback Phase 8.1 Network Security and Asset Discovery tables cleanly (downgrade)."""
        sql_content = self.get_migration_sql("0008_phase8_network_ndr_down.sql")
        statements = [stmt.strip() for stmt in sql_content.split(";") if stmt.strip()]

        executed = []
        async with engine.begin() as conn:
            for stmt in statements:
                clean_stmt = stmt
                if "sqlite" in engine.url.drivername:
                    clean_stmt = clean_stmt.replace("CASCADE", "")
                await conn.execute(text(clean_stmt))
                executed.append(clean_stmt[:50] + "...")
        return executed

    async def apply_phase9_migration(self, engine: AsyncEngine) -> List[str]:
        """Apply Phase 9 Orchestration & Playbooks forward migration."""
        sql_content = self.get_migration_sql("0009_phase9_orchestration_up.sql")
        statements = [stmt.strip() for stmt in sql_content.split(";") if stmt.strip()]

        executed = []
        async with engine.begin() as conn:
            for stmt in statements:
                clean_stmt = stmt
                if "sqlite" in engine.url.drivername:
                    clean_stmt = clean_stmt.replace("TIMESTAMP WITH TIME ZONE", "DATETIME")
                    clean_stmt = clean_stmt.replace("CASCADE", "")
                await conn.execute(text(clean_stmt))
                executed.append(clean_stmt[:50] + "...")
        return executed

    async def rollback_phase9_migration(self, engine: AsyncEngine) -> List[str]:
        """Rollback Phase 9 Orchestration & Playbooks tables cleanly (downgrade)."""
        sql_content = self.get_migration_sql("0009_phase9_orchestration_down.sql")
        statements = [stmt.strip() for stmt in sql_content.split(";") if stmt.strip()]

        executed = []
        async with engine.begin() as conn:
            for stmt in statements:
                clean_stmt = stmt
                if "sqlite" in engine.url.drivername:
                    clean_stmt = clean_stmt.replace("CASCADE", "")
                await conn.execute(text(clean_stmt))
                executed.append(clean_stmt[:50] + "...")
        return executed



migration_manager = MigrationManager()
