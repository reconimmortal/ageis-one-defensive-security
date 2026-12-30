"""AEGIS ONE Phase 10.1A — Safe Database Migration & Rollback Manager.

Provides idempotent schema migration management, tamper detection,
PostgreSQL 16 advisory locking, SQLite immediate write-locking, and
multi-dialect script execution.
"""

import hashlib
import os
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

MIGRATIONS_DIR = Path(__file__).parent

# Reserved 64-bit BigInt advisory lock key for AEGIS ONE PostgreSQL migrations
PG_MIGRATION_ADVISORY_LOCK_ID = 84729103


class MigrationError(Exception):
    """Base exception for database migration errors."""
    pass


class MigrationChecksumError(MigrationError):
    """Raised when an applied migration file hash differs from recorded ledger."""
    pass


class CorruptedSchemaError(MigrationError):
    """Raised when an unrecorded migration is found partially applied."""
    pass


def split_sql_statements(sql: str) -> List[str]:
    """Splits a SQL script into individual statements using a deterministic state machine.

    Handles single-line comments (--), multi-line block comments (/* ... */),
    single-quoted string literals ('...' with '' or \\' escaping), and double-quoted
    identifiers (\"...\" with \"\"). Semicolons inside quotes or comments are preserved.
    """
    statements: List[str] = []
    current: List[str] = []
    in_single = False
    in_double = False
    in_line_comment = False
    in_block_comment = False
    dollar_tag: Optional[str] = None
    i = 0
    n = len(sql)

    while i < n:
        c = sql[i]
        c2 = sql[i : i + 2] if i + 1 < n else ""

        # Handle PostgreSQL dollar-quoted strings ($$...$$ or $tag$...$tag$)
        if dollar_tag is not None:
            if sql.startswith(dollar_tag, i):
                current.append(dollar_tag)
                i += len(dollar_tag)
                dollar_tag = None
                continue
            current.append(c)
            i += 1
            continue

        # Handle line comments (-- ...)
        if in_line_comment:
            current.append(c)
            if c == "\n":
                in_line_comment = False
            i += 1
            continue

        # Handle block comments (/* ... */)
        if in_block_comment:
            current.append(c)
            if c2 == "*/":
                current.append("/")
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue

        # Start of line comment
        if not in_single and not in_double and c2 == "--":
            current.append("-")
            current.append("-")
            in_line_comment = True
            i += 2
            continue

        # Start of PostgreSQL dollar-quoted string ($$ or $tag$)
        if not in_single and not in_double and c == "$":
            end_idx = sql.find("$", i + 1)
            if end_idx != -1:
                tag_body = sql[i + 1 : end_idx]
                if tag_body == "" or (tag_body.replace("_", "").isalnum() and not tag_body[0].isdigit()):
                    dollar_tag = sql[i : end_idx + 1]
                    current.append(dollar_tag)
                    i = end_idx + 1
                    continue

        # Start of block comment
        if not in_single and not in_double and c2 == "/*":
            current.append("/")
            current.append("*")
            in_block_comment = True
            i += 2
            continue

        # Single-quoted string literal
        if in_single:
            current.append(c)
            if c == "'" and (i == 0 or sql[i - 1] != "\\"):
                # Handle escaped single quote ''
                if i + 1 < n and sql[i + 1] == "'":
                    current.append("'")
                    i += 2
                    continue
                in_single = False
            i += 1
            continue

        # Double-quoted identifier
        if in_double:
            current.append(c)
            if c == '"':
                # Handle escaped double quote ""
                if i + 1 < n and sql[i + 1] == '"':
                    current.append('"')
                    i += 2
                    continue
                in_double = False
            i += 1
            continue

        # Quotes outside comments
        if c == "'":
            in_single = True
            current.append(c)
            i += 1
            continue

        if c == '"':
            in_double = True
            current.append(c)
            i += 1
            continue

        # Semicolon outside quotes/comments
        if c == ";":
            stmt = "".join(current).strip()
            if stmt:
                statements.append(stmt)
            current = []
            i += 1
            continue

        current.append(c)
        i += 1

    remainder = "".join(current).strip()
    if remainder:
        statements.append(remainder)

    return statements


# Complete expected inventory of tables for legacy baseline verification
EXPECTED_SCHEMA_INVENTORY: Dict[str, Set[str]] = {
    "0006": {"siem_events", "siem_alerts", "siem_incidents", "siem_rules"},
    "0007": {
        "threat_intel_sources",
        "threat_intel_indicators",
        "security_graph_nodes",
        "security_graph_edges",
        "hitl_action_proposals",
    },
    "0008": {"network_adapters", "network_assets"},
    "0009": {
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
    },
    "0010": {
        "iam_tenants",
        "iam_users",
        "iam_sessions",
        "iam_revoked_tokens",
        "iam_invitations",
    },
    "0011": {"audit_ledger"},
    "0012": {"network_flow_rollups", "dns_security_logs"},
    "0013": {"app_security_assessments", "app_security_findings"},
    "0014": {"data_security_assessments", "data_security_findings"},
    "0015": {"cloud_security_assessments", "cloud_security_findings"},
    "0016": {"ai_security_assessments", "ai_security_findings"},
    "0017": {"zero_trust_evaluations", "zero_trust_findings"},
    "0018": {"email_security_assessments", "email_security_findings"},
    "0019": {"mobile_security_assessments", "mobile_security_findings"},
    "0020": {"iot_security_assessments", "iot_security_findings"},
    "0021": {"compliance_assessments", "compliance_controls"},
    "0022": {"fleet_nodes"},
    "0023": set(),
    "0024": {"iam_session_recovery_challenges"},
    "0025": {"endpoints", "fim_events"},
    "0026": set(),
}


class MigrationManager:
    """Manages transactional forward schema migrations, ledger integrity, and safe rollbacks."""

    def __init__(self, migrations_dir: Path = MIGRATIONS_DIR):
        self.migrations_dir = migrations_dir

    def get_dialect_name(self, engine: AsyncEngine) -> str:
        """Extracts normalized dialect name ('sqlite' or 'postgresql')."""
        driver = engine.url.drivername.lower()
        if "postgresql" in driver or "asyncpg" in driver:
            return "postgresql"
        return "sqlite"

    def resolve_migration_filename(
        self, version: str, direction: str, dialect: str
    ) -> str:
        """Resolves the appropriate migration script filename considering dialect overrides.

        Priority order:
        1. Dialect-specific override (e.g. 0009_*_up_pg.sql or 0006_*_down_sqlite.sql)
        2. Standard dialect-agnostic file (e.g. 0006_*_up.sql)
        """
        target_suffix = f"_{direction}_{dialect}.sql"
        standard_suffix = f"_{direction}.sql"

        # Check for dialect-specific file (including 'pg' alias for 'postgresql')
        dialect_matches = list(self.migrations_dir.glob(f"{version}_*{target_suffix}"))
        if dialect_matches:
            return dialect_matches[0].name

        if dialect == "postgresql":
            pg_matches = list(self.migrations_dir.glob(f"{version}_*_{direction}_pg.sql"))
            if pg_matches:
                return pg_matches[0].name

        # Check for standard file
        standard_matches = list(self.migrations_dir.glob(f"{version}_*{standard_suffix}"))
        if standard_matches:
            return standard_matches[0].name

        # Fallback to standard constructed name
        return f"{version}_migration_{direction}.sql"

    def get_migration_sql(self, script_name: str) -> str:
        """Loads migration SQL by filename."""
        file_path = self.migrations_dir / script_name
        if not file_path.exists():
            raise FileNotFoundError(f"Migration script '{script_name}' not found at {file_path}")
        return file_path.read_text(encoding="utf-8")

    @staticmethod
    def compute_checksum(content: str) -> str:
        """Computes SHA-256 hash of normalized script content."""
        return hashlib.sha256(content.strip().encode("utf-8")).hexdigest()

    async def ensure_ledger_table(self, conn: AsyncConnection, dialect: str) -> None:
        """Ensures the schema_migrations ledger table exists."""
        if dialect == "postgresql":
            ddl = """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version VARCHAR(64) PRIMARY KEY,
                checksum VARCHAR(64) NOT NULL,
                applied_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            """
        else:
            ddl = """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version VARCHAR(64) PRIMARY KEY,
                checksum VARCHAR(64) NOT NULL,
                applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            """
        await conn.exec_driver_sql(ddl)

    async def get_applied_migrations(self, conn: AsyncConnection) -> Dict[str, str]:
        """Returns dict of {version: checksum} from schema_migrations."""
        result = await conn.exec_driver_sql("SELECT version, checksum FROM schema_migrations")
        return {row[0]: row[1] for row in result.fetchall()}

    async def get_existing_table_names(self, conn: AsyncConnection, dialect: str) -> Set[str]:
        """Returns the set of existing table names in the current database."""
        if dialect == "postgresql":
            query = """
            SELECT table_name FROM information_schema.tables
            WHERE table_schema = current_schema()
            """
        else:
            query = "SELECT name FROM sqlite_master WHERE type = 'table'"

        result = await conn.exec_driver_sql(query)
        return {row[0].lower() for row in result.fetchall()}

    async def verify_or_adopt_baseline(
        self, conn: AsyncConnection, version: str, script_content: str, dialect: str
    ) -> bool:
        """Verifies existing database schema against expected inventory.

        Returns:
            True if migration was adopted as baseline or already recorded.
            False if migration has not been applied and should be executed.
        Raises:
            MigrationChecksumError: If recorded checksum differs from script on disk.
            CorruptedSchemaError: If database contains an incomplete partial schema.
        """
        applied = await self.get_applied_migrations(conn)
        expected_checksum = self.compute_checksum(script_content)

        if version in applied:
            recorded_checksum = applied[version]
            if recorded_checksum != expected_checksum:
                raise MigrationChecksumError(
                    f"Tamper detected in migration {version}! Recorded checksum: {recorded_checksum}, Current file: {expected_checksum}"
                )
            return True

        # Version not in ledger: check actual database tables
        existing_tables = await self.get_existing_table_names(conn, dialect)
        expected_tables = EXPECTED_SCHEMA_INVENTORY.get(version, set())

        present = expected_tables.intersection(existing_tables)
        if len(present) == 0:
            # Clean state: migration needs to run
            return False
        elif len(present) == len(expected_tables):
            # Complete schema already present: adopt baseline
            await conn.execute(
                text("INSERT INTO schema_migrations (version, checksum) VALUES (:version, :checksum)"),
                {"version": version, "checksum": expected_checksum},
            )
            return True
        else:
            missing = expected_tables - present
            raise CorruptedSchemaError(
                f"Corrupted schema detected for migration {version}! Present tables: {present}, Missing tables: {missing}. Manual recovery required."
            )

    async def execute_migration(
        self, engine: AsyncEngine, version: str, direction: str = "up"
    ) -> List[str]:
        """Executes a migration or rollback with strict transaction atomicity,
        distributed advisory locking (PostgreSQL) or write locking (SQLite),
        and ledger verification.
        """
        dialect = self.get_dialect_name(engine)
        script_filename = self.resolve_migration_filename(version, direction, dialect)
        script_content = self.get_migration_sql(script_filename)
        checksum = self.compute_checksum(script_content)
        statements = split_sql_statements(script_content)

        executed_summaries: List[str] = []

        if dialect == "postgresql":
            # PostgreSQL execution: advisory transaction lock within engine.begin()
            async with engine.begin() as conn:
                # 1. Acquire transaction-level advisory lock
                await conn.exec_driver_sql(
                    f"SELECT pg_advisory_xact_lock({PG_MIGRATION_ADVISORY_LOCK_ID});"
                )

                # 2. Ensure ledger exists
                await self.ensure_ledger_table(conn, dialect)

                # 3. For forward migrations, check baseline or tamper
                if direction == "up":
                    already_applied = await self.verify_or_adopt_baseline(
                        conn, version, script_content, dialect
                    )
                    if already_applied:
                        return [f"Migration {version} already applied (verified)"]

                # 4. Execute all statements
                for stmt in statements:
                    await conn.exec_driver_sql(stmt)
                    executed_summaries.append(stmt[:50] + "...")

                # 5. Update ledger
                if direction == "up":
                    await conn.execute(
                        text("INSERT INTO schema_migrations (version, checksum) VALUES (:version, :checksum)"),
                        {"version": version, "checksum": checksum},
                    )
                elif direction == "down":
                    await conn.execute(
                        text("DELETE FROM schema_migrations WHERE version = :version"),
                        {"version": version},
                    )

        else:
            # SQLite execution: explicit BEGIN IMMEDIATE on checked out connection
            async with engine.connect() as conn:
                await conn.exec_driver_sql("BEGIN IMMEDIATE")
                try:
                    # 1. Ensure ledger exists
                    await self.ensure_ledger_table(conn, dialect)

                    # 2. Verify baseline or tamper for forward migrations
                    if direction == "up":
                        already_applied = await self.verify_or_adopt_baseline(
                            conn, version, script_content, dialect
                        )
                        if already_applied:
                            await conn.exec_driver_sql("COMMIT")
                            return [f"Migration {version} already applied (verified)"]

                    # 3. Execute all statements sequentially via driver SQL
                    for stmt in statements:
                        await conn.exec_driver_sql(stmt)
                        executed_summaries.append(stmt[:50] + "...")

                    # 4. Update ledger
                    if direction == "up":
                        await conn.execute(
                            text("INSERT INTO schema_migrations (version, checksum) VALUES (:version, :checksum)"),
                            {"version": version, "checksum": checksum},
                        )
                    elif direction == "down":
                        await conn.execute(
                            text("DELETE FROM schema_migrations WHERE version = :version"),
                            {"version": version},
                        )

                    await conn.exec_driver_sql("COMMIT")
                except Exception:
                    await conn.exec_driver_sql("ROLLBACK")
                    raise

        return executed_summaries

    # -------------------------------------------------------------------------
    # Backward-Compatible Helper Methods for Phases 6–9
    # -------------------------------------------------------------------------

    async def apply_phase6_migration(self, engine: AsyncEngine) -> List[str]:
        """Apply Phase 6 SIEM table creation forward migration."""
        return await self.execute_migration(engine, "0006", "up")

    async def rollback_phase6_migration(self, engine: AsyncEngine) -> List[str]:
        """Rollback Phase 6 SIEM tables cleanly (downgrade)."""
        return await self.execute_migration(engine, "0006", "down")

    async def apply_phase7_migration(self, engine: AsyncEngine) -> List[str]:
        """Apply Phase 7 Threat Intel and Security Graph forward migration."""
        return await self.execute_migration(engine, "0007", "up")

    async def rollback_phase7_migration(self, engine: AsyncEngine) -> List[str]:
        """Rollback Phase 7 Threat Intel and Security Graph tables cleanly (downgrade)."""
        return await self.execute_migration(engine, "0007", "down")

    async def apply_phase8_migration(self, engine: AsyncEngine) -> List[str]:
        """Apply Phase 8.1 Network Security and Asset Discovery forward migration."""
        return await self.execute_migration(engine, "0008", "up")

    async def rollback_phase8_migration(self, engine: AsyncEngine) -> List[str]:
        """Rollback Phase 8.1 Network Security and Asset Discovery tables cleanly (downgrade)."""
        return await self.execute_migration(engine, "0008", "down")

    async def apply_phase9_migration(self, engine: AsyncEngine) -> List[str]:
        """Apply Phase 9 Orchestration & Playbooks forward migration."""
        return await self.execute_migration(engine, "0009", "up")

    async def rollback_phase9_migration(self, engine: AsyncEngine) -> List[str]:
        """Rollback Phase 9 Orchestration & Playbooks tables cleanly (downgrade)."""
        return await self.execute_migration(engine, "0009", "down")

    async def apply_phase10b_migration(self, engine: AsyncEngine) -> List[str]:
        """Apply Phase 10.1B Tenant Session Lifecycle forward migration."""
        return await self.execute_migration(engine, "0010", "up")

    async def rollback_phase10b_migration(self, engine: AsyncEngine) -> List[str]:
        """Rollback Phase 10.1B Tenant Session Lifecycle tables cleanly (downgrade)."""
        return await self.execute_migration(engine, "0010", "down")

    async def apply_phase11_audit_migration(self, engine: AsyncEngine) -> List[str]:
        """Apply persistent audit_ledger table forward migration."""
        return await self.execute_migration(engine, "0011", "up")

    async def rollback_phase11_audit_migration(self, engine: AsyncEngine) -> List[str]:
        """Rollback persistent audit_ledger table cleanly (downgrade)."""
        return await self.execute_migration(engine, "0011", "down")

    async def apply_phase8_ndr_core_migration(self, engine: AsyncEngine) -> List[str]:
        """Apply Phase 8.2-8.4 NDR flow rollups & DNS security logs forward migration."""
        return await self.execute_migration(engine, "0012", "up")

    async def rollback_phase8_ndr_core_migration(self, engine: AsyncEngine) -> List[str]:
        """Rollback Phase 8.2-8.4 NDR flow rollups & DNS security logs tables cleanly."""
        return await self.execute_migration(engine, "0012", "down")


migration_manager = MigrationManager()
