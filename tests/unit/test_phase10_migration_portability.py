"""AEGIS ONE Phase 10.1A — Unit Tests for Migration Portability & Runner Hardening.

Validates tokenizer grammar, SQLite atomic rollback, write-locking,
tamper detection, and schema baseline adoption.
"""

import os
import tempfile
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from backend.app.db.migrations.manager import (
    CorruptedSchemaError,
    MigrationChecksumError,
    MigrationManager,
    split_sql_statements,
)


def test_tokenizer_handles_quoted_semicolons():
    """Verify tokenizer does not split on semicolons inside single or double quotes."""
    sql = """
    CREATE TABLE audit (
        id VARCHAR(36) PRIMARY KEY,
        payload TEXT DEFAULT 'semi;colon;in;string',
        \"col;name\" TEXT
    );
    INSERT INTO audit (id, payload) VALUES ('1', 'another;one');
    """
    stmts = split_sql_statements(sql)
    assert len(stmts) == 2
    assert "payload TEXT DEFAULT 'semi;colon;in;string'" in stmts[0]
    assert "\"col;name\" TEXT" in stmts[0]
    assert "INSERT INTO audit" in stmts[1]


def test_tokenizer_handles_comments_with_semicolons():
    """Verify tokenizer ignores semicolons in line and block comments."""
    sql = """
    -- Line comment with ; semicolon
    CREATE TABLE t1 (id INT);
    /* Block comment
       with ; multiple ;
       semicolons */
    CREATE TABLE t2 (id INT);
    """
    stmts = split_sql_statements(sql)
    assert len(stmts) == 2
    assert "CREATE TABLE t1 (id INT)" in stmts[0]
    assert "CREATE TABLE t2 (id INT)" in stmts[1]


def test_tokenizer_handles_escaped_quotes():
    """Verify tokenizer handles single quotes escaped as ''."""
    sql = """
    INSERT INTO t VALUES ('It''s a test; with semicolons;');
    SELECT * FROM t;
    """
    stmts = split_sql_statements(sql)
    assert len(stmts) == 2
    assert "It''s a test; with semicolons;" in stmts[0]


@pytest.mark.asyncio
async def test_sqlite_immediate_write_lock_and_concurrency():
    """Verify BEGIN IMMEDIATE prevents concurrent writes on the same SQLite database."""
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        db_path = tmp.name

    engine1 = None
    engine2 = None
    try:
        url = f"sqlite+aiosqlite:///{db_path}"
        engine1 = create_async_engine(url, connect_args={"timeout": 0.3})
        engine2 = create_async_engine(url, connect_args={"timeout": 0.3})

        async with engine1.connect() as conn1:
            await conn1.exec_driver_sql("BEGIN IMMEDIATE")
            await conn1.exec_driver_sql("CREATE TABLE t1 (id INT)")

            # Concurrent connection must encounter lock contention
            async with engine2.connect() as conn2:
                with pytest.raises(Exception) as exc_info:
                    await conn2.exec_driver_sql("BEGIN IMMEDIATE")
                assert "locked" in str(exc_info.value).lower()

            await conn1.exec_driver_sql("COMMIT")

    finally:
        if engine1:
            await engine1.dispose()
        if engine2:
            await engine2.dispose()
        if os.path.exists(db_path):
            try:
                os.remove(db_path)
            except FileNotFoundError:
                pass  # file may already be removed, ignore safely


@pytest.mark.asyncio
async def test_sqlite_atomic_rollback_on_failure():
    """Verify a mid-migration failure leaves zero leaked tables after rollback."""
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        db_path = tmp.name

    engine = None
    try:
        url = f"sqlite+aiosqlite:///{db_path}"
        engine = create_async_engine(url)

        async with engine.connect() as conn:
            await conn.exec_driver_sql("BEGIN IMMEDIATE")
            await conn.exec_driver_sql("CREATE TABLE should_not_exist (id INT)")
            # Simulate failure and rollback
            await conn.exec_driver_sql("ROLLBACK")

        # Verify table was rolled back cleanly
        async with engine.connect() as conn:
            res = await conn.exec_driver_sql(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='should_not_exist'"
            )
            assert len(res.fetchall()) == 0

    finally:
        if engine:
            await engine.dispose()
        if os.path.exists(db_path):
            try:
                os.remove(db_path)
            except FileNotFoundError:
                pass  # file may already be removed, ignore safely


@pytest.mark.asyncio
async def test_migration_manager_ledger_and_tamper_detection(tmp_path: Path):
    """Verify SHA-256 recording and tamper detection in MigrationManager."""
    mgr = MigrationManager(migrations_dir=tmp_path)

    # Create dummy migration
    up_sql = tmp_path / "0001_test_up.sql"
    up_sql.write_text("CREATE TABLE test_ledger (id INT);", encoding="utf-8")

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")

    # 1. First execution creates ledger and table
    results = await mgr.execute_migration(engine, "0001", "up")
    assert len(results) == 1

    # 2. Re-running without modification detects already applied
    results2 = await mgr.execute_migration(engine, "0001", "up")
    assert "already applied" in results2[0]

    # 3. Tampering with migration file raises MigrationChecksumError
    up_sql.write_text("CREATE TABLE test_ledger (id INT, tampered INT);", encoding="utf-8")
    with pytest.raises(MigrationChecksumError):
        await mgr.execute_migration(engine, "0001", "up")

    await engine.dispose()


@pytest.mark.asyncio
async def test_corrupted_partial_schema_detection(tmp_path: Path):
    """Verify that partial existence of tables triggers CorruptedSchemaError."""
    mgr = MigrationManager(migrations_dir=tmp_path)
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")

    # Pre-create only 1 out of 4 tables for Phase 6
    async with engine.connect() as conn:
        await conn.exec_driver_sql("CREATE TABLE siem_events (id TEXT);")
        await conn.commit()

    # Attempting to adopt 0006 baseline should detect partial schema and fail
    with pytest.raises(CorruptedSchemaError) as exc_info:
        async with engine.connect() as conn:
            await mgr.ensure_ledger_table(conn, "sqlite")
            await mgr.verify_or_adopt_baseline(
                conn, "0006", "dummy sql", "sqlite"
            )

    assert "Corrupted schema detected" in str(exc_info.value)
    await engine.dispose()


@pytest.mark.asyncio
async def test_parameterized_schema_migrations_ledger_crud_and_ordering(tmp_path: Path):
    """Verify parameterized schema_migrations insertion, lookup, ordering, duplicate handling, and rollback."""
    mgr = MigrationManager(migrations_dir=tmp_path)
    (tmp_path / "0001_first_up.sql").write_text("CREATE TABLE t_first (id INT);", encoding="utf-8")
    (tmp_path / "0001_first_down.sql").write_text("DROP TABLE t_first;", encoding="utf-8")
    (tmp_path / "0002_second_up.sql").write_text("CREATE TABLE t_second (id INT);", encoding="utf-8")
    (tmp_path / "0002_second_down.sql").write_text("DROP TABLE t_second;", encoding="utf-8")

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    try:
        await mgr.execute_migration(engine, "0001", "up")
        await mgr.execute_migration(engine, "0002", "up")

        async with engine.connect() as conn:
            applied = await mgr.get_applied_migrations(conn)
            assert list(applied.keys()) == ["0001", "0002"]
            assert applied["0001"] == mgr.compute_checksum("CREATE TABLE t_first (id INT);")

        # Duplicate execution is idempotent
        dup_res = await mgr.execute_migration(engine, "0001", "up")
        assert "already applied" in dup_res[0]

        # Rollback deletes only the rolled-back version via parameterized DELETE
        await mgr.execute_migration(engine, "0002", "down")
        async with engine.connect() as conn:
            applied_after = await mgr.get_applied_migrations(conn)
            assert list(applied_after.keys()) == ["0001"]
    finally:
        await engine.dispose()
