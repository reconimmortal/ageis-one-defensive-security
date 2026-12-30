"""AEGIS ONE — Shared SQLite Write-Through Persistence Helpers.

Used by synchronous service singletons (SIEM, Threat Intel, Security Graph)
to persist state to SQLite when configured and migrated, while preserving
in-memory operation for isolated unit tests.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional


def extract_sqlite_path(db_url: Optional[str]) -> Optional[str]:
    """Extract local file path from a SQLite SQLAlchemy URL, or None if not file-backed."""
    if not db_url or not db_url.startswith("sqlite") or ":memory:" in db_url:
        return None
    for prefix in ("sqlite+aiosqlite:///", "sqlite:///"):
        if db_url.startswith(prefix):
            return str(Path(db_url[len(prefix) :]))
    return None


def sqlite_table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
    """Return True if table_name exists in the connected SQLite database."""
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (table_name,),
    ).fetchone()
    return row is not None


@contextmanager
def open_sqlite_if_ready(
    sqlite_path: Optional[str],
    required_table: str,
) -> Iterator[Optional[sqlite3.Connection]]:
    """Yield an open sqlite3.Connection if sqlite_path exists and has required_table, else None."""
    if not sqlite_path or not Path(sqlite_path).exists():
        yield None
        return
    conn = sqlite3.connect(sqlite_path, timeout=5.0)
    try:
        if not sqlite_table_exists(conn, required_table):
            yield None
            return
        yield conn
    finally:
        conn.close()
