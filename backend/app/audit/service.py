"""AEGIS ONE — Tamper-Evident Cryptographic Audit Logging Service.

Computes append-only running SHA-256 HMAC chains for all security activities.
"""

import hashlib
import hmac
import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from backend.app.core.config import settings

# Type alias for clarity
Tuple_Result = Tuple[bool, str, int]


class AuditEntry(BaseModel):
    """Schema for a single cryptographically chained audit log entry."""

    id: str
    organization_id: str
    user_id: Optional[str]
    actor_email: str
    action: str
    entity_type: str
    entity_id: Optional[str]
    outcome: str  # SUCCESS | FAILURE | DENIED
    ip_address: str
    context: Dict[str, Any]
    prev_hash: str
    hmac_signature: str
    timestamp: str


class AuditService:
    """Tamper-evident audit logging service with HMAC chain verification."""

    GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000"

    def __init__(self, db_url: Optional[str] = None):
        self._entries: List[AuditEntry] = []
        self._lock = threading.Lock()
        self._sqlite_path: Optional[str] = None
        # Derive dedicated audit signing key from master secret using SHA-256
        self._audit_key = hashlib.sha256(
            (settings.AEGIS_SECRET_KEY.get_secret_value() + ":audit_ledger").encode("utf-8")
        ).digest()
        if db_url:
            self.configure_persistence(db_url)

    @staticmethod
    def _extract_sqlite_path(db_url: str) -> Optional[str]:
        """Extract local file path from a SQLite SQLAlchemy URL, or None if not file-backed."""
        if not db_url.startswith("sqlite"):
            return None
        if ":memory:" in db_url:
            return None
        for prefix in ("sqlite+aiosqlite:///", "sqlite:///"):
            if db_url.startswith(prefix):
                raw_path = db_url[len(prefix) :]
                return str(Path(raw_path))
        return None

    def configure_persistence(self, db_url: Optional[str]) -> None:
        """Enable synchronous SQLite persistence for a given database URL."""
        with self._lock:
            self._sqlite_path = self._extract_sqlite_path(db_url) if db_url else None

    def _row_to_entry(self, row: Tuple[Any, ...]) -> AuditEntry:
        ctx = json.loads(row[9] or "{}")
        return AuditEntry(
            id=row[0],
            organization_id=row[1],
            user_id=row[2],
            actor_email=row[3],
            action=row[4],
            entity_type=row[5],
            entity_id=row[6],
            outcome=row[7],
            ip_address=row[8],
            context=ctx,
            prev_hash=row[10],
            hmac_signature=row[11],
            timestamp=row[12],
        )

    def load_from_db(self) -> int:
        """Load persisted audit entries from SQLite ordered by sequence number."""
        with self._lock:
            if not self._sqlite_path or not Path(self._sqlite_path).exists():
                return len(self._entries)
            conn = sqlite3.connect(self._sqlite_path, timeout=5.0)
            try:
                table_exists = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit_ledger'"
                ).fetchone()
                if not table_exists:
                    return len(self._entries)
                rows = conn.execute(
                    "SELECT id, organization_id, user_id, actor_email, action, entity_type, "
                    "entity_id, outcome, ip_address, context_json, prev_hash, hmac_signature, timestamp "
                    "FROM audit_ledger ORDER BY seq ASC"
                ).fetchall()
                self._entries = [self._row_to_entry(r) for r in rows]
                return len(self._entries)
            finally:
                conn.close()

    async def aload_from_db(self, engine: AsyncEngine) -> int:
        """Load persisted audit entries using an async SQLAlchemy engine (SQLite or PostgreSQL)."""
        self.configure_persistence(engine.url.render_as_string(hide_password=False))
        try:
            async with engine.connect() as conn:
                result = await conn.execute(
                    text(
                        "SELECT id, organization_id, user_id, actor_email, action, entity_type, "
                        "entity_id, outcome, ip_address, context_json, prev_hash, hmac_signature, timestamp "
                        "FROM audit_ledger ORDER BY seq ASC"
                    )
                )
                rows = result.fetchall()
                with self._lock:
                    self._entries = [self._row_to_entry(tuple(r)) for r in rows]
                    return len(self._entries)
        except Exception:
            # Table may not exist yet before migration 0011 is applied
            return len(self._entries)

    def _persist_sqlite_entry(self, entry: AuditEntry) -> None:
        """Persist a single audit entry to SQLite if the audit_ledger table exists."""
        if not self._sqlite_path:
            return
        conn = sqlite3.connect(self._sqlite_path, timeout=5.0)
        try:
            table_exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit_ledger'"
            ).fetchone()
            if not table_exists:
                return
            conn.execute(
                "INSERT INTO audit_ledger "
                "(id, organization_id, user_id, actor_email, action, entity_type, "
                "entity_id, outcome, ip_address, context_json, prev_hash, hmac_signature, timestamp) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    entry.id,
                    entry.organization_id,
                    entry.user_id,
                    entry.actor_email,
                    entry.action,
                    entry.entity_type,
                    entry.entity_id,
                    entry.outcome,
                    entry.ip_address,
                    json.dumps(entry.context, sort_keys=True),
                    entry.prev_hash,
                    entry.hmac_signature,
                    entry.timestamp,
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def _compute_entry_hmac(self, canonical_payload: str, prev_hash: str) -> str:
        """Calculate HMAC-SHA256 digest over the canonical payload bound to prev_hash."""
        data_to_sign = f"{prev_hash}|{canonical_payload}".encode("utf-8")
        return hmac.new(self._audit_key, data_to_sign, hashlib.sha256).hexdigest()

    def record_event(
        self,
        organization_id: str,
        actor_email: str,
        action: str,
        entity_type: str,
        outcome: str = "SUCCESS",
        user_id: Optional[str] = None,
        entity_id: Optional[str] = None,
        ip_address: str = "127.0.0.1",
        context: Optional[Dict[str, Any]] = None,
    ) -> AuditEntry:
        """Append an event to the ledger and compute its running HMAC chain."""
        entry_id = str(uuid.uuid4())
        timestamp = datetime.now(timezone.utc).isoformat()
        ctx = context or {}

        with self._lock:
            prev_hash = self._entries[-1].hmac_signature if self._entries else self.GENESIS_HASH

            # Canonical string representation for signing
            canonical_dict = {
                "id": entry_id,
                "organization_id": organization_id,
                "actor_email": actor_email,
                "action": action,
                "entity_type": entity_type,
                "entity_id": str(entity_id),
                "outcome": outcome,
                "timestamp": timestamp,
                "context": ctx,
            }
            canonical_str = json.dumps(canonical_dict, sort_keys=True)
            signature = self._compute_entry_hmac(canonical_str, prev_hash)

            entry = AuditEntry(
                id=entry_id,
                organization_id=organization_id,
                user_id=user_id,
                actor_email=actor_email,
                action=action,
                entity_type=entity_type,
                entity_id=entity_id,
                outcome=outcome,
                ip_address=ip_address,
                context=ctx,
                prev_hash=prev_hash,
                hmac_signature=signature,
                timestamp=timestamp,
            )

            self._entries.append(entry)
            self._persist_sqlite_entry(entry)
            return entry

    def get_entries(self, organization_id: Optional[str] = None) -> List[AuditEntry]:
        """Retrieve audit ledger entries, optionally filtered by tenant."""
        if organization_id:
            return [e for e in self._entries if e.organization_id == organization_id]
        return list(self._entries)

    def verify_chain_integrity(self, organization_id: Optional[str] = None) -> Tuple_Result:
        """Verify the cryptographic consistency of the audit chain.

        When organization_id is provided, still verifies full chain linkage
        while returning only the tenant-scoped verified entry count to prevent
        cross-tenant volume disclosure.
        Returns (is_valid, error_message, verified_count)
        """
        if not self._entries:
            return True, "Audit ledger is empty.", 0

        expected_prev = self.GENESIS_HASH
        tenant_count = 0
        for idx, entry in enumerate(self._entries):
            if organization_id is None or entry.organization_id == organization_id:
                tenant_count += 1

            # 1. Verify prev_hash link
            if entry.prev_hash != expected_prev:
                if organization_id is not None and entry.organization_id != organization_id:
                    return False, "Audit chain integrity verification failed.", tenant_count
                return False, f"Broken chain link at index {idx} (ID: {entry.id})", idx

            # 2. Recompute canonical payload signature
            canonical_dict = {
                "id": entry.id,
                "organization_id": entry.organization_id,
                "actor_email": entry.actor_email,
                "action": entry.action,
                "entity_type": entry.entity_type,
                "entity_id": str(entry.entity_id),
                "outcome": entry.outcome,
                "timestamp": entry.timestamp,
                "context": entry.context,
            }
            canonical_str = json.dumps(canonical_dict, sort_keys=True)
            recomputed = self._compute_entry_hmac(canonical_str, expected_prev)

            if not hmac.compare_digest(entry.hmac_signature, recomputed):
                if organization_id is not None and entry.organization_id != organization_id:
                    return False, "Audit chain integrity verification failed.", tenant_count
                return False, f"Tampered entry detected at index {idx} (ID: {entry.id})", idx

            expected_prev = entry.hmac_signature

        return True, "Audit chain integrity verified. Zero tampering detected.", tenant_count


# Global singleton audit service instance
audit_service = AuditService()
