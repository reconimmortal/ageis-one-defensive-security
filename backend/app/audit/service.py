"""AEGIS ONE — Tamper-Evident Cryptographic Audit Logging Service.

Computes append-only running SHA-256 HMAC chains for all security activities.
"""

import hashlib
import hmac
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from pydantic import BaseModel

from backend.app.core.config import settings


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

    def __init__(self):
        self._entries: List[AuditEntry] = []
        # Derive dedicated audit signing key from master secret using SHA-256
        self._audit_key = hashlib.sha256(
            (settings.AEGIS_SECRET_KEY.get_secret_value() + ":audit_ledger").encode("utf-8")
        ).digest()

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
        prev_hash = self._entries[-1].hmac_signature if self._entries else self.GENESIS_HASH
        ctx = context or {}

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
        return entry

    def get_entries(self, organization_id: Optional[str] = None) -> List[AuditEntry]:
        """Retrieve audit ledger entries, optionally filtered by tenant."""
        if organization_id:
            return [e for e in self._entries if e.organization_id == organization_id]
        return list(self._entries)

    def verify_chain_integrity(self) -> Tuple_Result:
        """Verify the cryptographic consistency of the entire audit chain.

        Returns (is_valid, error_message, verified_count)
        """
        if not self._entries:
            return True, "Audit ledger is empty.", 0

        expected_prev = self.GENESIS_HASH
        for idx, entry in enumerate(self._entries):
            # 1. Verify prev_hash link
            if entry.prev_hash != expected_prev:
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
                return False, f"Tampered entry detected at index {idx} (ID: {entry.id})", idx

            expected_prev = entry.hmac_signature

        return True, "Audit chain integrity verified. Zero tampering detected.", len(self._entries)


# Type alias for clarity
from typing import Tuple
Tuple_Result = Tuple[bool, str, int]

# Global singleton audit service instance
audit_service = AuditService()
