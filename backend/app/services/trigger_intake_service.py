"""
AEGIS ONE — Phase 9 Trigger Intake Service
Accepts, deduplicates, and queues trigger events from internal AEGIS ONE domains.

Safety invariants:
- Synthetic/mock alerts from NetworkDashboardService NEVER trigger playbooks
- Events older than 1h are rejected (replay attack prevention)
- Bounded queue: max 1000 pending triggers per tenant
- Dedup via SHA-256 payload_digest + (tenant_id, source_domain, source_event_id) uniqueness
"""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Union
from uuid import uuid4

from sqlalchemy import select

from backend.app.db.models.orchestration_orm import OrchTriggerEvent
from backend.app.db.session import AsyncSessionLocal
from backend.app.models.orchestration import (
    EpistemicCategory,
    TriggerEnvelope,
    TriggerSourceDomain,
)

logger = logging.getLogger(__name__)

REPLAY_WINDOW_HOURS = 1
MAX_PENDING_PER_TENANT = 1000


def _compute_payload_digest(data: dict) -> str:
    """SHA-256 of canonical JSON payload for dedup."""
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


class TriggerIntakeService:
    """Accepts trigger events from AEGIS ONE internal domains."""

    async def submit_trigger(self, trigger: TriggerEnvelope) -> dict:
        """
        Submit a trigger event for orchestration intake.
        Returns {"status": "QUEUED"|"DUPLICATE"|"STALE"|"QUEUE_FULL"|"SYNTHETIC_REJECTED"|"ERROR", "trigger_id": ...}
        """
        # Safety: reject synthetic/mock signals immediately
        if not trigger.is_authentic:
            logger.warning(
                "trigger_intake_rejected_synthetic",
                extra={"trigger_id": trigger.trigger_id, "tenant": trigger.tenant_id},
            )
            return {"status": "SYNTHETIC_REJECTED", "trigger_id": trigger.trigger_id}

        # Replay window check
        if trigger.source_event_ts is not None:
            age = datetime.utcnow() - trigger.source_event_ts
            if age > timedelta(hours=REPLAY_WINDOW_HOURS):
                logger.warning(
                    "trigger_intake_rejected_stale",
                    extra={"trigger_id": trigger.trigger_id, "age_hours": age.total_seconds() / 3600},
                )
                return {"status": "STALE", "trigger_id": trigger.trigger_id}

        async with AsyncSessionLocal() as session:
            async with session.begin():
                # Bounded queue check
                from sqlalchemy import func

                count_result = await session.execute(
                    select(func.count(OrchTriggerEvent.id)).where(
                        OrchTriggerEvent.tenant_id == trigger.tenant_id,
                        OrchTriggerEvent.status == "PENDING",
                    )
                )
                pending_count = count_result.scalar_one_or_none() or 0
                if pending_count >= MAX_PENDING_PER_TENANT:
                    return {"status": "QUEUE_FULL", "trigger_id": trigger.trigger_id}

                # Dedup check: same (tenant_id, source_domain, source_event_id)
                existing = await session.execute(
                    select(OrchTriggerEvent).where(
                        OrchTriggerEvent.tenant_id == trigger.tenant_id,
                        OrchTriggerEvent.source_domain == trigger.source_domain.value,
                        OrchTriggerEvent.source_event_id == trigger.source_event_id,
                    )
                )
                if existing.scalar_one_or_none() is not None:
                    return {"status": "DUPLICATE", "trigger_id": trigger.trigger_id}

                row = OrchTriggerEvent(
                    trigger_id=trigger.trigger_id,
                    tenant_id=trigger.tenant_id,
                    source_domain=trigger.source_domain.value,
                    source_event_id=trigger.source_event_id,
                    payload_digest=trigger.payload_digest,
                    severity=trigger.severity,
                    confidence=trigger.confidence,
                    epistemic_category=trigger.epistemic_category.value,
                    is_authentic=trigger.is_authentic,
                    raw_payload_json=json.dumps(trigger.raw_payload),
                    received_at=trigger.received_at,
                    source_event_ts=trigger.source_event_ts,
                    status="PENDING",
                )
                session.add(row)

        logger.info("trigger_intake_queued", extra={"trigger_id": trigger.trigger_id, "tenant": trigger.tenant_id})
        return {"status": "QUEUED", "trigger_id": trigger.trigger_id}

    async def get_pending_triggers(self, tenant_id: str) -> List[TriggerEnvelope]:
        """Return all pending triggers for a tenant."""
        async with AsyncSessionLocal() as session:
            result = await session.execute(
                select(OrchTriggerEvent)
                .where(
                    OrchTriggerEvent.tenant_id == tenant_id,
                    OrchTriggerEvent.status == "PENDING",
                )
                .order_by(OrchTriggerEvent.received_at.asc())
            )
            rows = result.scalars().all()

        return [self._row_to_envelope(r) for r in rows]

    async def get_dlq(self, tenant_id: str) -> List[TriggerEnvelope]:
        """Return all dead-letter queue entries for a tenant."""
        async with AsyncSessionLocal() as session:
            result = await session.execute(
                select(OrchTriggerEvent)
                .where(
                    OrchTriggerEvent.tenant_id == tenant_id,
                    OrchTriggerEvent.status == "DLQ",
                )
                .order_by(OrchTriggerEvent.received_at.desc())
            )
            rows = result.scalars().all()
        return [self._row_to_envelope(r) for r in rows]

    async def mark_processed(self, trigger_id: str, tenant_id: str) -> None:
        """Mark a trigger as processed."""
        async with AsyncSessionLocal() as session:
            async with session.begin():
                result = await session.execute(
                    select(OrchTriggerEvent).where(
                        OrchTriggerEvent.trigger_id == trigger_id,
                        OrchTriggerEvent.tenant_id == tenant_id,
                    )
                )
                row = result.scalar_one_or_none()
                if row:
                    row.status = "PROCESSED"

    async def move_to_dlq(self, trigger_id: str, tenant_id: str, reason: str) -> None:
        """Move a trigger to the dead-letter queue."""
        async with AsyncSessionLocal() as session:
            async with session.begin():
                result = await session.execute(
                    select(OrchTriggerEvent).where(
                        OrchTriggerEvent.trigger_id == trigger_id,
                        OrchTriggerEvent.tenant_id == tenant_id,
                    )
                )
                row = result.scalar_one_or_none()
                if row:
                    row.status = "DLQ"

    async def submit_manual_trigger(
        self,
        payload: dict,
        tenant_id: str,
        actor_email: str,
    ) -> TriggerEnvelope:
        """Submit a manual trigger from an analyst."""
        # Sanitize payload — treat as untrusted
        sanitized = _sanitize_trigger_payload(payload)
        digest = _compute_payload_digest(sanitized)

        trigger = TriggerEnvelope(
            trigger_id=str(uuid4()),
            tenant_id=tenant_id,
            source_domain=TriggerSourceDomain.MANUAL,
            source_event_id=f"manual-{digest[:16]}",
            payload_digest=digest,
            severity=str(payload.get("severity", "MEDIUM")),
            confidence=float(payload.get("confidence", 0.9)),
            epistemic_category=EpistemicCategory.OBSERVED_FACT,
            is_authentic=True,
            raw_payload=sanitized,
            received_at=datetime.utcnow(),
        )
        await self.submit_trigger(trigger)
        return trigger

    # ---------------------------------------------------------------------------
    # Domain Adapters
    # ---------------------------------------------------------------------------

    def adapt_network_detection(self, alert: dict, is_authentic: bool) -> Optional[TriggerEnvelope]:
        """
        Adapt a network detection to a trigger.
        MUST return None if is_authentic=False (synthetic mock alert).
        """
        if not is_authentic:
            return None

        payload = {k: v for k, v in alert.items() if isinstance(v, (str, int, float, bool, type(None)))}
        digest = _compute_payload_digest(payload)

        return TriggerEnvelope(
            trigger_id=str(uuid4()),
            tenant_id=alert.get("tenant_id", "unknown"),
            source_domain=TriggerSourceDomain.NETWORK,
            source_event_id=alert.get("alert_id", digest[:32]),
            payload_digest=digest,
            severity=str(alert.get("severity", "MEDIUM")),
            confidence=float(alert.get("confidence", 0.7)),
            epistemic_category=EpistemicCategory.OBSERVED_FACT,
            is_authentic=True,
            raw_payload=payload,
            received_at=datetime.utcnow(),
        )

    def adapt_deception_interaction(self, record: dict) -> TriggerEnvelope:
        """Adapt a DeceptionInteractionRecord to a TriggerEnvelope."""
        payload = {k: v for k, v in record.items() if isinstance(v, (str, int, float, bool, type(None)))}
        digest = _compute_payload_digest(payload)

        return TriggerEnvelope(
            trigger_id=str(uuid4()),
            tenant_id=record.get("tenant_id", "unknown"),
            source_domain=TriggerSourceDomain.DECEPTION,
            source_event_id=record.get("interaction_id", digest[:32]),
            payload_digest=digest,
            severity="HIGH",
            confidence=0.95,
            epistemic_category=EpistemicCategory.SYNTHETIC_DECOY,
            is_authentic=True,
            raw_payload=payload,
            received_at=datetime.utcnow(),
        )

    def adapt_siem_alert(self, alert: dict) -> TriggerEnvelope:
        """Adapt a SIEM detection alert to a TriggerEnvelope."""
        payload = {k: v for k, v in alert.items() if isinstance(v, (str, int, float, bool, type(None)))}
        digest = _compute_payload_digest(payload)
        return TriggerEnvelope(
            trigger_id=str(uuid4()),
            tenant_id=alert.get("tenant_id", "unknown"),
            source_domain=TriggerSourceDomain.SIEM,
            source_event_id=alert.get("alert_id", digest[:32]),
            payload_digest=digest,
            severity=str(alert.get("severity", "MEDIUM")),
            confidence=float(alert.get("confidence", 0.8)),
            epistemic_category=EpistemicCategory.OBSERVED_FACT,
            is_authentic=True,
            raw_payload=payload,
            received_at=datetime.utcnow(),
        )

    def adapt_ioc_match(self, match: dict) -> TriggerEnvelope:
        """Adapt an IoC match result to a TriggerEnvelope."""
        payload = {k: v for k, v in match.items() if isinstance(v, (str, int, float, bool, type(None)))}
        digest = _compute_payload_digest(payload)
        return TriggerEnvelope(
            trigger_id=str(uuid4()),
            tenant_id=match.get("tenant_id", "unknown"),
            source_domain=TriggerSourceDomain.THREAT_INTEL,
            source_event_id=match.get("match_id", digest[:32]),
            payload_digest=digest,
            severity=str(match.get("severity", "HIGH")),
            confidence=float(match.get("confidence", 0.85)),
            epistemic_category=EpistemicCategory.OBSERVED_FACT,
            is_authentic=True,
            raw_payload=payload,
            received_at=datetime.utcnow(),
        )

    def _row_to_envelope(self, row: OrchTriggerEvent) -> TriggerEnvelope:
        try:
            raw = json.loads(row.raw_payload_json or "{}")
        except Exception:
            raw = {}
        return TriggerEnvelope(
            trigger_id=row.trigger_id,
            tenant_id=row.tenant_id,
            source_domain=TriggerSourceDomain(row.source_domain),
            source_event_id=row.source_event_id,
            payload_digest=row.payload_digest,
            severity=row.severity,
            confidence=row.confidence,
            epistemic_category=EpistemicCategory(row.epistemic_category),
            is_authentic=bool(row.is_authentic),
            raw_payload=raw,
            received_at=row.received_at or datetime.utcnow(),
            source_event_ts=row.source_event_ts,
            matched_playbook_id=row.matched_playbook_id,
            status=row.status,
        )


def _sanitize_trigger_payload(
    payload: Dict[str, object],
) -> Dict[str, Union[str, int, float, bool, None]]:
    """Sanitize untrusted trigger payload — keep only safe scalar types, truncate strings."""
    MAX_STR_LEN = 512
    result: Dict[str, Union[str, int, float, bool, None]] = {}
    for k, v in payload.items():
        if not isinstance(k, str):
            continue
        k_safe = k[:64]
        if isinstance(v, str):
            result[k_safe] = v[:MAX_STR_LEN]
        elif isinstance(v, (int, float, bool)):
            result[k_safe] = v
        elif v is None:
            result[k_safe] = None
        # Discard nested objects, lists — no nested execution
    return result


trigger_intake_service = TriggerIntakeService()
