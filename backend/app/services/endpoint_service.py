"""AEGIS ONE Phase 5 — Endpoint & FIM Service.

Manages endpoint inventory and FIM event storage.
Integrates with the existing audit service for security event recording.
"""

import logging
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from backend.app.audit.service import audit_service
from backend.app.models.endpoint import EndpointRecord, FIMEventRecord

logger = logging.getLogger("aegis.backend.endpoint_service")

# Maximum FIM events retained per device (prevents unbounded memory growth)
MAX_EVENTS_PER_DEVICE = 10_000
# Maximum total endpoints
MAX_ENDPOINTS = 1_000


class EndpointService:
    """In-memory endpoint inventory and FIM event store.

    Thread-safety note: for Phase 5 (single-process), dict operations
    in CPython are GIL-protected. Production would use a persistent store.
    """

    def __init__(self):
        # (tenant_id, device_id) -> EndpointRecord
        self._endpoints: Dict[Tuple[str, str], EndpointRecord] = {}
        # (tenant_id, device_id) -> List[FIMEventRecord] (bounded)
        self._fim_events: Dict[Tuple[str, str], List[FIMEventRecord]] = {}

    def register_endpoint(
        self,
        device_id: str,
        hostname: str,
        platform_name: str,
        platform_version: str,
        sensor_version: str,
        registered_at: str,
        tenant_id: str = "default-tenant",
        actor_email: str = "sensor",
    ) -> Tuple[bool, str, Optional[EndpointRecord]]:
        """Register or update an endpoint in the inventory.

        Returns (created, message, record).
        created=False means the endpoint already existed (update).
        """
        key = (tenant_id, device_id)
        if len(self._endpoints) >= MAX_ENDPOINTS and key not in self._endpoints:
            return False, "Endpoint inventory capacity exceeded.", None

        existing = self._endpoints.get(key)
        if existing:
            existing.touch()
            existing.sensor_version = sensor_version
            logger.info(f"Endpoint updated: {device_id} ({hostname}) for tenant {tenant_id}")
            return False, "Endpoint updated.", existing

        record = EndpointRecord(
            device_id=device_id,
            hostname=hostname,
            platform_name=platform_name,
            platform_version=platform_version,
            sensor_version=sensor_version,
            registered_at=registered_at,
            tenant_id=tenant_id,
            registered_by=actor_email,
        )
        self._endpoints[key] = record
        self._fim_events[key] = []

        audit_service.record_event(
            organization_id=tenant_id,
            actor_email=actor_email,
            action="ENDPOINT_REGISTERED",
            entity_type="ENDPOINT",
            entity_id=device_id,
            outcome="SUCCESS",
            context={"hostname": hostname, "platform": platform_name, "tenant_id": tenant_id},
        )
        logger.info(f"Endpoint registered: {device_id} ({hostname}) for tenant {tenant_id}")
        return True, "Endpoint registered successfully.", record

    def get_endpoint(self, device_id: str, tenant_id: str = "default-tenant") -> Optional[EndpointRecord]:
        return self._endpoints.get((tenant_id, device_id))

    def list_endpoints(self, tenant_id: Optional[str] = None) -> List[EndpointRecord]:
        if tenant_id:
            return [e for (t, d), e in self._endpoints.items() if t == tenant_id]
        return list(self._endpoints.values())

    def store_fim_events(
        self,
        device_id: str,
        events: List[Dict],
        tenant_id: str = "default-tenant",
        actor_email: str = "sensor",
    ) -> Tuple[int, int]:
        """Store FIM events for a device. Returns (accepted, rejected)."""
        key = (tenant_id, device_id)
        endpoint = self._endpoints.get(key)
        if endpoint is None:
            logger.warning(f"Received events from unknown device: {device_id} in tenant {tenant_id}")
            # Auto-register minimal endpoint record for unknown devices
            self._endpoints[key] = EndpointRecord(
                device_id=device_id,
                hostname=events[0].get("hostname", "unknown") if events else "unknown",
                platform_name="Unknown",
                platform_version="Unknown",
                sensor_version="Unknown",
                registered_at=datetime.now(timezone.utc).isoformat(),
                tenant_id=tenant_id,
            )
            self._fim_events[key] = []

        endpoint = self._endpoints[key]
        endpoint.touch()

        event_list = self._fim_events.setdefault(key, [])
        accepted = 0
        rejected = 0

        seen_ids = {e.event_id for e in event_list}

        for raw_event in events:
            # Duplicate detection
            event_id = raw_event.get("event_id", "")
            if event_id and event_id in seen_ids:
                logger.debug(f"Duplicate event suppressed: {event_id}")
                rejected += 1
                continue

            # Validate required fields
            if "event_type" not in raw_event or "device_id" not in raw_event:
                rejected += 1
                continue

            # Enforce device_id matches authenticated sender
            if raw_event["device_id"] != device_id:
                logger.warning(
                    f"Event device_id mismatch: claimed={raw_event['device_id']} "
                    f"authenticated={device_id}"
                )
                rejected += 1
                continue

            try:
                record = FIMEventRecord.from_dict(raw_event, tenant_id=tenant_id)
            except (KeyError, TypeError) as exc:
                logger.warning(f"Malformed FIM event rejected: {exc}")
                rejected += 1
                continue

            # Bounded storage: evict oldest if at limit
            if len(event_list) >= MAX_EVENTS_PER_DEVICE:
                event_list.pop(0)

            event_list.append(record)
            seen_ids.add(record.event_id)
            accepted += 1

            # Audit high-severity events
            if record.severity in ("HIGH", "CRITICAL"):
                audit_service.record_event(
                    organization_id=tenant_id,
                    actor_email=actor_email,
                    action=f"FIM_{record.event_type}",
                    entity_type="FILE",
                    entity_id=record.path or device_id,
                    outcome="DETECTED",
                    context={
                        "device_id": device_id,
                        "tenant_id": tenant_id,
                        "hostname": record.hostname,
                        "severity": record.severity,
                        "sha256_after": record.sha256_after,
                        "sha256_baseline": record.sha256_baseline,
                    },
                )

        logger.info(
            f"FIM events stored for {device_id} (tenant {tenant_id}): accepted={accepted}, rejected={rejected}"
        )
        return accepted, rejected

    def get_fim_events(
        self,
        device_id: Optional[str] = None,
        event_type: Optional[str] = None,
        severity: Optional[str] = None,
        tenant_id: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[FIMEventRecord]:
        """Query FIM events with optional filtering."""
        if device_id:
            if tenant_id:
                all_events = list(self._fim_events.get((tenant_id, device_id), []))
            else:
                all_events = []
                for (t, d), evlist in self._fim_events.items():
                    if d == device_id:
                        all_events.extend(evlist)
        else:
            all_events = []
            for (t, d), evlist in self._fim_events.items():
                if tenant_id is None or t == tenant_id:
                    all_events.extend(evlist)

        # Sort by timestamp descending (newest first)
        all_events.sort(key=lambda e: e.timestamp, reverse=True)

        # Apply filters
        if event_type:
            all_events = [e for e in all_events if e.event_type == event_type]
        if severity:
            all_events = [e for e in all_events if e.severity == severity]

        return all_events[offset: offset + limit]

    def get_event_count(self, device_id: Optional[str] = None, tenant_id: Optional[str] = None) -> int:
        if device_id:
            if tenant_id:
                return len(self._fim_events.get((tenant_id, device_id), []))
            return sum(len(evlist) for (t, d), evlist in self._fim_events.items() if d == device_id)
        if tenant_id:
            return sum(len(evlist) for (t, d), evlist in self._fim_events.items() if t == tenant_id)
        return sum(len(v) for v in self._fim_events.values())


# Global singleton
endpoint_service = EndpointService()
