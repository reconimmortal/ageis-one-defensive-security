"""AEGIS ONE Phase 5 — Endpoint & FIM Service.

Manages endpoint inventory and FIM event storage.
Integrates with the existing audit service for security event recording.
"""

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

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
                    f"Event device_id mismatch: claimed={raw_event['device_id']} " f"authenticated={device_id}"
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

        logger.info(f"FIM events stored for {device_id} (tenant {tenant_id}): accepted={accepted}, rejected={rejected}")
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
                for (_t, d), evlist in self._fim_events.items():
                    if d == device_id:
                        all_events.extend(evlist)
        else:
            all_events = []
            for (t, _d), evlist in self._fim_events.items():
                if tenant_id is None or t == tenant_id:
                    all_events.extend(evlist)

        # Sort by timestamp descending (newest first)
        all_events.sort(key=lambda e: e.timestamp, reverse=True)

        # Apply filters
        if event_type:
            all_events = [e for e in all_events if e.event_type == event_type]
        if severity:
            all_events = [e for e in all_events if e.severity == severity]

        return all_events[offset : offset + limit]

    def get_event_count(self, device_id: Optional[str] = None, tenant_id: Optional[str] = None) -> int:
        if device_id:
            if tenant_id:
                return len(self._fim_events.get((tenant_id, device_id), []))
            return sum(len(evlist) for (t, d), evlist in self._fim_events.items() if d == device_id)
        if tenant_id:
            return sum(len(evlist) for (t, d), evlist in self._fim_events.items() if t == tenant_id)
        return sum(len(v) for v in self._fim_events.values())

    async def aload_from_db(self, engine) -> int:
        """Load persisted endpoints and FIM events from PostgreSQL per tenant under RLS."""
        from sqlalchemy import select, text
        from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

        from backend.app.db.models.endpoint_orm import EndpointORM, FIMEventORM

        if engine.dialect.name != "postgresql":
            return 0

        loaded = 0
        try:
            async with engine.connect() as conn:
                res = await conn.execute(text("SELECT id FROM iam_tenants"))
                tenant_ids = [str(r[0]) for r in res.fetchall() if r[0]]
        except Exception as exc:
            logger.debug(f"Could not enumerate tenants during endpoint PG load: {exc}")
            return 0

        pg_session_factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
        for tid in tenant_ids:
            try:
                async with pg_session_factory() as session:
                    async with session.begin():
                        await self._set_rls_tenant(session, tid)
                        ep_rows = (
                            await session.execute(select(EndpointORM).order_by(EndpointORM.registered_at.asc()))
                        ).scalars().all()
                        for ep in ep_rows:
                            key = (ep.tenant_id, ep.device_id)
                            if key not in self._endpoints:
                                self._endpoints[key] = EndpointRecord(
                                    device_id=ep.device_id,
                                    hostname=ep.hostname,
                                    platform_name=ep.platform_name,
                                    platform_version=ep.platform_version,
                                    sensor_version=ep.sensor_version,
                                    registered_at=ep.registered_at.isoformat(),
                                    tenant_id=ep.tenant_id,
                                    registered_by=ep.registered_by,
                                )
                                self._endpoints[key].last_seen_at = ep.last_seen_at.isoformat()
                                self._endpoints[key].status = ep.status
                                self._fim_events.setdefault(key, [])
                                loaded += 1

                        fim_rows = (
                            await session.execute(select(FIMEventORM).order_by(FIMEventORM.created_at.asc()))
                        ).scalars().all()
                        for fr in fim_rows:
                            key = (fr.tenant_id, fr.device_id)
                            ev_list = self._fim_events.setdefault(key, [])
                            if any(e.event_id == fr.event_id for e in ev_list):
                                continue
                            ev_list.append(
                                FIMEventRecord(
                                    event_id=fr.event_id,
                                    schema_version="1.0",
                                    event_type=fr.event_type,
                                    severity=fr.severity,
                                    timestamp=fr.event_timestamp.isoformat(),
                                    device_id=fr.device_id,
                                    hostname=fr.hostname,
                                    tenant_id=fr.tenant_id,
                                    path=fr.path,
                                    old_path=fr.old_path,
                                    sha256_before=fr.sha256_before,
                                    sha256_after=fr.sha256_after,
                                    sha256_baseline=fr.sha256_baseline,
                                    file_size_bytes=fr.file_size_bytes,
                                    file_mtime=fr.file_mtime,
                                    details=fr.details_json or {},
                                    received_at=fr.created_at.isoformat(),
                                )
                            )
                            loaded += 1
            except Exception as exc:
                logger.warning(f"Endpoint PG load skipped for tenant '{tid}': {exc}")
        return loaded

    # ------------------------------------------------------------------
    # PostgreSQL / SQLite Async Persistence (Migration 0025 + FORCE RLS)
    # ------------------------------------------------------------------

    @staticmethod
    async def _set_rls_tenant(session, tenant_id: str) -> None:
        """Set transaction-local RLS tenant context on PostgreSQL."""
        from sqlalchemy import text

        bind = session.get_bind()
        if bind is not None and bind.dialect.name == "postgresql":
            await session.execute(
                text("SELECT set_config('app.current_tenant_id', :tenant_id, true)"),
                {"tenant_id": tenant_id},
            )

    async def persist_endpoint(
        self,
        *,
        device_id: str,
        hostname: str,
        platform_name: str,
        platform_version: str,
        sensor_version: str,
        registered_at: str,
        tenant_id: str,
        actor_email: str = "sensor",
    ) -> Tuple[bool, str]:
        """Upsert an endpoint record into the persistent database under tenant RLS."""
        import uuid

        from sqlalchemy import select

        from backend.app.db.models.endpoint_orm import EndpointORM
        from backend.app.db.session import AsyncSessionLocal

        now = datetime.now(timezone.utc)
        async with AsyncSessionLocal() as session:
            async with session.begin():
                await self._set_rls_tenant(session, tenant_id)
                res = await session.execute(
                    select(EndpointORM).where(
                        EndpointORM.tenant_id == tenant_id,
                        EndpointORM.device_id == device_id,
                    )
                )
                existing = res.scalar_one_or_none()
                if existing is not None:
                    existing.last_seen_at = now
                    existing.sensor_version = sensor_version
                    existing.hostname = hostname
                    return False, "Endpoint updated."

                session.add(
                    EndpointORM(
                        id=str(uuid.uuid4()),
                        device_id=device_id,
                        tenant_id=tenant_id,
                        hostname=hostname,
                        platform_name=platform_name,
                        platform_version=platform_version,
                        sensor_version=sensor_version,
                        status="ACTIVE",
                        registered_by=actor_email,
                        registered_at=now,
                        last_seen_at=now,
                    )
                )
                return True, "Endpoint registered."

    async def persist_heartbeat(self, *, device_id: str, tenant_id: str) -> bool:
        """Update last_seen_at for a tenant-owned endpoint under RLS."""
        from sqlalchemy import update

        from backend.app.db.models.endpoint_orm import EndpointORM
        from backend.app.db.session import AsyncSessionLocal

        async with AsyncSessionLocal() as session:
            async with session.begin():
                await self._set_rls_tenant(session, tenant_id)
                res = await session.execute(
                    update(EndpointORM)
                    .where(
                        EndpointORM.tenant_id == tenant_id,
                        EndpointORM.device_id == device_id,
                    )
                    .values(last_seen_at=datetime.now(timezone.utc), status="ACTIVE")
                )
                return (res.rowcount or 0) > 0

    async def persist_fim_events(
        self,
        *,
        device_id: str,
        events: List[dict],
        tenant_id: str,
        session=None,
        return_inserted: bool = False,
    ) -> Any:
        """Persist FIM events with SHA-256 evidence under tenant RLS (dedup by event_id)."""
        import uuid

        from sqlalchemy import select

        from backend.app.db.models.endpoint_orm import FIMEventORM
        from backend.app.db.session import AsyncSessionLocal

        clean_tenant = (tenant_id or "").strip()
        if not clean_tenant:
            raise ValueError("Missing tenant_id: fail-closed.")

        now = datetime.now(timezone.utc)
        inserted_events: List[dict] = []

        async def _run_in_session(active_session) -> None:
            await self._set_rls_tenant(active_session, clean_tenant)
            for ev in events:
                if "event_type" not in ev or "device_id" not in ev:
                    continue
                if ev["device_id"] != device_id:
                    continue

                eid = str(ev.get("event_id") or uuid.uuid4())
                dup = await active_session.execute(
                    select(FIMEventORM.id).where(FIMEventORM.event_id == eid)
                )
                if dup.scalar_one_or_none() is not None:
                    continue

                raw_ts = ev.get("timestamp") or ev.get("event_timestamp")
                if isinstance(raw_ts, datetime):
                    ev_ts = raw_ts.replace(tzinfo=timezone.utc) if raw_ts.tzinfo is None else raw_ts.astimezone(timezone.utc)
                elif isinstance(raw_ts, str) and raw_ts.strip():
                    try:
                        parsed = datetime.fromisoformat(raw_ts.strip().replace("Z", "+00:00"))
                        ev_ts = parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)
                    except ValueError:
                        ev_ts = now
                else:
                    ev_ts = now

                details_payload = dict(ev.get("details") or {})
                if ev.get("synthetic") and "synthetic" not in details_payload:
                    details_payload["synthetic"] = True

                active_session.add(
                    FIMEventORM(
                        id=str(uuid.uuid4()),
                        event_id=eid,
                        tenant_id=clean_tenant,
                        device_id=device_id,
                        hostname=str(ev.get("hostname", "")),
                        event_type=str(ev.get("event_type", "UNKNOWN")),
                        severity=str(ev.get("severity", "INFO")),
                        path=ev.get("path"),
                        old_path=ev.get("old_path"),
                        sha256_before=ev.get("sha256_before"),
                        sha256_after=ev.get("sha256_after"),
                        sha256_baseline=ev.get("sha256_baseline"),
                        file_size_bytes=ev.get("file_size_bytes"),
                        file_mtime=ev.get("file_mtime"),
                        details_json=details_payload,
                        event_timestamp=ev_ts,
                        created_at=now,
                    )
                )
                ev_copy = dict(ev)
                ev_copy["event_id"] = eid
                ev_copy["event_timestamp"] = ev_ts
                ev_copy["details"] = details_payload
                inserted_events.append(ev_copy)

        if session is not None:
            await _run_in_session(session)
        else:
            async with AsyncSessionLocal() as own_session:
                async with own_session.begin():
                    await _run_in_session(own_session)

        return inserted_events if return_inserted else len(inserted_events)


# Global singleton
endpoint_service = EndpointService()
