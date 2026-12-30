"""AEGIS ONE Phase 6 — Master SIEM & Threat Detection Service.

Coordinates:
- Ingestion, validation, timestamp normalization, and deduplication of security events.
- Threat detection rule evaluation (RULE-001 through RULE-007) with strict tenant isolation.
- Multi-domain incident correlation (Security Context Graph & Incident aggregation).
- Mathematical explainable risk scoring.
- Bounded ring buffers per tenant and resilient processing.
- Cryptographic append-only audit logging via Phase 4 HMAC ledger for critical incidents.
"""

import hashlib
import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from sqlalchemy.ext.asyncio import AsyncEngine

from backend.app.audit.service import audit_service
from backend.app.db.sqlite_persistence import extract_sqlite_path, open_sqlite_if_ready
from backend.app.models.siem import (
    DetectionAlert,
    EventCategory,
    EventSeverity,
    IncidentStatus,
    NormalizedSecurityEvent,
    SecurityContextGraph,
    SecurityIncident,
)
from backend.app.services.correlation_engine import correlation_engine
from backend.app.services.detection_rules import detection_engine

# Phase 7: Threat Intelligence IoC matching service — integrated into ingest pipeline
from backend.app.services.threat_intel_service import threat_intel_service

logger = logging.getLogger("aegis.backend.siem_service")

# Capacity limits per tenant
MAX_STORED_EVENTS_PER_TENANT = 50_000
MAX_STORED_ALERTS_PER_TENANT = 10_000
MAX_STORED_INCIDENTS_PER_TENANT = 1_000


class SiemService:
    """Master SIEM orchestrator managing events, alerts, and correlated incidents."""

    def __init__(self, db_url: Optional[str] = None):
        # tenant_id -> List[NormalizedSecurityEvent]
        self._events_by_tenant: Dict[str, List[NormalizedSecurityEvent]] = {}
        # tenant_id -> List[DetectionAlert]
        self._alerts_by_tenant: Dict[str, List[DetectionAlert]] = {}
        # tenant_id -> Dict[incident_id, SecurityIncident]
        self._incidents_by_tenant: Dict[str, Dict[str, SecurityIncident]] = {}
        # Deduplication cache: hash/event_id set per tenant -> (event_id, timestamp)
        self._dedup_cache_by_tenant: Dict[str, Dict[str, str]] = {}
        # Fast lookup by ID: event_id -> NormalizedSecurityEvent
        self._events_by_id: Dict[str, NormalizedSecurityEvent] = {}
        self._sqlite_path: Optional[str] = extract_sqlite_path(db_url)

    def configure_persistence(self, db_url: Optional[str]) -> None:
        """Configure SQLite file-backed persistence for SIEM tables (0006)."""
        self._sqlite_path = extract_sqlite_path(db_url)

    def load_from_db(self) -> int:
        """Load persisted SIEM events, alerts, and incidents from SQLite."""
        loaded = 0
        with open_sqlite_if_ready(self._sqlite_path, "siem_events") as conn:
            if conn is None:
                return 0
            for row in conn.execute(
                "SELECT event_id, schema_version, timestamp, source, tenant_id, asset_id, "
                "user_id, user_email, ip_address, category, event_type, severity, details, "
                "raw_event, correlation_id, evidence_references FROM siem_events ORDER BY created_at ASC"
            ).fetchall():
                ev = NormalizedSecurityEvent(
                    event_id=row[0],
                    schema_version=row[1],
                    timestamp=row[2],
                    source=row[3],
                    tenant_id=row[4],
                    asset_id=row[5],
                    user_id=row[6],
                    user_email=row[7],
                    ip_address=row[8],
                    category=EventCategory(row[9]),
                    event_type=row[10],
                    severity=EventSeverity(row[11]),
                    details=json.loads(row[12] or "{}"),
                    raw_event=json.loads(row[13]) if row[13] else None,
                    correlation_id=row[14],
                    evidence_references=json.loads(row[15] or "[]"),
                )
                self._events_by_tenant.setdefault(ev.tenant_id, []).append(ev)
                self._events_by_id[ev.event_id] = ev
                self._dedup_cache_by_tenant.setdefault(ev.tenant_id, {})[ev.event_id] = ev.event_id
                loaded += 1

            for row in conn.execute(
                "SELECT alert_id, rule_id, rule_name, rule_version, category, severity, "
                "confidence, title, description, timestamp, tenant_id, asset_id, user_id, "
                "user_email, ip_address, mitre_attack_technique, evidence_event_ids, "
                "evidence_details, recommendations, automated_actions_permitted "
                "FROM siem_alerts ORDER BY created_at ASC"
            ).fetchall():
                alert = DetectionAlert(
                    alert_id=row[0],
                    rule_id=row[1],
                    rule_name=row[2],
                    rule_version=row[3],
                    category=EventCategory(row[4]),
                    severity=EventSeverity(row[5]),
                    confidence=row[6],
                    title=row[7],
                    description=row[8] or "",
                    timestamp=row[9],
                    tenant_id=row[10],
                    asset_id=row[11],
                    user_id=row[12],
                    user_email=row[13],
                    ip_address=row[14],
                    mitre_attack_technique=row[15],
                    evidence_event_ids=json.loads(row[16] or "[]"),
                    evidence_details=json.loads(row[17] or "{}"),
                    recommendations=json.loads(row[18] or "[]"),
                    automated_actions_permitted=bool(row[19]),
                )
                self._alerts_by_tenant.setdefault(alert.tenant_id, []).append(alert)

            for row in conn.execute(
                "SELECT incident_id, title, status, severity, risk_score, risk_explanation, "
                "tenant_id, asset_id, user_id, event_count, affected_assets, affected_users, "
                "alert_ids, event_ids, timeline, context_graph, summary_findings, "
                "mitre_attack_techniques, created_at, updated_at FROM siem_incidents ORDER BY created_at ASC"
            ).fetchall():
                inc = SecurityIncident(
                    incident_id=row[0],
                    title=row[1],
                    status=IncidentStatus(row[2]),
                    severity=EventSeverity(row[3]),
                    risk_score=row[4],
                    risk_explanation=json.loads(row[5] or "{}"),
                    tenant_id=row[6],
                    asset_id=row[7],
                    user_id=row[8],
                    event_count=row[9],
                    affected_assets=json.loads(row[10] or "[]"),
                    affected_users=json.loads(row[11] or "[]"),
                    alert_ids=json.loads(row[12] or "[]"),
                    event_ids=json.loads(row[13] or "[]"),
                    timeline=json.loads(row[14] or "[]"),
                    context_graph=json.loads(row[15] or "{}"),
                    summary_findings=json.loads(row[16] or "[]"),
                    mitre_attack_techniques=json.loads(row[17] or "[]"),
                    created_at=row[18],
                    updated_at=row[19],
                )
                self._incidents_by_tenant.setdefault(inc.tenant_id, {})[inc.incident_id] = inc
        return loaded

    async def aload_from_db(self, engine: AsyncEngine) -> int:
        """Configure persistence from an async SQLAlchemy engine and load existing SIEM state."""
        self.configure_persistence(engine.url.render_as_string(hide_password=False))
        dialect = engine.url.drivername.lower()
        if "sqlite" in dialect:
            return self.load_from_db()

        if "postgresql" in dialect or "asyncpg" in dialect:
            return await self._aload_from_postgres(engine)
        return 0

    async def _aload_from_postgres(self, engine: AsyncEngine) -> int:
        """Load persisted SIEM state from PostgreSQL per tenant under RLS."""
        from sqlalchemy import select, text
        from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

        from backend.app.db.models.siem_orm import SIEMAlertORM, SIEMEventORM, SIEMIncidentORM

        loaded = 0
        try:
            async with engine.connect() as conn:
                res = await conn.execute(text("SELECT id FROM iam_tenants"))
                tenant_ids = [str(r[0]) for r in res.fetchall() if r[0]]
        except Exception as exc:
            logger.debug(f"Could not enumerate tenants during SIEM PG load: {exc}")
            return 0

        pg_session_factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

        for tid in tenant_ids:
            try:
                async with pg_session_factory() as session:
                    async with session.begin():
                        await session.execute(
                            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                            {"tid": tid},
                        )
                        ev_rows = (
                            await session.execute(select(SIEMEventORM).order_by(SIEMEventORM.created_at.asc()))
                        ).scalars().all()
                        for ev_row in ev_rows:
                            if ev_row.event_id in self._events_by_id:
                                continue
                            ev = NormalizedSecurityEvent(
                                event_id=ev_row.event_id,
                                schema_version=ev_row.schema_version,
                                timestamp=ev_row.timestamp,
                                source=ev_row.source,
                                tenant_id=ev_row.tenant_id,
                                asset_id=ev_row.asset_id,
                                user_id=ev_row.user_id,
                                user_email=ev_row.user_email,
                                ip_address=ev_row.ip_address,
                                category=EventCategory(ev_row.category),
                                event_type=ev_row.event_type,
                                severity=EventSeverity(ev_row.severity),
                                details=ev_row.details or {},
                                raw_event=ev_row.raw_event,
                                correlation_id=ev_row.correlation_id,
                                evidence_references=ev_row.evidence_references or [],
                            )
                            self._events_by_tenant.setdefault(ev.tenant_id, []).append(ev)
                            self._events_by_id[ev.event_id] = ev
                            self._dedup_cache_by_tenant.setdefault(ev.tenant_id, {})[ev.event_id] = ev.event_id
                            loaded += 1

                        al_rows = (
                            await session.execute(select(SIEMAlertORM).order_by(SIEMAlertORM.created_at.asc()))
                        ).scalars().all()
                        existing_al_ids = {a.alert_id for a in self._alerts_by_tenant.get(tid, [])}
                        for al_row in al_rows:
                            if al_row.alert_id in existing_al_ids:
                                continue
                            alert = DetectionAlert(
                                alert_id=al_row.alert_id,
                                rule_id=al_row.rule_id,
                                rule_name=al_row.rule_name,
                                rule_version=al_row.rule_version,
                                category=EventCategory(al_row.category),
                                severity=EventSeverity(al_row.severity),
                                confidence=al_row.confidence,
                                title=al_row.title,
                                description=al_row.description or "",
                                timestamp=al_row.timestamp,
                                tenant_id=al_row.tenant_id,
                                asset_id=al_row.asset_id,
                                user_id=al_row.user_id,
                                user_email=al_row.user_email,
                                ip_address=al_row.ip_address,
                                mitre_attack_technique=al_row.mitre_attack_technique,
                                evidence_event_ids=al_row.evidence_event_ids or [],
                                evidence_details=al_row.evidence_details or {},
                                recommendations=al_row.recommendations or [],
                                automated_actions_permitted=bool(al_row.automated_actions_permitted),
                            )
                            self._alerts_by_tenant.setdefault(alert.tenant_id, []).append(alert)

                        inc_rows = (
                            await session.execute(select(SIEMIncidentORM).order_by(SIEMIncidentORM.created_at.asc()))
                        ).scalars().all()
                        for inc_row in inc_rows:
                            inc_updated = inc_row.updated_at
                            inc = SecurityIncident(
                                incident_id=inc_row.incident_id,
                                title=inc_row.title,
                                status=IncidentStatus(inc_row.status),
                                severity=EventSeverity(inc_row.severity),
                                risk_score=inc_row.risk_score,
                                risk_explanation=inc_row.risk_explanation or {},  # type: ignore[arg-type]
                                tenant_id=inc_row.tenant_id,
                                asset_id=inc_row.asset_id,
                                user_id=inc_row.user_id,
                                event_count=inc_row.event_count,
                                affected_assets=inc_row.affected_assets or [],
                                affected_users=inc_row.affected_users or [],
                                alert_ids=inc_row.alert_ids or [],
                                event_ids=inc_row.event_ids or [],
                                timeline=inc_row.timeline or [],
                                context_graph=inc_row.context_graph or {},  # type: ignore[arg-type]
                                summary_findings=inc_row.summary_findings or [],
                                mitre_attack_techniques=inc_row.mitre_attack_techniques or [],
                                created_at=inc_row.created_at.isoformat()
                                if hasattr(inc_row.created_at, "isoformat")
                                else str(inc_row.created_at),
                                updated_at=inc_updated.isoformat()
                                if hasattr(inc_updated, "isoformat")
                                else str(inc_updated),
                            )
                            self._incidents_by_tenant.setdefault(inc.tenant_id, {})[inc.incident_id] = inc
            except Exception as exc:
                logger.warning(f"SIEM PostgreSQL load skipped for tenant '{tid}': {exc}")
        return loaded

    async def persist_pg_bundle_in_tx(
        self,
        *,
        session,
        events: List[NormalizedSecurityEvent],
        alerts: List[DetectionAlert],
        incidents: List[SecurityIncident],
    ) -> None:
        """Persist SIEM events, alerts, and incidents inside an existing AsyncSession transaction."""
        from sqlalchemy import select
        from sqlalchemy.dialects.postgresql import insert as pg_insert

        from backend.app.db.models.siem_orm import SIEMAlertORM, SIEMEventORM, SIEMIncidentORM

        bind = session.get_bind()
        is_pg = bind is not None and bind.dialect.name == "postgresql"
        now = datetime.now(timezone.utc)

        for ev in events:
            ev_ts = ev.timestamp if isinstance(ev.timestamp, datetime) else datetime.now(timezone.utc)
            values = {
                "id": str(uuid.uuid4()),
                "event_id": ev.event_id,
                "schema_version": ev.schema_version,
                "timestamp": ev_ts,
                "source": ev.source,
                "tenant_id": ev.tenant_id,
                "asset_id": ev.asset_id,
                "user_id": ev.user_id,
                "user_email": ev.user_email,
                "ip_address": ev.ip_address,
                "category": ev.category.value,
                "event_type": ev.event_type,
                "severity": ev.severity.value,
                "details": json.loads(json.dumps(ev.details, default=str)),
                "raw_event": json.loads(json.dumps(ev.raw_event, default=str)) if ev.raw_event is not None else None,
                "correlation_id": ev.correlation_id,
                "evidence_references": list(ev.evidence_references),
                "created_at": now,
            }
            if is_pg:
                stmt = pg_insert(SIEMEventORM).values(**values).on_conflict_do_nothing(index_elements=["event_id"])
                await session.execute(stmt)
            else:
                exists = (
                    await session.execute(select(SIEMEventORM.id).where(SIEMEventORM.event_id == ev.event_id))
                ).scalar_one_or_none()
                if exists is None:
                    session.add(SIEMEventORM(**values))

        for alert in alerts:
            al_ts = alert.timestamp if isinstance(alert.timestamp, datetime) else datetime.now(timezone.utc)
            values = {
                "id": str(uuid.uuid4()),
                "alert_id": alert.alert_id,
                "rule_id": alert.rule_id,
                "rule_name": alert.rule_name,
                "rule_version": alert.rule_version,
                "category": alert.category.value,
                "severity": alert.severity.value,
                "confidence": alert.confidence,
                "title": alert.title,
                "description": alert.description,
                "timestamp": al_ts,
                "tenant_id": alert.tenant_id,
                "asset_id": alert.asset_id,
                "user_id": alert.user_id,
                "user_email": alert.user_email,
                "ip_address": alert.ip_address,
                "mitre_attack_technique": alert.mitre_attack_technique,
                "evidence_event_ids": list(alert.evidence_event_ids),
                "evidence_details": json.loads(json.dumps(alert.evidence_details, default=str)),
                "recommendations": list(alert.recommendations),
                "automated_actions_permitted": bool(alert.automated_actions_permitted),
                "created_at": now,
            }
            if is_pg:
                stmt = pg_insert(SIEMAlertORM).values(**values).on_conflict_do_nothing(index_elements=["alert_id"])
                await session.execute(stmt)
            else:
                exists = (
                    await session.execute(select(SIEMAlertORM.id).where(SIEMAlertORM.alert_id == alert.alert_id))
                ).scalar_one_or_none()
                if exists is None:
                    session.add(SIEMAlertORM(**values))

        for inc in incidents:
            risk_exp = (
                inc.risk_explanation.model_dump()
                if hasattr(inc.risk_explanation, "model_dump")
                else inc.risk_explanation
            )
            ctx_graph = (
                inc.context_graph.model_dump()
                if hasattr(inc.context_graph, "model_dump")
                else inc.context_graph
            )
            timeline_data = [t.model_dump() if hasattr(t, "model_dump") else t for t in inc.timeline]
            values = {
                "id": str(uuid.uuid4()),
                "incident_id": inc.incident_id,
                "title": inc.title,
                "status": inc.status.value,
                "severity": inc.severity.value,
                "risk_score": inc.risk_score,
                "risk_explanation": json.loads(json.dumps(risk_exp, default=str)),
                "tenant_id": inc.tenant_id,
                "asset_id": inc.asset_id,
                "user_id": inc.user_id,
                "event_count": inc.event_count,
                "affected_assets": list(inc.affected_assets),
                "affected_users": list(inc.affected_users),
                "alert_ids": list(inc.alert_ids),
                "event_ids": list(inc.event_ids),
                "timeline": json.loads(json.dumps(timeline_data, default=str)),
                "context_graph": json.loads(json.dumps(ctx_graph, default=str)),
                "summary_findings": list(inc.summary_findings),
                "mitre_attack_techniques": list(inc.mitre_attack_techniques),
                "created_at": now,
                "updated_at": now,
            }
            if is_pg:
                stmt = (
                    pg_insert(SIEMIncidentORM)
                    .values(**values)
                    .on_conflict_do_update(
                        index_elements=["incident_id"],
                        set_={"status": values["status"], "updated_at": now},
                    )
                )
                await session.execute(stmt)
            else:
                existing = (
                    await session.execute(
                        select(SIEMIncidentORM).where(SIEMIncidentORM.incident_id == inc.incident_id)
                    )
                ).scalar_one_or_none()
                if existing is not None:
                    existing.status = values["status"]
                    existing.updated_at = now
                else:
                    session.add(SIEMIncidentORM(**values))

    def register_committed_bundle(
        self,
        *,
        events: List[NormalizedSecurityEvent],
        alerts: List[DetectionAlert],
        incidents: List[SecurityIncident],
        tenant_id: str,
    ) -> None:
        """Update in-memory SIEM buffers and SQLite write-through ONLY after DB commit."""
        tenant_events = self._events_by_tenant.setdefault(tenant_id, [])
        tenant_dedup = self._dedup_cache_by_tenant.setdefault(tenant_id, {})

        for ev in events:
            if ev.event_id in tenant_dedup:
                continue
            if len(tenant_events) >= MAX_STORED_EVENTS_PER_TENANT:
                oldest = tenant_events.pop(0)
                self._events_by_id.pop(oldest.event_id, None)
            tenant_events.append(ev)
            tenant_dedup[ev.event_id] = ev.event_id
            self._events_by_id[ev.event_id] = ev
            self._persist_event(ev)
            correlation_engine.add_event(ev)
            try:
                threat_intel_service.match_event(ev)
            except Exception as ti_exc:
                logger.warning(f"ThreatIntel match_event failed non-critically for '{ev.event_id}': {ti_exc}")

        if alerts:
            self._process_alerts(alerts, tenant_id)

        if incidents:
            tenant_incidents = self._incidents_by_tenant.setdefault(tenant_id, {})
            for inc in incidents:
                inc.tenant_id = tenant_id
                if inc.incident_id not in tenant_incidents and len(tenant_incidents) >= MAX_STORED_INCIDENTS_PER_TENANT:
                    oldest_id = next(iter(tenant_incidents))
                    tenant_incidents.pop(oldest_id, None)
                tenant_incidents[inc.incident_id] = inc
                self._persist_incident(inc)

    def _persist_event(self, ev: NormalizedSecurityEvent) -> None:
        with open_sqlite_if_ready(self._sqlite_path, "siem_events") as conn:
            if conn is None:
                return
            conn.execute(
                "INSERT OR IGNORE INTO siem_events "
                "(id, event_id, schema_version, timestamp, source, tenant_id, asset_id, user_id, "
                "user_email, ip_address, category, event_type, severity, details, raw_event, "
                "correlation_id, evidence_references) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    str(uuid.uuid4()),
                    ev.event_id,
                    ev.schema_version,
                    ev.timestamp if isinstance(ev.timestamp, str) else ev.timestamp.isoformat(),
                    ev.source,
                    ev.tenant_id,
                    ev.asset_id,
                    ev.user_id,
                    ev.user_email,
                    ev.ip_address,
                    ev.category.value,
                    ev.event_type,
                    ev.severity.value,
                    json.dumps(ev.details, default=str),
                    json.dumps(ev.raw_event, default=str) if ev.raw_event is not None else None,
                    ev.correlation_id,
                    json.dumps(ev.evidence_references),
                ),
            )
            conn.commit()

    def _persist_alert(self, alert: DetectionAlert) -> None:
        with open_sqlite_if_ready(self._sqlite_path, "siem_alerts") as conn:
            if conn is None:
                return
            conn.execute(
                "INSERT OR IGNORE INTO siem_alerts "
                "(id, alert_id, rule_id, rule_name, rule_version, category, severity, confidence, "
                "title, description, timestamp, tenant_id, asset_id, user_id, user_email, ip_address, "
                "mitre_attack_technique, evidence_event_ids, evidence_details, recommendations, "
                "automated_actions_permitted) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    str(uuid.uuid4()),
                    alert.alert_id,
                    alert.rule_id,
                    alert.rule_name,
                    alert.rule_version,
                    alert.category.value,
                    alert.severity.value,
                    alert.confidence,
                    alert.title,
                    alert.description,
                    alert.timestamp if isinstance(alert.timestamp, str) else alert.timestamp.isoformat(),
                    alert.tenant_id,
                    alert.asset_id,
                    alert.user_id,
                    alert.user_email,
                    alert.ip_address,
                    alert.mitre_attack_technique,
                    json.dumps(alert.evidence_event_ids),
                    json.dumps(alert.evidence_details, default=str),
                    json.dumps(alert.recommendations),
                    1 if alert.automated_actions_permitted else 0,
                ),
            )
            conn.commit()

    def _persist_incident(self, inc: SecurityIncident) -> None:
        with open_sqlite_if_ready(self._sqlite_path, "siem_incidents") as conn:
            if conn is None:
                return
            conn.execute(
                "INSERT INTO siem_incidents "
                "(id, incident_id, title, status, severity, risk_score, risk_explanation, tenant_id, "
                "asset_id, user_id, event_count, affected_assets, affected_users, alert_ids, event_ids, "
                "timeline, context_graph, summary_findings, mitre_attack_techniques, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(incident_id) DO UPDATE SET status=excluded.status, updated_at=excluded.updated_at",
                (
                    str(uuid.uuid4()),
                    inc.incident_id,
                    inc.title,
                    inc.status.value,
                    inc.severity.value,
                    inc.risk_score,
                    json.dumps(
                        inc.risk_explanation.model_dump()
                        if hasattr(inc.risk_explanation, "model_dump")
                        else inc.risk_explanation,
                        default=str,
                    ),
                    inc.tenant_id,
                    inc.asset_id,
                    inc.user_id,
                    inc.event_count,
                    json.dumps(inc.affected_assets),
                    json.dumps(inc.affected_users),
                    json.dumps(inc.alert_ids),
                    json.dumps(inc.event_ids),
                    json.dumps([t.model_dump() if hasattr(t, "model_dump") else t for t in inc.timeline], default=str),
                    json.dumps(
                        inc.context_graph.model_dump()
                        if hasattr(inc.context_graph, "model_dump")
                        else inc.context_graph,
                        default=str,
                    ),
                    json.dumps(inc.summary_findings),
                    json.dumps(inc.mitre_attack_techniques),
                    inc.created_at,
                    inc.updated_at,
                ),
            )
            conn.commit()

    def _compute_event_fingerprint(self, ev_dict: Dict[str, Any]) -> str:
        """Generate deterministic fingerprint for duplicate detection."""
        if ev_dict.get("event_id"):
            return str(ev_dict["event_id"])
        # If no explicit event_id, hash immutable properties
        core_fields = {
            "source": ev_dict.get("source"),
            "category": str(ev_dict.get("category")),
            "event_type": str(ev_dict.get("event_type")),
            "asset_id": ev_dict.get("asset_id"),
            "user_id": ev_dict.get("user_id"),
            "ip_address": ev_dict.get("ip_address"),
            "timestamp": str(ev_dict.get("timestamp")) if ev_dict.get("timestamp") else None,
            "details": ev_dict.get("details") if isinstance(ev_dict.get("details"), dict) else None,
        }
        return hashlib.sha256(json.dumps(core_fields, sort_keys=True, default=str).encode("utf-8")).hexdigest()

    def ingest_single_event(
        self,
        event_data: Dict[str, Any],
        tenant_id: str = "system",
        default_source: str = "api_gateway",
    ) -> Tuple[bool, bool, str, Optional[NormalizedSecurityEvent], List[str]]:
        """Ingest, normalize, deduplicate, and evaluate a single event dictionary.

        Returns (success, deduplicated, event_id, normalized_event, errors).
        """
        errors = []
        fp = self._compute_event_fingerprint(event_data)
        tenant_dedup = self._dedup_cache_by_tenant.setdefault(tenant_id, {})

        # Deduplication check
        if fp in tenant_dedup:
            existing_id = tenant_dedup[fp]
            logger.debug(f"Duplicate event suppressed in tenant '{tenant_id}': {fp}")
            existing_event = self._events_by_id.get(existing_id)
            return True, True, existing_id, existing_event, []

        try:
            # Category resolution
            cat_val = event_data.get("category", EventCategory.SYSTEM)
            category = EventCategory(cat_val) if not isinstance(cat_val, EventCategory) else cat_val
        except Exception:
            category = EventCategory.SYSTEM

        try:
            sev_val = event_data.get("severity", EventSeverity.INFORMATIONAL)
            severity = EventSeverity(sev_val) if not isinstance(sev_val, EventSeverity) else sev_val
        except Exception:
            severity = EventSeverity.INFORMATIONAL

        try:
            event_id = event_data.get("event_id") or f"evt_{uuid.uuid4().hex[:12]}"
            details = event_data.get("details", {})
            raw_event = dict(event_data)

            normalized = NormalizedSecurityEvent(
                event_id=event_id,
                timestamp=event_data.get("timestamp") or datetime.now(timezone.utc),
                source=event_data.get("source", default_source),
                tenant_id=tenant_id,
                asset_id=event_data.get("asset_id") or event_data.get("device_id"),
                user_id=event_data.get("user_id"),
                user_email=event_data.get("user_email") or event_data.get("email"),
                ip_address=event_data.get("ip_address"),
                category=category,
                event_type=event_data.get("event_type", "UNKNOWN_EVENT"),
                severity=severity,
                details=details,
                raw_event=raw_event,
                correlation_id=event_data.get("correlation_id") or f"corr_{uuid.uuid4().hex[:12]}",
                evidence_references=event_data.get("evidence_references", []),
            )
        except Exception as e:
            errors.append(f"Validation failed: {str(e)}")
            return False, False, "", None, errors

        # Bounded store per tenant
        tenant_events = self._events_by_tenant.setdefault(tenant_id, [])
        if len(tenant_events) >= MAX_STORED_EVENTS_PER_TENANT:
            oldest = tenant_events.pop(0)
            self._events_by_id.pop(oldest.event_id, None)

        tenant_events.append(normalized)
        tenant_dedup[fp] = normalized.event_id
        self._events_by_id[normalized.event_id] = normalized
        self._persist_event(normalized)

        # Register with correlation engine
        correlation_engine.add_event(normalized)

        # Phase 7: Threat Intelligence IoC matching — run against newly ingested event.
        # Matches are stored internally in threat_intel_service and surfaced via RULE-008
        # during detection_engine.evaluate_events() below (which now includes RULE-008).
        try:
            ioc_matches = threat_intel_service.match_event(normalized)
            if ioc_matches:
                logger.info(
                    f"ThreatIntel: {len(ioc_matches)} IoC match(es) for event '{normalized.event_id}' "
                    f"in tenant '{tenant_id}' — will surface via RULE-008 alert."
                )
        except Exception as ti_exc:
            logger.warning(f"ThreatIntel match_event failed non-critically for '{normalized.event_id}': {ti_exc}")

        # Evaluate detection rules strictly within tenant events buffer
        recent_tenant_events = tenant_events[-50:]
        triggered_alerts = detection_engine.evaluate_events(recent_tenant_events)
        if triggered_alerts:
            self._process_alerts(triggered_alerts, tenant_id)

        return True, False, normalized.event_id, normalized, []

    def ingest_polymorphic(
        self,
        payload: Any,
        tenant_id: str = "system",
        default_source: str = "api_gateway",
    ) -> Dict[str, Any]:
        """Polymorphically ingests a single event dict, a list of events, or a wrapped dict."""
        events_to_process: List[Dict[str, Any]] = []

        if isinstance(payload, dict):
            if "events" in payload and isinstance(payload["events"], list):
                events_to_process = payload["events"]
            else:
                events_to_process = [payload]
        elif isinstance(payload, list):
            events_to_process = payload
        else:
            return {
                "status": "error",
                "accepted": 0,
                "rejected": 1,
                "deduplicated": False,
                "errors": ["Unsupported payload format: expected dict or list."],
                "message": "Payload format invalid.",
            }

        accepted = 0
        rejected = 0
        is_dedup = False
        last_event_id = None
        all_errors = []

        for idx, ev in enumerate(events_to_process):
            if not isinstance(ev, dict):
                rejected += 1
                all_errors.append(f"Item #{idx}: Expected dict, got {type(ev).__name__}")
                continue

            success, dedup, ev_id, _, item_errors = self.ingest_single_event(
                event_data=ev,
                tenant_id=tenant_id,
                default_source=default_source,
            )

            if success:
                accepted += 1
                last_event_id = ev_id
                if dedup:
                    is_dedup = True
            else:
                rejected += 1
                for err in item_errors:
                    all_errors.append(f"Item #{idx}: {err}")

        status_str = "success" if accepted > 0 or len(events_to_process) == 0 else "error"
        return {
            "status": status_str,
            "accepted": accepted,
            "rejected": rejected,
            "deduplicated": is_dedup if len(events_to_process) == 1 else False,
            "event_id": last_event_id,
            "errors": all_errors,
            "message": f"Processed {len(events_to_process)} event(s): {accepted} accepted, {rejected} rejected.",
        }

    def _process_alerts(self, alerts: List[DetectionAlert], tenant_id: str):
        """Store generated alerts and run correlation engine to group into incidents."""
        tenant_alerts = self._alerts_by_tenant.setdefault(tenant_id, [])
        new_alerts: List[DetectionAlert] = []

        existing_fingerprints = {f"{a.rule_id}:{sorted(a.evidence_event_ids)}" for a in tenant_alerts}

        for alert in alerts:
            # Overwrite tenant_id to guarantee isolation
            alert.tenant_id = tenant_id
            fp = f"{alert.rule_id}:{sorted(alert.evidence_event_ids)}"
            if fp not in existing_fingerprints:
                if len(tenant_alerts) >= MAX_STORED_ALERTS_PER_TENANT:
                    tenant_alerts.pop(0)
                tenant_alerts.append(alert)
                new_alerts.append(alert)
                existing_fingerprints.add(fp)
                correlation_engine.add_alert(alert)
                self._persist_alert(alert)

        if not new_alerts:
            return

        # Correlate tenant alerts into incidents
        tenant_incidents = self._incidents_by_tenant.setdefault(tenant_id, {})
        new_incidents = correlation_engine.group_alerts_into_incidents(new_alerts, self._events_by_id)

        for incident in new_incidents:
            incident.tenant_id = tenant_id
            if len(tenant_incidents) >= MAX_STORED_INCIDENTS_PER_TENANT:
                oldest_id = next(iter(tenant_incidents))
                tenant_incidents.pop(oldest_id, None)

            tenant_incidents[incident.incident_id] = incident
            self._persist_incident(incident)

            # Chain Critical / High incidents into Phase 4 HMAC Audit Ledger
            if incident.severity in (EventSeverity.CRITICAL, EventSeverity.HIGH):
                audit_service.record_event(
                    organization_id=tenant_id,
                    actor_email="siem_engine",
                    action=f"INCIDENT_DETECTED_{incident.severity.value}",
                    entity_type="INCIDENT",
                    entity_id=incident.incident_id,
                    outcome="TRIGGERED",
                    context={
                        "title": incident.title,
                        "risk_score": incident.risk_score,
                        "affected_assets": incident.affected_assets,
                        "affected_users": incident.affected_users,
                    },
                )
                logger.warning(
                    f"SIEM Alert Triggered: [{incident.severity.value}] {incident.title} (Risk: {incident.risk_score})"
                )

    def get_events(
        self,
        tenant_id: str = "system",
        category: Optional[str] = None,
        severity: Optional[str] = None,
        asset_id: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> Tuple[int, List[NormalizedSecurityEvent]]:
        """Query normalized security events with strict tenant filtering."""
        events = list(self._events_by_tenant.get(tenant_id, []))
        if category:
            events = [e for e in events if e.category.value == category]
        if severity:
            events = [e for e in events if e.severity.value == severity]
        if asset_id:
            events = [e for e in events if e.asset_id == asset_id]

        events.sort(key=lambda e: e.timestamp, reverse=True)
        return len(events), events[offset : offset + limit]

    def get_alerts(
        self,
        tenant_id: str = "system",
        severity: Optional[str] = None,
        rule_id: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> Tuple[int, List[DetectionAlert]]:
        """Query alerts with strict tenant filtering."""
        alerts = list(self._alerts_by_tenant.get(tenant_id, []))
        if severity:
            sev_norm = EventSeverity(severity).value if severity else severity
            alerts = [a for a in alerts if a.severity.value == sev_norm]
        if rule_id:
            alerts = [a for a in alerts if a.rule_id == rule_id]

        alerts.sort(key=lambda a: a.timestamp, reverse=True)
        return len(alerts), alerts[offset : offset + limit]

    def get_incidents(
        self,
        tenant_id: str = "system",
        status: Optional[str] = None,
        severity: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> Tuple[int, List[SecurityIncident]]:
        """Query correlated incidents with strict tenant filtering."""
        tenant_incidents = list(self._incidents_by_tenant.get(tenant_id, {}).values())
        if status:
            tenant_incidents = [i for i in tenant_incidents if i.status.value == status]
        if severity:
            tenant_incidents = [i for i in tenant_incidents if i.severity.value == severity]

        tenant_incidents.sort(key=lambda i: (i.risk_score, i.updated_at), reverse=True)
        return len(tenant_incidents), tenant_incidents[offset : offset + limit]

    def get_incident(self, incident_id: str, tenant_id: str = "system") -> Optional[SecurityIncident]:
        """Fetch incident strictly if belonging to requesting tenant."""
        tenant_incidents = self._incidents_by_tenant.get(tenant_id, {})
        return tenant_incidents.get(incident_id)

    def update_incident_status(
        self,
        incident_id: str,
        new_status: IncidentStatus,
        actor_email: str,
        tenant_id: str = "system",
        note: Optional[str] = None,
    ) -> Optional[SecurityIncident]:
        """Update incident triage status strictly within tenant boundary."""
        incident = self.get_incident(incident_id, tenant_id=tenant_id)
        if incident:
            old_status = incident.status.value
            incident.status = new_status
            incident.updated_at = datetime.now(timezone.utc).isoformat()
            self._persist_incident(incident)
            ctx = {"old_status": old_status, "new_status": new_status.value}
            if note:
                ctx["triage_note"] = note

            audit_service.record_event(
                organization_id=tenant_id,
                actor_email=actor_email,
                action="INCIDENT_STATUS_UPDATED",
                entity_type="INCIDENT",
                entity_id=incident_id,
                outcome="SUCCESS",
                context=ctx,
            )
        return incident

    def get_context_graph(self, tenant_id: str = "system") -> SecurityContextGraph:
        """Generate context graph strictly for requesting tenant's data."""
        alerts = self._alerts_by_tenant.get(tenant_id, [])
        evidence_event_ids: Set[str] = set()
        for a in alerts:
            evidence_event_ids.update(a.evidence_event_ids)

        events = [self._events_by_id[eid] for eid in evidence_event_ids if eid in self._events_by_id]
        return correlation_engine.build_context_graph(
            incident_id=f"tenant_{tenant_id}",
            alerts=alerts,
            events=events,
        )

    def get_dashboard_summary(self, tenant_id: str = "system") -> Dict[str, Any]:
        """Aggregate high-level metrics for the SIEM Executive Dashboard per tenant."""
        events = self._events_by_tenant.get(tenant_id, [])
        alerts = self._alerts_by_tenant.get(tenant_id, [])
        incidents = list(self._incidents_by_tenant.get(tenant_id, {}).values())

        severity_distribution = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "INFORMATIONAL": 0,
        }
        for a in alerts:
            sev_key = a.severity.value
            severity_distribution[sev_key] = severity_distribution.get(sev_key, 0) + 1

        status_distribution = {"OPEN": 0, "TRIAGED": 0, "INVESTIGATING": 0, "CONTAINED": 0, "CLOSED": 0}
        for i in incidents:
            status_distribution[i.status.value] = status_distribution.get(i.status.value, 0) + 1

        top_incidents = sorted(incidents, key=lambda i: i.risk_score, reverse=True)[:5]

        asset_counts: Dict[str, int] = {}
        for a in alerts:
            if a.asset_id:
                asset_counts[a.asset_id] = asset_counts.get(a.asset_id, 0) + 1

        top_assets = [
            {"asset_id": k, "alert_count": v}
            for k, v in sorted(asset_counts.items(), key=lambda x: x[1], reverse=True)[:5]
        ]

        active_rules = detection_engine.list_rules()

        return {
            "total_events": len(events),
            "total_alerts": len(alerts),
            "total_incidents": len(incidents),
            "open_incidents": status_distribution["OPEN"] + status_distribution["INVESTIGATING"],
            "severity_distribution": severity_distribution,
            "incident_status_distribution": status_distribution,
            "top_incidents": [
                {
                    "incident_id": inc.incident_id,
                    "title": inc.title,
                    "severity": inc.severity.value,
                    "risk_score": inc.risk_score,
                    "status": inc.status.value,
                }
                for inc in top_incidents
            ],
            "recent_incidents": [inc.model_dump() for inc in top_incidents],
            "top_targeted_assets": top_assets,
            "active_rules_count": len([r for r in active_rules if r["enabled"]]),
            "rules": active_rules,
        }


siem_service = SiemService()
