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
from typing import Any, Dict, List, Optional, Tuple, Set

from backend.app.audit.service import audit_service
from backend.app.models.siem import (
    DetectionAlert,
    EventCategory,
    EventSeverity,
    IncidentStatus,
    NormalizedSecurityEvent,
    SecurityIncident,
    SecurityContextGraph,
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

    def __init__(self):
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

        existing_fingerprints = {
            f"{a.rule_id}:{sorted(a.evidence_event_ids)}" for a in tenant_alerts
        }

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

        if not new_alerts:
            return

        # Correlate tenant alerts into incidents
        tenant_incidents = self._incidents_by_tenant.setdefault(tenant_id, {})
        new_incidents = correlation_engine.group_alerts_into_incidents(
            new_alerts, self._events_by_id
        )

        for incident in new_incidents:
            incident.tenant_id = tenant_id
            if len(tenant_incidents) >= MAX_STORED_INCIDENTS_PER_TENANT:
                oldest_id = next(iter(tenant_incidents))
                tenant_incidents.pop(oldest_id, None)

            tenant_incidents[incident.incident_id] = incident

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
