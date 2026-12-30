"""AEGIS ONE Phase 6 — Intelligent Event Correlation Engine & Security Context Graph.

Aggregates related events and alerts into unified SecurityIncident objects.
Constructs a graph of relationships (SecurityContextGraph) mapping:
- Assets
- Users / Identities
- Source IP addresses
- Alerts & Root Events
- Temporal linkages showing *why* events are connected.
"""

import uuid
from collections import OrderedDict, defaultdict, deque
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional, Sequence, Set

from backend.app.models.siem import (
    DetectionAlert,
    EventSeverity,
    GraphEdge,
    GraphNode,
    IncidentStatus,
    NormalizedSecurityEvent,
    SecurityContextGraph,
    SecurityIncident,
)
from backend.app.services.risk_scoring import risk_scoring_engine

MAX_CORRELATION_ALERTS = 10_000
MAX_CORRELATION_EVENTS = 50_000


def _get_dt(ts: Any) -> datetime:
    if isinstance(ts, datetime):
        return ts
    dt = datetime.fromisoformat(str(ts))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


class EventCorrelationEngine:
    """Correlates disparate security events into cohesive incidents and security context graphs."""

    def __init__(self, correlation_window_seconds: int = 1800):
        self.correlation_window_seconds = correlation_window_seconds
        # Memory-bounded alert & event stores for incremental correlation
        self._alerts: Deque[DetectionAlert] = deque(maxlen=MAX_CORRELATION_ALERTS)
        self._events_by_id: "OrderedDict[str, NormalizedSecurityEvent]" = OrderedDict()

    def add_alert(self, alert: DetectionAlert) -> None:
        """Register an alert for correlation and graph mapping."""
        self._alerts.append(alert)

    def add_event(self, event: NormalizedSecurityEvent) -> None:
        """Register a constituent event for context mapping with FIFO capacity bound."""
        if event.event_id not in self._events_by_id and len(self._events_by_id) >= MAX_CORRELATION_EVENTS:
            self._events_by_id.popitem(last=False)
        self._events_by_id[event.event_id] = event

    def clear(self) -> None:
        self._alerts.clear()
        self._events_by_id.clear()

    def build_context_graph(
        self,
        incident_id: str,
        alerts: Sequence[DetectionAlert],
        events: Optional[List[NormalizedSecurityEvent]] = None,
    ) -> SecurityContextGraph:
        """Construct a directed Security Context Graph visualizing entity relationships."""
        nodes: Dict[str, GraphNode] = {}
        edges: List[GraphEdge] = []
        seen_edges: Set[str] = set()

        def add_node(node_id: str, ntype: str, label: str, props: Optional[Dict] = None):
            if node_id not in nodes:
                nodes[node_id] = GraphNode(id=node_id, type=ntype, label=label, properties=props or {})

        def add_edge(src: str, tgt: str, rel: str, props: Optional[Dict] = None):
            edge_key = f"{src}->{tgt}:{rel}"
            if edge_key not in seen_edges:
                seen_edges.add(edge_key)
                edges.append(GraphEdge(source=src, target=tgt, relationship=rel, properties=props or {}))

        # Root Incident Node
        inc_node_id = f"incident_{incident_id}"
        add_node(inc_node_id, "INCIDENT", f"Incident {incident_id[:8]}")

        # Add Alerts and connect to Incident
        for alert in alerts:
            alert_node_id = f"alert_{alert.alert_id}"
            add_node(
                alert_node_id,
                "ALERT",
                alert.title,
                {"rule_id": alert.rule_id, "severity": alert.severity.value, "confidence": alert.confidence},
            )
            add_edge(inc_node_id, alert_node_id, "CONTAINS_ALERT")

            # Link Asset
            if alert.asset_id:
                asset_node_id = f"asset_{alert.asset_id}"
                add_node(asset_node_id, "ASSET", f"Asset: {alert.asset_id}", {"asset_id": alert.asset_id})
                add_edge(alert_node_id, asset_node_id, "TARGETS")

            # Link User
            user_label = alert.user_id or alert.user_email
            if user_label:
                user_node_id = f"user_{user_label}"
                add_node(user_node_id, "USER", f"User: {user_label}", {"identity": user_label})
                add_edge(alert_node_id, user_node_id, "ASSOCIATED_WITH")

            # Link IP
            if alert.ip_address:
                ip_node_id = f"ip_{alert.ip_address}"
                add_node(ip_node_id, "IP_ADDRESS", f"IP: {alert.ip_address}", {"ip": alert.ip_address})
                add_edge(alert_node_id, ip_node_id, "ORIGINATES_FROM")

        # Add Supporting Events
        if events:
            for event in events:
                ev_node_id = f"event_{event.event_id}"
                add_node(
                    ev_node_id,
                    "EVENT",
                    f"{event.event_type} ({event.source})",
                    {"severity": event.severity.value, "timestamp": _get_dt(event.timestamp).isoformat()},
                )

                if event.asset_id:
                    asset_node_id = f"asset_{event.asset_id}"
                    add_node(asset_node_id, "ASSET", f"Asset: {event.asset_id}", {"asset_id": event.asset_id})
                    add_edge(ev_node_id, asset_node_id, "OCCURRED_ON")

                user_label = event.user_id or event.user_email
                if user_label:
                    user_node_id = f"user_{user_label}"
                    add_node(user_node_id, "USER", f"User: {user_label}", {"identity": user_label})
                    add_edge(user_node_id, ev_node_id, "TRIGGERED")

                for alert in alerts:
                    if event.event_id in alert.evidence_event_ids:
                        add_edge(f"alert_{alert.alert_id}", ev_node_id, "EVIDENCE_FOR")

        return SecurityContextGraph(nodes=list(nodes.values()), edges=edges)

    def get_security_context_graph(self) -> SecurityContextGraph:
        """Generate complete context graph for all currently held alerts and events."""
        return self.build_context_graph(
            incident_id="global_view",
            alerts=self._alerts,
            events=list(self._events_by_id.values()),
        )

    def correlate_incidents(self, tenant_id: Optional[str] = None) -> List[SecurityIncident]:
        """Correlate buffered alerts into incidents, optionally filtered by tenant."""
        alerts: Sequence[DetectionAlert] = self._alerts
        if tenant_id:
            alerts = [a for a in self._alerts if a.tenant_id == tenant_id]
        return self.group_alerts_into_incidents(alerts, self._events_by_id)

    def group_alerts_into_incidents(
        self,
        alerts: Sequence[DetectionAlert],
        events_by_id: Dict[str, NormalizedSecurityEvent],
    ) -> List[SecurityIncident]:
        """Correlate alerts sharing common entities (asset, user, or IP) into incidents."""
        if not alerts:
            return []

        # Disjoint set / entity clustering strictly respecting tenant_id
        entity_clusters: Dict[tuple, List[DetectionAlert]] = defaultdict(list)

        for alert in alerts:
            # Cluster by primary entity within tenant: (tenant_id, primary_entity)
            entity_key = alert.asset_id or alert.user_id or alert.user_email or alert.ip_address or "multi_entity"
            cluster_key = (alert.tenant_id, entity_key)
            entity_clusters[cluster_key].append(alert)

        incidents: List[SecurityIncident] = []

        for (t_id, primary_entity), cluster_alerts in entity_clusters.items():
            incident_id = f"inc_{uuid.uuid4().hex[:12]}"

            # Gather all evidence event IDs
            evidence_event_ids: Set[str] = set()
            for a in cluster_alerts:
                evidence_event_ids.update(a.evidence_event_ids)

            constituent_events = [events_by_id[eid] for eid in evidence_event_ids if eid in events_by_id]

            # Determine maximum constituent severity
            severities = [a.severity for a in cluster_alerts]
            if EventSeverity.CRITICAL in severities:
                max_severity = EventSeverity.CRITICAL
            elif EventSeverity.HIGH in severities:
                max_severity = EventSeverity.HIGH
            elif EventSeverity.MEDIUM in severities:
                max_severity = EventSeverity.MEDIUM
            else:
                max_severity = EventSeverity.LOW

            # Collect affected entities
            affected_assets = list({a.asset_id for a in cluster_alerts if a.asset_id})
            affected_users_set: Set[str] = set()
            for a in cluster_alerts:
                user_ref = a.user_id or a.user_email
                if user_ref:
                    affected_users_set.add(user_ref)
            affected_users: List[str] = list(affected_users_set)

            # Calculate mathematical risk score
            target_asset = affected_assets[0] if affected_assets else None
            risk_explanation = risk_scoring_engine.calculate_incident_risk(
                severity=max_severity,
                alerts=cluster_alerts,
                events=constituent_events,
                asset_id=target_asset,
            )

            # Build Security Context Graph
            context_graph = self.build_context_graph(
                incident_id=incident_id,
                alerts=cluster_alerts,
                events=constituent_events,
            )

            # Build Chronological Timeline
            timeline_items = []
            for ev in constituent_events:
                timeline_items.append(
                    {
                        "timestamp": _get_dt(ev.timestamp).isoformat(),
                        "type": "EVENT",
                        "id": ev.event_id,
                        "summary": f"{ev.event_type} on {ev.asset_id or 'unknown asset'}",
                        "severity": ev.severity.value,
                    }
                )
            for a in cluster_alerts:
                timeline_items.append(
                    {
                        "timestamp": _get_dt(a.timestamp).isoformat(),
                        "type": "ALERT",
                        "id": a.alert_id,
                        "summary": a.title,
                        "severity": a.severity.value,
                    }
                )
            timeline_items.sort(key=lambda item: item["timestamp"])

            # Formulate title
            primary_label = primary_entity if primary_entity != "multi_entity" else "Multi-Entity"
            title = f"Security Incident [{max_severity.value}] — {primary_label} ({len(cluster_alerts)} alerts)"
            mitre_techniques = list({a.mitre_attack_technique for a in cluster_alerts if a.mitre_attack_technique})

            findings = [
                f"Aggregated {len(cluster_alerts)} alert(s) across {len(evidence_event_ids)} evidence event(s).",
                f"Affected: Assets: {affected_assets or ['None']}, Users: {affected_users or ['None']}.",
                f"Calculated Risk Score: {risk_explanation.final_score}/100.0.",
            ]

            incident = SecurityIncident(
                incident_id=incident_id,
                title=title,
                status=IncidentStatus.OPEN,
                severity=max_severity,
                risk_score=risk_explanation.final_score,
                risk_explanation=risk_explanation,
                explanation=risk_explanation,
                created_at=datetime.now(timezone.utc).isoformat(),
                updated_at=datetime.now(timezone.utc).isoformat(),
                tenant_id=t_id,
                asset_id=affected_assets[0] if affected_assets else None,
                user_id=affected_users[0] if affected_users else None,
                event_count=len(evidence_event_ids),
                affected_assets=affected_assets,
                affected_users=affected_users,
                alert_ids=[a.alert_id for a in cluster_alerts],
                event_ids=list(evidence_event_ids),
                timeline=timeline_items,
                context_graph=context_graph,
                summary_findings=findings,
                mitre_attack_techniques=mitre_techniques,
            )
            incidents.append(incident)

        return incidents


correlation_engine = EventCorrelationEngine()
