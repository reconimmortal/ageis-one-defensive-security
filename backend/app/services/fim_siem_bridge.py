"""AEGIS ONE — Minimal, Tenant-Isolated FIM-to-SIEM Bridge.

Translates newly persisted, eligible FIM events into NormalizedSecurityEvent objects,
evaluates existing detection rules (reusing RULE-004 and detection_engine), and
persists SIEM events, alerts, and correlated incidents inside the caller's
AsyncSession transaction.
"""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.models.siem import (
    DetectionAlert,
    EventCategory,
    EventSeverity,
    NormalizedSecurityEvent,
    SecurityIncident,
)
from backend.app.services.correlation_engine import correlation_engine
from backend.app.services.detection_rules import detection_engine

logger = logging.getLogger("aegis.backend.fim_siem_bridge")

ELIGIBLE_FIM_EVENT_TYPES: FrozenSet[str] = frozenset(
    {
        "FILE_CREATED",
        "FILE_MODIFIED",
        "FILE_DELETED",
        "FILE_RENAMED",
        "INTEGRITY_VIOLATION",
        "BASELINE_TAMPERED",
        "PERMISSION_DENIED",
        "SYMLINK_DETECTED",
    }
)

NON_FORWARDED_FIM_EVENT_TYPES: FrozenSet[str] = frozenset(
    {
        "SENSOR_STARTED",
        "SENSOR_STOPPED",
        "SENSOR_HEALTH",
        "ENDPOINT_REGISTERED",
        "BASELINE_ESTABLISHED",
    }
)


def is_eligible_fim_event(fim_event: Dict[str, Any]) -> bool:
    """Return True if the FIM event represents a security-relevant file integrity event."""
    ev_type = str(fim_event.get("event_type", "")).strip().upper()
    return ev_type in ELIGIBLE_FIM_EVENT_TYPES


def deterministic_alert_id(tenant_id: str, rule_id: str, evidence_event_ids: List[str]) -> str:
    """Compute a collision-free deterministic alert ID scoped to tenant, rule, and evidence."""
    canonical = json.dumps(
        [tenant_id, rule_id, sorted(set(str(eid) for eid in evidence_event_ids))],
        separators=(",", ":"),
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]
    return f"alt_{digest}"


def _parse_utc_timestamp(raw_ts: Any) -> datetime:
    """Parse an ISO-8601 timestamp or datetime into a timezone-aware UTC datetime."""
    if isinstance(raw_ts, datetime):
        return raw_ts.replace(tzinfo=timezone.utc) if raw_ts.tzinfo is None else raw_ts.astimezone(timezone.utc)
    if isinstance(raw_ts, str) and raw_ts.strip():
        dt = datetime.fromisoformat(raw_ts.strip().replace("Z", "+00:00"))
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    return datetime.now(timezone.utc)


def to_normalized_event(fim_event: Dict[str, Any], tenant_id: str) -> NormalizedSecurityEvent:
    """Translate a persisted FIM event dictionary into a NormalizedSecurityEvent."""
    clean_tenant = (tenant_id or "").strip()
    if not clean_tenant:
        raise ValueError("Missing tenant_id: fail-closed.")

    raw_event_id = str(fim_event.get("event_id") or "").strip()
    if not raw_event_id:
        raise ValueError("Missing FIM event_id.")
    if len(raw_event_id) > 64:
        raise ValueError(f"FIM event_id exceeds siem_events limit (64 chars): {len(raw_event_id)}")

    device_id = str(fim_event.get("device_id") or "").strip()
    if not device_id:
        raise ValueError("Missing FIM device_id.")

    raw_details_val = fim_event.get("details")
    raw_details: Dict[str, Any] = raw_details_val if isinstance(raw_details_val, dict) else {}
    is_synthetic = bool(fim_event.get("synthetic") or raw_details.get("synthetic"))
    source = "sensor_fim_synthetic" if is_synthetic else "sensor_fim"

    sha256_before = fim_event.get("sha256_before")
    sha256_after = fim_event.get("sha256_after")
    sha256_baseline = fim_event.get("sha256_baseline")
    path = fim_event.get("path")
    old_path = fim_event.get("old_path")

    details: Dict[str, Any] = dict(raw_details)
    details.update(
        {
            "fim_event_id": raw_event_id,
            "device_id": device_id,
            "hostname": fim_event.get("hostname"),
            "path": path,
            "old_path": old_path,
            "sha256_before": sha256_before,
            "sha256_after": sha256_after,
            "sha256_baseline": sha256_baseline,
            "file_size_bytes": fim_event.get("file_size_bytes"),
            "file_mtime": fim_event.get("file_mtime"),
            "synthetic": is_synthetic,
        }
    )
    sanitized_details = NormalizedSecurityEvent.sanitize_dict(details)

    evidence_refs: List[str] = [f"fim:{raw_event_id}"]
    if sha256_after:
        evidence_refs.append(f"sha256_after:{sha256_after}")
    if sha256_baseline:
        evidence_refs.append(f"sha256_baseline:{sha256_baseline}")
    if path:
        evidence_refs.append(f"path:{path}")

    sev_raw = str(fim_event.get("severity", "INFO")).upper()
    try:
        severity = EventSeverity(sev_raw)
    except ValueError:
        severity = EventSeverity.INFORMATIONAL

    timestamp = _parse_utc_timestamp(fim_event.get("event_timestamp") or fim_event.get("timestamp"))

    return NormalizedSecurityEvent(
        event_id=raw_event_id,
        timestamp=timestamp,
        source=source,
        tenant_id=clean_tenant,
        asset_id=device_id,
        category=EventCategory.ENDPOINT_FIM,
        event_type=str(fim_event.get("event_type", "UNKNOWN")).upper(),
        severity=severity,
        details=sanitized_details,
        raw_event=NormalizedSecurityEvent.sanitize_dict(dict(fim_event)),
        evidence_references=evidence_refs,
    )


def evaluate_bridged_events(
    *,
    newly_persisted_fim: List[Dict[str, Any]],
    tenant_id: str,
    recent_tenant_events: Optional[List[NormalizedSecurityEvent]] = None,
    events_by_id: Optional[Dict[str, NormalizedSecurityEvent]] = None,
) -> Tuple[List[NormalizedSecurityEvent], List[DetectionAlert], List[SecurityIncident]]:
    """Convert eligible newly persisted FIM events and run existing RULE-004+ detection."""
    clean_tenant = (tenant_id or "").strip()
    if not clean_tenant:
        raise ValueError("Missing tenant_id: fail-closed.")

    bridged_events: List[NormalizedSecurityEvent] = []
    for fim_ev in newly_persisted_fim:
        if not is_eligible_fim_event(fim_ev):
            continue
        bridged_events.append(to_normalized_event(fim_ev, clean_tenant))

    if not bridged_events:
        return [], [], []

    new_ids = {ev.event_id for ev in bridged_events}
    prior = [e for e in (recent_tenant_events or []) if e.tenant_id == clean_tenant and e.event_id not in new_ids]
    eval_window = prior[-50:] + bridged_events

    raw_alerts = detection_engine.evaluate_events(eval_window)
    unique_alerts: Dict[str, DetectionAlert] = {}
    for alert in raw_alerts:
        # Only emit alerts that cite at least one newly bridged FIM event
        if not any(eid in new_ids for eid in alert.evidence_event_ids):
            continue
        alert.tenant_id = clean_tenant
        det_id = deterministic_alert_id(clean_tenant, alert.rule_id, alert.evidence_event_ids)
        alert.alert_id = det_id
        if det_id not in unique_alerts:
            unique_alerts[det_id] = alert

    alerts = list(unique_alerts.values())
    if not alerts:
        return bridged_events, [], []

    merged_by_id: Dict[str, NormalizedSecurityEvent] = dict(events_by_id or {})
    for ev in bridged_events:
        merged_by_id[ev.event_id] = ev

    incidents = correlation_engine.group_alerts_into_incidents(alerts, merged_by_id)
    for inc in incidents:
        inc.tenant_id = clean_tenant

    return bridged_events, alerts, incidents


async def forward_fim_events_in_tx(
    *,
    session: AsyncSession,
    newly_persisted_fim: List[Dict[str, Any]],
    tenant_id: str,
    recent_tenant_events: Optional[List[NormalizedSecurityEvent]] = None,
    events_by_id: Optional[Dict[str, NormalizedSecurityEvent]] = None,
) -> Tuple[List[NormalizedSecurityEvent], List[DetectionAlert], List[SecurityIncident]]:
    """Evaluate and persist bridged SIEM events, alerts, and incidents in the active transaction."""
    from backend.app.services.siem_service import siem_service

    bridged_events, alerts, incidents = evaluate_bridged_events(
        newly_persisted_fim=newly_persisted_fim,
        tenant_id=tenant_id,
        recent_tenant_events=recent_tenant_events,
        events_by_id=events_by_id,
    )
    if not bridged_events:
        return [], [], []

    await siem_service.persist_pg_bundle_in_tx(
        session=session,
        events=bridged_events,
        alerts=alerts,
        incidents=incidents,
    )
    return bridged_events, alerts, incidents
