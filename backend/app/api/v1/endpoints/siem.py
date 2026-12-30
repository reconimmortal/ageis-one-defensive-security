"""AEGIS ONE Phase 6 — Threat Detection & SIEM Engine REST Endpoints.

Provides authenticated and RBAC-authorized endpoints for:
- Polymorphic security event ingestion (single, batch, or wrapped)
- Normalized event query
- Threat detection alerts query
- Incident management and triage lifecycle
- Security Context Graph inspection
- Threat detection rules configuration and toggles
- SIEM executive and operational dashboard telemetry

Strictly enforces server-side tenant isolation and Phase 4 RBAC permissions.
"""

import hashlib
import json
from collections import OrderedDict
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel

from backend.app.api.v1.endpoints.auth import get_current_user
from backend.app.connectors.adapters.suricata_connector import SuricataEveParser
from backend.app.core.rbac import PermissionCode, RoleName, require_permission, require_tenant_id
from backend.app.core.security import TokenPayload
from backend.app.models.siem import IncidentStatus
from backend.app.services.detection_rules import detection_engine
from backend.app.services.siem_service import siem_service

router = APIRouter()


# --- Request & Response Schemas ---


class StatusUpdatePayload(BaseModel):
    status: Optional[IncidentStatus] = None
    new_status: Optional[str] = None
    note: Optional[str] = None


class RuleTogglePayload(BaseModel):
    enabled: bool


# --- API Routes ---


@router.post(
    "/events/ingest",
    status_code=status.HTTP_200_OK,
    summary="Polymorphic Security Event Ingestion",
    tags=["SIEM & Threat Detection"],
)
async def ingest_security_events(
    request: Request,
    current_user: TokenPayload = Depends(get_current_user),
) -> Dict[str, Any]:
    """Ingest a single event, a batch of events, or a wrapped batch.

    Server-enforces tenant identity from caller's token.
    Evaluates detection rules and correlation pipelines safely.
    """
    try:
        body = await request.json()
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON payload.",
        ) from exc

    # Server-enforce tenant boundary
    user_tenant = require_tenant_id(current_user)
    # Only Platform Owner can optionally specify a target tenant
    is_platform_owner = RoleName.PLATFORM_OWNER in current_user.roles

    if isinstance(body, dict) and "tenant_id" in body and is_platform_owner:
        effective_tenant = body["tenant_id"]
    else:
        effective_tenant = user_tenant

    result = siem_service.ingest_polymorphic(
        payload=body,
        tenant_id=effective_tenant,
        default_source="api_gateway",
    )

    return result


_SUPPORTED_SURICATA_EVENT_TYPES = frozenset(
    {"alert", "flow", "dns", "http", "tls", "ssh", "fileinfo", "anomaly"}
)
_MAX_SURICATA_LINES = 500
_MAX_SURICATA_CACHE = 10_000
_SURICATA_SEEN_IDS: OrderedDict[str, None] = OrderedDict()


@router.post(
    "/events/ingest/suricata",
    status_code=status.HTTP_200_OK,
    summary="Authenticated Suricata EVE-JSON Ingestion",
    tags=["SIEM & Threat Detection"],
)
async def ingest_suricata_eve(
    request: Request,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ALERTS_TRIAGE)),
) -> Dict[str, Any]:
    """Parse, validate, deduplicate, and persist Suricata EVE-JSON lines."""
    try:
        body = await request.json()
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON payload.",
        ) from exc

    if not isinstance(body, dict) or not isinstance(body.get("eve_lines"), list):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Payload must be a JSON object with an 'eve_lines' list.",
        )

    raw_lines = body["eve_lines"]
    if len(raw_lines) > _MAX_SURICATA_LINES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Maximum {_MAX_SURICATA_LINES} EVE lines per request.",
        )

    # Strictly derive tenant from authenticated JWT; never trust body tenant_id.
    tenant_id = require_tenant_id(current_user)

    rejected = 0
    unsupported = 0
    duplicates = 0
    siem_batch: list[Dict[str, Any]] = []

    for item in raw_lines:
        if not isinstance(item, str) or len(item) > 65536:
            rejected += 1
            continue
        try:
            parsed = SuricataEveParser(tenant_id=tenant_id).parse_lines([item])
        except Exception:
            rejected += 1
            continue
        if not parsed:
            continue
        ev = parsed[0]
        ev_type = str(ev.get("event_type", "unknown")).lower()
        if ev_type not in _SUPPORTED_SURICATA_EVENT_TYPES:
            unsupported += 1
            continue
        canonical = json.dumps(ev, sort_keys=True, separators=(",", ":"), default=str)
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]
        ev_id = f"suricata:{tenant_id}:{ev_type}:{digest}"
        if ev_id in _SURICATA_SEEN_IDS:
            duplicates += 1
            continue
        _SURICATA_SEEN_IDS[ev_id] = None
        if len(_SURICATA_SEEN_IDS) > _MAX_SURICATA_CACHE:
            _SURICATA_SEEN_IDS.popitem(last=False)
        siem_batch.append(
            {
                "event_id": ev_id,
                "event_type": f"suricata.{ev_type}",
                "severity": ev.get("severity", "INFO"),
                "source": "suricata",
                "src_ip": ev.get("src_ip"),
                "dest_ip": ev.get("dest_ip"),
                "timestamp": ev.get("timestamp"),
                "raw_payload": ev,
            }
        )

    if siem_batch:
        ingest_res = siem_service.ingest_polymorphic(
            payload={"events": siem_batch},
            tenant_id=tenant_id,
            default_source="suricata",
        )
        accepted = int(ingest_res.get("accepted", 0))
        duplicates += int(
            ingest_res.get(
                "skipped_duplicates",
                ingest_res.get("duplicates", ingest_res.get("skipped", 0)),
            )
        )
    else:
        accepted = 0

    return {
        "tenant_id": tenant_id,
        "accepted": accepted,
        "duplicates": duplicates,
        "rejected": rejected,
        "unsupported": unsupported,
    }


@router.get(
    "/events",
    summary="List Normalized Security Events",
    tags=["SIEM & Threat Detection"],
)
async def list_security_events(
    category: Optional[str] = Query(None, description="Filter by event category"),
    severity: Optional[str] = Query(None, description="Filter by event severity"),
    asset_id: Optional[str] = Query(None, description="Filter by asset identifier"),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ALERTS_READ)),
) -> Dict[str, Any]:
    """Retrieve normalized security events with tenant filtering."""
    tenant_id = require_tenant_id(current_user)
    total, events = siem_service.get_events(
        tenant_id=tenant_id,
        category=category,
        severity=severity,
        asset_id=asset_id,
        limit=limit,
        offset=offset,
    )
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "events": [e.model_dump() for e in events],
    }


@router.get(
    "/alerts",
    summary="List Threat Detection Alerts",
    tags=["SIEM & Threat Detection"],
)
async def list_threat_alerts(
    severity: Optional[str] = Query(None, description="Filter by alert severity"),
    rule_id: Optional[str] = Query(None, description="Filter by rule ID"),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ALERTS_READ)),
) -> Dict[str, Any]:
    """Retrieve triggered detection alerts with tenant filtering."""
    tenant_id = require_tenant_id(current_user)
    total, alerts = siem_service.get_alerts(
        tenant_id=tenant_id,
        severity=severity,
        rule_id=rule_id,
        limit=limit,
        offset=offset,
    )
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "alerts": [a.model_dump() for a in alerts],
    }


@router.get(
    "/incidents",
    summary="List Correlated Security Incidents",
    tags=["SIEM & Threat Detection"],
)
async def list_security_incidents(
    status_filter: Optional[str] = Query(None, alias="status", description="Filter by incident status"),
    severity: Optional[str] = Query(None, description="Filter by incident severity"),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ALERTS_READ)),
) -> Dict[str, Any]:
    """List grouped security incidents ranked by risk score with tenant filtering."""
    tenant_id = require_tenant_id(current_user)
    total, incidents = siem_service.get_incidents(
        tenant_id=tenant_id,
        status=status_filter,
        severity=severity,
        limit=limit,
        offset=offset,
    )
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "incidents": [i.model_dump() for i in incidents],
    }


@router.get(
    "/incidents/{incident_id}",
    summary="Get Incident Investigation Details",
    tags=["SIEM & Threat Detection"],
)
async def get_incident_details(
    incident_id: str,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ALERTS_READ)),
) -> Dict[str, Any]:
    """Retrieve complete incident investigation context including Security Context Graph and timeline."""
    tenant_id = require_tenant_id(current_user)
    incident = siem_service.get_incident(incident_id, tenant_id=tenant_id)
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Security Incident '{incident_id}' not found.",
        )
    dump = incident.model_dump()
    return {"incident": dump, **dump}


@router.patch(
    "/incidents/{incident_id}/status",
    summary="Update Incident Triage Status",
    tags=["SIEM & Threat Detection"],
)
async def update_incident_triage_status(
    incident_id: str,
    new_status: Optional[str] = Query(None, description="New status query parameter"),
    note: Optional[str] = Query(None, description="Triage note"),
    payload: Optional[StatusUpdatePayload] = None,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ALERTS_TRIAGE)),
) -> Dict[str, Any]:
    """Update incident status during triage workflow (OPEN -> INVESTIGATING -> CONTAINED -> CLOSED)."""
    tenant_id = require_tenant_id(current_user)

    # Determine status from query param or payload
    target_status_str = new_status
    if not target_status_str and payload:
        target_status_str = payload.new_status or (payload.status.value if payload.status else None)
        note = note or payload.note

    if not target_status_str:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing 'new_status' parameter or payload.",
        )

    try:
        parsed_status = IncidentStatus(target_status_str.upper())
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid incident status '{target_status_str}'. Must be OPEN, TRIAGED, INVESTIGATING, CONTAINED, or CLOSED.",
        ) from exc

    updated = siem_service.update_incident_status(
        incident_id=incident_id,
        new_status=parsed_status,
        actor_email=current_user.email,
        tenant_id=tenant_id,
        note=note,
    )
    if not updated:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Security Incident '{incident_id}' not found.",
        )

    return {
        "status": parsed_status.value.lower(),
        "incident_id": incident_id,
        "incident": updated.model_dump(),
    }


@router.get(
    "/rules",
    summary="List Detection Rules",
    tags=["SIEM & Threat Detection"],
)
async def list_detection_rules(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
) -> Dict[str, Any]:
    """List all registered threat detection rules with status and MITRE technique mapping."""
    rules = detection_engine.list_rules()
    return {"total": len(rules), "rules": rules}


@router.patch(
    "/rules/{rule_id}/toggle",
    summary="Enable or Disable Detection Rule",
    tags=["SIEM & Threat Detection"],
)
async def toggle_detection_rule(
    rule_id: str,
    enabled: Optional[bool] = Query(None, description="Target rule state query parameter"),
    payload: Optional[RuleTogglePayload] = None,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_MANAGE)),
) -> Dict[str, Any]:
    """Enable or disable a specific threat detection rule."""
    target_enabled = enabled
    if target_enabled is None and payload:
        target_enabled = payload.enabled

    if target_enabled is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing 'enabled' parameter.",
        )

    success = detection_engine.set_rule_enabled(rule_id, target_enabled)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Detection rule '{rule_id}' not found.",
        )
    rule = detection_engine.get_rule(rule_id)
    return {
        "status": "updated",
        "enabled": target_enabled,
        "rule_id": rule_id,
        "rule": rule.to_dict() if rule else None,
    }


@router.get(
    "/graph",
    summary="Get Security Context Graph",
    tags=["SIEM & Threat Detection"],
)
async def get_security_context_graph(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ALERTS_READ)),
) -> Dict[str, Any]:
    """Retrieve Security Context Graph mapping entities within tenant boundary."""
    tenant_id = require_tenant_id(current_user)
    graph = siem_service.get_context_graph(tenant_id)
    return {"graph": graph.model_dump()}


@router.get(
    "/dashboard",
    summary="SIEM Executive & Operational Dashboard Telemetry",
    tags=["SIEM & Threat Detection"],
)
async def get_siem_dashboard(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ALERTS_READ)),
) -> Dict[str, Any]:
    """Retrieve operational dashboard overview metrics for requesting tenant."""
    tenant_id = require_tenant_id(current_user)
    return siem_service.get_dashboard_summary(tenant_id=tenant_id)
