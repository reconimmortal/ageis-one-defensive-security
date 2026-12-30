"""AEGIS ONE Phase 5 — Endpoint & FIM API Endpoints.

Provides authenticated REST endpoints for:
- Endpoint registration (sensor -> platform)
- FIM event ingestion (sensor -> platform)
- Endpoint inventory (analyst/admin query)
- FIM event query and investigation
- Sensor health reporting

Authorization uses existing RBAC engine:
- Endpoint registration: requires valid Bearer token (sensor identity)
- FIM event query: requires assets:read or alerts:read permission
- Admin endpoints: require assets:manage permission
"""

import logging
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from backend.app.api.v1.endpoints.auth import get_current_user
from backend.app.core.rbac import PermissionCode, require_permission, require_tenant_id
from backend.app.core.security import TokenPayload
from backend.app.db.session import AsyncSessionLocal
from backend.app.services.endpoint_service import endpoint_service
from backend.app.services.fim_siem_bridge import forward_fim_events_in_tx
from backend.app.services.siem_service import siem_service

logger = logging.getLogger("aegis.api.endpoints")

router = APIRouter()


# --- Request & Response Schemas ---


class EndpointRegistrationRequest(BaseModel):
    device_id: str = Field(description="Unique stable sensor device identifier")
    hostname: str = Field(description="Endpoint hostname")
    platform_name: str = Field(description="Operating system name")
    platform_version: str = Field(description="Operating system version")
    sensor_version: str = Field(description="Sensor software version")
    registered_at: str = Field(description="ISO-8601 timestamp of sensor initialization")


class EndpointRegistrationResponse(BaseModel):
    message: str
    device_id: str
    created: bool


class FIMEventPayload(BaseModel):
    """Single FIM event as submitted by an endpoint sensor."""

    event_id: Optional[str] = None
    schema_version: str = "1.0"
    event_type: str
    severity: str = "INFO"
    timestamp: str
    device_id: str
    hostname: str
    path: Optional[str] = None
    old_path: Optional[str] = None
    sha256_before: Optional[str] = None
    sha256_after: Optional[str] = None
    sha256_baseline: Optional[str] = None
    file_size_bytes: Optional[int] = None
    file_mtime: Optional[str] = None
    details: Dict[str, Any] = Field(default_factory=dict)


class FIMEventBatchRequest(BaseModel):
    events: List[FIMEventPayload] = Field(max_length=500, description="Batch of FIM events (max 500 per request)")


class FIMEventBatchResponse(BaseModel):
    accepted: int
    rejected: int
    message: str


class HealthReportRequest(BaseModel):
    device_id: str
    hostname: str
    uptime_seconds: int = 0
    queue_depth: int = 0
    queue_capacity: int = 0
    queue_utilization_pct: float = 0.0
    fim_status: str = "unknown"
    platform: str = ""
    python_version: str = ""


class EndpointSummary(BaseModel):
    id: str
    device_id: str
    hostname: str
    platform_name: str
    sensor_version: str
    registered_at: str
    last_seen_at: str
    status: str


class FIMEventSummary(BaseModel):
    event_id: str
    event_type: str
    severity: str
    timestamp: str
    device_id: str
    hostname: str
    path: Optional[str]
    sha256_after: Optional[str]
    sha256_baseline: Optional[str]
    received_at: str


# --- Endpoints ---


@router.post(
    "/endpoints/register",
    response_model=EndpointRegistrationResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register Endpoint Sensor",
    tags=["Endpoint Security"],
)
async def register_endpoint(
    payload: EndpointRegistrationRequest,
    current_user: TokenPayload = Depends(get_current_user),
) -> EndpointRegistrationResponse:
    """Register an endpoint sensor with the central platform.

    Requires valid Bearer authentication. Any authenticated user can register
    a sensor (sensors authenticate using platform credentials).
    """
    tenant_id = getattr(current_user, "tenant_id", "default-tenant")
    created, msg, record = endpoint_service.register_endpoint(
        device_id=payload.device_id,
        hostname=payload.hostname,
        platform_name=payload.platform_name,
        platform_version=payload.platform_version,
        sensor_version=payload.sensor_version,
        registered_at=payload.registered_at,
        tenant_id=tenant_id,
        actor_email=current_user.email,
    )
    await endpoint_service.persist_endpoint(
        device_id=payload.device_id,
        hostname=payload.hostname,
        platform_name=payload.platform_name,
        platform_version=payload.platform_version,
        sensor_version=payload.sensor_version,
        registered_at=payload.registered_at,
        tenant_id=tenant_id,
        actor_email=current_user.email,
    )
    return EndpointRegistrationResponse(
        message=msg,
        device_id=payload.device_id,
        created=created,
    )


@router.post(
    "/endpoints/events",
    response_model=FIMEventBatchResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Ingest FIM Events",
    tags=["Endpoint Security"],
)
async def ingest_fim_events(
    payload: FIMEventBatchRequest,
    current_user: TokenPayload = Depends(get_current_user),
) -> FIMEventBatchResponse:
    """Ingest a batch of FIM security events from an endpoint sensor.

    Authenticated sensors push events here. The backend applies:
    - Duplicate event detection (event_id deduplication)
    - Device identity verification
    - Bounded storage (oldest events evicted at capacity)
    """
    if not payload.events:
        return FIMEventBatchResponse(accepted=0, rejected=0, message="No events in batch.")

    tenant_id = require_tenant_id(current_user)
    # Group events by device_id for processing
    device_id = payload.events[0].device_id
    raw_events = [e.model_dump() for e in payload.events]

    _, recent_tenant_events = siem_service.get_events(tenant_id=tenant_id, limit=50)
    async with AsyncSessionLocal() as session:
        async with session.begin():
            newly_persisted_fim = await endpoint_service.persist_fim_events(
                device_id=device_id,
                events=raw_events,
                tenant_id=tenant_id,
                session=session,
                return_inserted=True,
            )
            bridged_events, bridged_alerts, bridged_incidents = await forward_fim_events_in_tx(
                session=session,
                newly_persisted_fim=newly_persisted_fim,
                tenant_id=tenant_id,
                recent_tenant_events=recent_tenant_events,
                events_by_id=siem_service._events_by_id,
            )

    # Update in-memory caches ONLY after the PostgreSQL transaction commits
    accepted, rejected = endpoint_service.store_fim_events(
        device_id=device_id,
        events=raw_events,
        tenant_id=tenant_id,
        actor_email=current_user.email,
    )
    if bridged_events:
        siem_service.register_committed_bundle(
            events=bridged_events,
            alerts=bridged_alerts,
            incidents=bridged_incidents,
            tenant_id=tenant_id,
        )

    return FIMEventBatchResponse(
        accepted=accepted,
        rejected=rejected,
        message=f"Processed {len(raw_events)} events: {accepted} accepted, {rejected} rejected.",
    )


@router.post(
    "/endpoints/health",
    status_code=status.HTTP_202_ACCEPTED,
    summary="Sensor Health Report",
    tags=["Endpoint Security"],
)
async def sensor_health(
    payload: HealthReportRequest,
    current_user: TokenPayload = Depends(get_current_user),
) -> Dict[str, str]:
    """Accept a health report from an endpoint sensor."""
    tenant_id = getattr(current_user, "tenant_id", "default-tenant")
    endpoint = endpoint_service.get_endpoint(payload.device_id, tenant_id=tenant_id)
    if endpoint:
        endpoint.touch()
    await endpoint_service.persist_heartbeat(
        device_id=payload.device_id,
        tenant_id=tenant_id,
    )
    logger.info(
        f"Health report from {payload.device_id} (tenant {tenant_id}): "
        f"uptime={payload.uptime_seconds}s, "
        f"queue_depth={payload.queue_depth}/{payload.queue_capacity}"
    )
    return {"status": "accepted", "device_id": payload.device_id}


@router.get(
    "/endpoints",
    summary="List Registered Endpoints",
    tags=["Endpoint Security"],
)
async def list_endpoints(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ASSETS_READ)),
) -> Dict[str, Any]:
    """List registered endpoint sensors for the caller's tenant.

    Requires assets:read permission.
    """
    tenant_id = getattr(current_user, "tenant_id", "default-tenant")
    endpoints = endpoint_service.list_endpoints(tenant_id=tenant_id)
    return {
        "total": len(endpoints),
        "endpoints": [EndpointSummary(**e.to_dict()).model_dump() for e in endpoints],
    }


@router.get(
    "/endpoints/{device_id}",
    summary="Get Endpoint Details",
    tags=["Endpoint Security"],
)
async def get_endpoint(
    device_id: str,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ASSETS_READ)),
) -> Dict[str, Any]:
    """Get details for a specific endpoint within the caller's tenant."""
    tenant_id = getattr(current_user, "tenant_id", "default-tenant")
    endpoint = endpoint_service.get_endpoint(device_id, tenant_id=tenant_id)
    if not endpoint:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Endpoint not found: {device_id}",
        )
    return endpoint.to_dict()


@router.get(
    "/endpoints/events/fim",
    summary="Query FIM Events",
    tags=["Endpoint Security"],
)
async def query_fim_events(
    device_id: Optional[str] = Query(None, description="Filter by device ID"),
    event_type: Optional[str] = Query(None, description="Filter by event type"),
    severity: Optional[str] = Query(None, description="Filter by severity"),
    limit: int = Query(100, ge=1, le=1000, description="Max results to return"),
    offset: int = Query(0, ge=0, description="Pagination offset"),
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ALERTS_READ)),
) -> Dict[str, Any]:
    """Query FIM security events within the caller's tenant.

    Requires alerts:read permission.
    """
    tenant_id = getattr(current_user, "tenant_id", "default-tenant")
    events = endpoint_service.get_fim_events(
        device_id=device_id,
        event_type=event_type,
        severity=severity,
        tenant_id=tenant_id,
        limit=limit,
        offset=offset,
    )
    total = endpoint_service.get_event_count(device_id=device_id, tenant_id=tenant_id)

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "events": [
            FIMEventSummary(
                event_id=e.event_id,
                event_type=e.event_type,
                severity=e.severity,
                timestamp=e.timestamp,
                device_id=e.device_id,
                hostname=e.hostname,
                path=e.path,
                sha256_after=e.sha256_after,
                sha256_baseline=e.sha256_baseline,
                received_at=e.received_at,
            ).model_dump()
            for e in events
        ],
    }
