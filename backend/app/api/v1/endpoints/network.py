"""AEGIS ONE Phase 8 — Network Security & Passive NDR REST API Endpoints.

Exposes:
- /telemetry/ingest: Authenticated adapter telemetry ingestion with tenant spoofing rejection.
- /assets: Discovered network asset inventory (tenant-isolated, filterable).
- /assets/{asset_id}: Single network asset details.
- /assets/{asset_id}/authorize: Human-in-the-Loop asset authorization (requires assets:manage).
- /assets/{asset_id}/flag-unauthorized: Advisory flagging of unauthorized/rogue asset.
- /adapters: List registered network adapters.
- /adapters/register: Register a new network adapter and mint API key.
- /adapters/{adapter_id}/rotate-key: Rotate adapter API key (revoking old key).
- /adapters/{adapter_id}/deactivate: Deactivate an adapter, terminating ingestion.

SECURITY CONTROLS:
- All human endpoints enforce Phase 4 RBAC via require_permission().
- Adapter ingestion endpoints authenticate strictly via adapter API key hash.
- Tenant ID is ALWAYS resolved server-side from authenticated credentials.
- Client payload attempts to override tenant identity are strictly rejected.
- Zero packet payload storage or persistence.
- Zero automated network blocking, isolation, or firewall reconfiguration.
"""

import logging
from typing import Any, Dict, List, Optional, Union

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse

from backend.app.core.rbac import PermissionCode, require_permission, require_tenant_id
from backend.app.core.security import TokenPayload
from backend.app.models.network import (
    AdapterRegisterRequest,
    AdapterRegisterResponse,
    AssetAuthorizeRequest,
    AssetFlagRequest,
    AssetLifecycleStatus,
    NetworkAdapterRecord,
    NetworkDashboardOverviewResponse,
    NetworkHealthResponse,
    NetworkInvestigationResponse,
    NetworkThreatMonitoringResponse,
    ReportGenerateRequest,
    ReportGenerateResponse,
    TelemetryIngestPayload,
    TelemetryIngestResponse,
)
from backend.app.services.network_asset_service import network_asset_service
from backend.app.services.network_dashboard_service import network_dashboard_service
from backend.app.services.network_ndr_service import (
    DnsQueryObservation,
    FlowObservation,
    TlsHandshakeObservation,
    network_ndr_service,
)
from backend.app.services.network_report_service import network_report_service

logger = logging.getLogger("aegis.backend.api.network")

router = APIRouter()


# ==============================================================================
# Adapter Authentication Helper
# ==============================================================================


def get_authenticated_adapter(
    x_adapter_key: Optional[str] = Header(None, alias="X-Adapter-Key"),
    authorization: Optional[str] = Header(None, alias="Authorization"),
) -> NetworkAdapterRecord:
    """Resolve and authenticate network adapter from API key headers."""
    api_key = x_adapter_key
    if not api_key and authorization:
        parts = authorization.split()
        if len(parts) == 2 and parts[0].lower() in ("bearer", "apikey"):
            api_key = parts[1]
        elif len(parts) == 1:
            api_key = parts[0]

    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing network adapter credentials. Provide X-Adapter-Key header.",
        )

    adapter = network_asset_service.authenticate_adapter(api_key)
    if not adapter:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized: Invalid or inactive network adapter API key.",
        )
    return adapter


# ==============================================================================
# Telemetry Ingestion Endpoint
# ==============================================================================


@router.post(
    "/telemetry/ingest",
    response_model=TelemetryIngestResponse,
    summary="Ingest passive network telemetry batch from authenticated adapter",
)
async def ingest_network_telemetry(
    payload: TelemetryIngestPayload,
    request: Request,
    adapter: NetworkAdapterRecord = Depends(get_authenticated_adapter),
) -> Union[TelemetryIngestResponse, JSONResponse]:
    """Ingest a batch of passive network telemetry.

    Enforces:
    - Server-side tenant derivation from adapter credentials.
    - Anti-spoofing check rejecting client-reported foreign tenant IDs.
    - Multi-rate limiting (req/min, EPS, MB/s) and fair-share backpressure queueing.
    - Zero packet payload storage.
    """
    raw_size = int(request.headers.get("content-length", 0))

    resp = network_asset_service.ingest_telemetry_batch(
        authenticated_adapter=adapter,
        events=payload.events,
        client_reported_tenant_id=payload.client_reported_tenant_id,
        raw_payload_bytes=raw_size,
    )

    if resp.status == "rejected":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=resp.message,
        )
    elif resp.status in ("throttled", "backpressure_shed"):
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={
                "type": "https://aegis-one.local/errors/rate_limited",
                "title": "Rate Limit Exceeded",
                "status": 429,
                "detail": resp.message,
                "error_code": "RATE_LIMITED",
            },
            headers={"Retry-After": "5"},
        )

    return resp


# ==============================================================================
# Asset Inventory & Governance Endpoints
# ==============================================================================


@router.get(
    "/assets",
    summary="List discovered network assets within authenticated tenant",
)
async def list_network_assets(
    status_filter: Optional[AssetLifecycleStatus] = Query(None, alias="status"),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ASSETS_READ)),
) -> Dict[str, Any]:
    """Retrieve discovered network assets strictly filtered by the authenticated user's tenant."""
    items, total = network_asset_service.list_assets(
        tenant_id=current_user.tenant_id,
        status=status_filter,
        limit=limit,
        offset=offset,
    )
    return {
        "items": [item.model_dump() for item in items],
        "total": total,
        "limit": limit,
        "offset": offset,
        "tenant_id": current_user.tenant_id,
    }


@router.get(
    "/assets/{asset_id}",
    summary="Retrieve single network asset record",
)
async def get_network_asset(
    asset_id: str,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ASSETS_READ)),
) -> Dict[str, Any]:
    """Retrieve a single network asset by ID within authenticated tenant."""
    asset = network_asset_service.get_asset(current_user.tenant_id, asset_id)
    if not asset:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Asset '{asset_id}' not found.",
        )
    return asset.model_dump()


@router.post(
    "/assets/{asset_id}/authorize",
    summary="Explicitly authorize a discovered network asset",
)
async def authorize_network_asset(
    asset_id: str,
    body: Optional[AssetAuthorizeRequest] = None,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ASSETS_MANAGE)),
) -> Dict[str, Any]:
    """Manually grant authorized status to a network asset.

    Requires assets:manage role permission. Records cryptographic HMAC audit ledger event.
    """
    note = body.note if body else None
    success, msg, asset = network_asset_service.authorize_asset(
        tenant_id=current_user.tenant_id,
        asset_id=asset_id,
        actor_email=current_user.email,
        note=note,
    )
    if not success or not asset:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=msg,
        )
    return {
        "status": "success",
        "message": msg,
        "asset": asset.model_dump(),
    }


@router.post(
    "/assets/{asset_id}/flag-unauthorized",
    summary="Flag a network asset as unauthorized (Advisory)",
)
async def flag_unauthorized_network_asset(
    asset_id: str,
    body: AssetFlagRequest,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ASSETS_MANAGE)),
) -> Dict[str, Any]:
    """Advisarily flag an asset as unauthorized or rogue.

    Does NOT perform actual network isolation or blocking. Records HMAC audit ledger event.
    """
    success, msg, asset = network_asset_service.flag_unauthorized_asset(
        tenant_id=current_user.tenant_id,
        asset_id=asset_id,
        actor_email=current_user.email,
        reason=body.reason,
    )
    if not success or not asset:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=msg,
        )
    return {
        "status": "success",
        "message": msg,
        "asset": asset.model_dump(),
    }


# ==============================================================================
# Adapter Management Endpoints
# ==============================================================================


@router.get(
    "/adapters",
    summary="List registered network telemetry adapters",
)
async def list_network_adapters(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ASSETS_READ)),
) -> Dict[str, Any]:
    """List all registered adapters within the authenticated tenant."""
    adapters = network_asset_service.list_adapters(current_user.tenant_id)
    return {
        "items": [
            {
                "adapter_id": adp.adapter_id,
                "adapter_name": adp.adapter_name,
                "adapter_type": adp.adapter_type.value,
                "telemetry_scope": adp.telemetry_scope.value,
                "is_active": adp.is_active,
                "last_heartbeat": adp.last_heartbeat.isoformat() if adp.last_heartbeat else None,
                "created_at": adp.created_at.isoformat(),
            }
            for adp in adapters
        ],
        "total": len(adapters),
    }


@router.post(
    "/adapters/register",
    response_model=AdapterRegisterResponse,
    summary="Register a new network telemetry adapter",
)
async def register_network_adapter(
    body: AdapterRegisterRequest,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_MANAGE)),
) -> AdapterRegisterResponse:
    """Register a new network adapter and mint a cryptographic API key.

    The plaintext API key is returned ONLY once in this response and hashed via SHA-256 in store.
    """
    return network_asset_service.register_adapter(
        tenant_id=current_user.tenant_id,
        name=body.adapter_name,
        adapter_type=body.adapter_type,
        telemetry_scope=body.telemetry_scope,
        actor_email=current_user.email,
    )


@router.post(
    "/adapters/{adapter_id}/rotate-key",
    summary="Rotate network adapter API key",
)
async def rotate_adapter_key(
    adapter_id: str,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_MANAGE)),
) -> Dict[str, Any]:
    """Rotate an adapter API key, revoking the previous key hash immediately."""
    ok, msg, new_key = network_asset_service.rotate_adapter_key(
        tenant_id=current_user.tenant_id,
        adapter_id=adapter_id,
        actor_email=current_user.email,
    )
    if not ok or not new_key:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=msg,
        )
    return {
        "status": "success",
        "message": msg,
        "adapter_id": adapter_id,
        "api_key": new_key,
    }


@router.post(
    "/adapters/{adapter_id}/deactivate",
    summary="Deactivate a network telemetry adapter",
)
async def deactivate_adapter(
    adapter_id: str,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_MANAGE)),
) -> Dict[str, Any]:
    """Deactivate an adapter, immediately terminating any further ingestion."""
    ok, msg = network_asset_service.deactivate_adapter(
        tenant_id=current_user.tenant_id,
        adapter_id=adapter_id,
        actor_email=current_user.email,
    )
    if not ok:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=msg,
        )
    return {
        "status": "success",
        "message": msg,
        "adapter_id": adapter_id,
    }


# ==============================================================================
# Phase 8.6 Dashboard, Health & Investigation Endpoints
# ==============================================================================


@router.get(
    "/dashboard/overview",
    response_model=NetworkDashboardOverviewResponse,
    summary="Get Network Security Dashboard Overview Metrics",
)
def get_network_dashboard_overview(
    window: str = Query("24h", description="Time window for flow and KPI aggregations"),
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ASSETS_READ)),
) -> NetworkDashboardOverviewResponse:
    """Retrieve aggregated network overview KPIs, time-series, and protocol distribution."""
    tenant_id = require_tenant_id(current_user)
    win = window if isinstance(window, str) else "24h"
    return network_dashboard_service.get_overview(tenant_id=tenant_id, window=win)


@router.get(
    "/dashboard/threats",
    response_model=NetworkThreatMonitoringResponse,
    summary="Get Network Threat Monitoring and RULE-009 to RULE-014 Detections",
)
def get_network_threat_monitoring(
    limit: int = Query(50, ge=1, le=200),
    severity: Optional[str] = Query(None, description="Optional severity filter (CRITICAL, HIGH, etc.)"),
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ALERTS_READ)),
) -> NetworkThreatMonitoringResponse:
    """Retrieve network-specific threat detections, top suspicious assets, and correlated incidents."""
    tenant_id = require_tenant_id(current_user)
    sev = severity if isinstance(severity, str) else None
    lim = limit if isinstance(limit, int) else 50
    return network_dashboard_service.get_threat_monitoring(tenant_id=tenant_id, limit=lim, severity=sev)


@router.get(
    "/dashboard/investigation/{asset_id}",
    response_model=NetworkInvestigationResponse,
    summary="Get Forensic Investigation Details for Network Asset",
)
def get_network_asset_investigation(
    asset_id: str,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ASSETS_READ)),
) -> NetworkInvestigationResponse:
    """Retrieve deep forensic investigation view: observed flows, DNS links, IOC matches, and AI hypothesis."""
    tenant_id = require_tenant_id(current_user)
    investigation = network_dashboard_service.get_investigation(tenant_id=tenant_id, asset_id=asset_id)
    if not investigation:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Network Asset '{asset_id}' not found within caller tenant.",
        )
    return investigation


@router.get(
    "/dashboard/health",
    response_model=NetworkHealthResponse,
    summary="Get Network Telemetry Pipeline Diagnostic Health",
)
def get_network_pipeline_health(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ASSETS_READ)),
) -> NetworkHealthResponse:
    """Retrieve adapter health, queue depths, backpressure drops, and throughput rates."""
    tenant_id = require_tenant_id(current_user)
    return network_dashboard_service.get_health(tenant_id=tenant_id)


# ==============================================================================
# Phase 8.6 Security Reporting Endpoints
# ==============================================================================


@router.post(
    "/reports/generate",
    response_model=ReportGenerateResponse,
    summary="Generate On-Demand Network Security Report",
)
def generate_network_report(
    payload: ReportGenerateRequest,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ASSETS_READ)),
) -> ReportGenerateResponse:
    """Generate structured executive and technical security report with provenance HMAC signature."""
    tenant_id = require_tenant_id(current_user)
    return network_report_service.generate_report(
        tenant_id=tenant_id,
        request=payload,
        actor_email=current_user.email,
    )


@router.get(
    "/reports/{report_id}",
    response_model=ReportGenerateResponse,
    summary="Retrieve Generated Security Report by ID",
)
def get_network_report_by_id(
    report_id: str,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ASSETS_READ)),
) -> ReportGenerateResponse:
    """Retrieve previously generated report validating strict tenant boundaries."""
    tenant_id = require_tenant_id(current_user)
    report = network_report_service.get_report(tenant_id=tenant_id, report_id=report_id)
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Security report '{report_id}' not found or belongs to another tenant.",
        )
    return report


@router.get(
    "/reports/{report_id}/export/csv",
    summary="Export Security Report as Formula-Sanitized CSV",
)
def export_network_report_csv(
    report_id: str,
    section: str = Query("assets", description="Report section to export: assets, threats, or summary"),
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ASSETS_READ)),
) -> Response:
    """Export report section as CSV with neutralization of formula injection (=, +, -, @, \\t, \\r)."""
    tenant_id = require_tenant_id(current_user)
    sec = section if isinstance(section, str) else "assets"
    csv_content = network_report_service.export_csv(tenant_id=tenant_id, report_id=report_id, section=sec)
    if csv_content is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Security report '{report_id}' not found.",
        )
    return Response(
        content=csv_content,
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="aegis_network_{section}_{report_id[:8]}.csv"'},
    )


@router.get(
    "/reports/{report_id}/export/pdf",
    response_class=HTMLResponse,
    summary="Export Security Report as Printable Enterprise HTML/PDF Template",
)
def export_network_report_printable_html(
    report_id: str,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ASSETS_READ)),
) -> HTMLResponse:
    """Render self-contained printable report with tenant watermark and audit verification code."""
    tenant_id = require_tenant_id(current_user)
    html_content = network_report_service.export_html_printable(tenant_id=tenant_id, report_id=report_id)
    if html_content is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Security report '{report_id}' not found.",
        )
    return HTMLResponse(content=html_content)


# ==============================================================================
# Milestone 8.2 - 8.4: Passive NDR Flow Aggregation, Protocol Anomaly & DNS/TLS
# ==============================================================================


@router.post(
    "/ndr/flows/analyze",
    summary="Aggregate passive flows (8.2) and evaluate protocol anomalies (8.3)",
)
async def analyze_network_flows(
    flows: List[FlowObservation],
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ASSETS_MANAGE)),
) -> Dict[str, Any]:
    rollups = network_ndr_service.aggregate_flows(tenant_id=current_user.tenant_id, flows=flows)
    anomalies = network_ndr_service.evaluate_protocol_anomalies(tenant_id=current_user.tenant_id, flows=flows)
    return {
        "rollups_updated": len(rollups),
        "anomalies": [a.model_dump() for a in anomalies],
    }


@router.get(
    "/ndr/flows/rollups",
    summary="List aggregated passive flow rollups (8.2)",
)
async def list_network_flow_rollups(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ASSETS_READ)),
) -> Dict[str, Any]:
    rollups = network_ndr_service.list_flow_rollups(tenant_id=current_user.tenant_id)
    return {"items": [r.model_dump() for r in rollups], "total": len(rollups)}


@router.post(
    "/ndr/dns/analyze",
    summary="Analyze passive DNS query for tunneling/DGA indicators (8.4)",
)
async def analyze_passive_dns(
    obs: DnsQueryObservation,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ASSETS_MANAGE)),
) -> Dict[str, Any]:
    rec = network_ndr_service.analyze_dns_query(
        tenant_id=current_user.tenant_id,
        obs=obs,
        actor_email=current_user.email,
    )
    return rec.model_dump()


@router.get(
    "/ndr/dns/logs",
    summary="List passive DNS security logs (8.4)",
)
async def list_passive_dns_logs(
    suspects_only: bool = False,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ASSETS_READ)),
) -> Dict[str, Any]:
    logs = network_ndr_service.list_dns_logs(tenant_id=current_user.tenant_id, suspects_only=suspects_only)
    return {"items": [log_rec.model_dump() for log_rec in logs], "total": len(logs)}


@router.post(
    "/ndr/tls/profile",
    summary="Profile passive TLS handshake metadata (8.4)",
)
async def profile_passive_tls(
    obs: TlsHandshakeObservation,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ASSETS_MANAGE)),
) -> Dict[str, Any]:
    finding = network_ndr_service.profile_tls_handshake(tenant_id=current_user.tenant_id, obs=obs)
    return finding.model_dump()
