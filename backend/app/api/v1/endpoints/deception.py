"""
AEGIS ONE — Deception Technology API Endpoints
Provides tenant-isolated REST endpoints for:
- Decoy asset management (register, list, get)
- Synthetic honeytoken generation and tracking
- Deception interaction event ingestion with 64KB bounded sanitization
- RULE-015 SIEM investigation feed and dashboard overview
"""
from typing import Any, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status

from backend.app.core.rbac import PermissionCode, require_permission
from backend.app.core.security import TokenPayload
from backend.app.models.deception import (
    DecoyAssetRecord,
    DecoyCreateRequest,
    HoneytokenRecord,
    HoneytokenCreateRequest,
    DeceptionInteractionEvent,
    DeceptionInteractionRecord,
    DeceptionOverviewMetrics,
)
from backend.app.services.deception_service import deception_service

router = APIRouter(prefix="/deception", tags=["Deception Technology"])


def _extract_tenant_id(user: Any) -> str:
    """Helper to extract active tenant organization ID from authenticated user/payload."""
    return getattr(user, "organization_id", None) or getattr(user, "tenant_id", "default-tenant")


@router.post("/decoys", response_model=DecoyAssetRecord, status_code=status.HTTP_201_CREATED)
def register_decoy(
    request: DecoyCreateRequest,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ASSETS_MANAGE)),
) -> DecoyAssetRecord:
    """Register an isolated, low-interaction synthetic decoy (Admin / SecOps only)."""
    tenant_id = _extract_tenant_id(current_user)
    user_id = getattr(current_user, "sub", "system-user")
    return deception_service.register_decoy(tenant_id, request, user_id=user_id)


@router.get("/decoys", response_model=List[DecoyAssetRecord])
def list_decoys(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ASSETS_READ)),
) -> List[DecoyAssetRecord]:
    """List all decoys registered for the active tenant."""
    tenant_id = _extract_tenant_id(current_user)
    return deception_service.list_decoys(tenant_id)


@router.get("/decoys/{decoy_id}", response_model=DecoyAssetRecord)
def get_decoy(
    decoy_id: str,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ASSETS_READ)),
) -> DecoyAssetRecord:
    """Retrieve details for a specific decoy under tenant boundary."""
    tenant_id = _extract_tenant_id(current_user)
    decoy = deception_service.get_decoy(tenant_id, decoy_id)
    if not decoy:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Decoy asset not found.")
    return decoy


@router.post("/honeytokens", response_model=HoneytokenRecord, status_code=status.HTTP_201_CREATED)
def create_honeytoken(
    request: HoneytokenCreateRequest,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_MANAGE)),
) -> HoneytokenRecord:
    """Generate a synthetic canary honeytoken (AWS, DB URI, API token, DNS)."""
    tenant_id = _extract_tenant_id(current_user)
    user_id = getattr(current_user, "sub", "system-user")
    return deception_service.create_honeytoken(tenant_id, request, user_id=user_id)


@router.get("/honeytokens", response_model=List[HoneytokenRecord])
def list_honeytokens(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
) -> List[HoneytokenRecord]:
    """List all synthetic honeytokens for the active tenant."""
    tenant_id = _extract_tenant_id(current_user)
    return deception_service.list_honeytokens(tenant_id)


@router.get("/honeytokens/{honeytoken_id}", response_model=HoneytokenRecord)
def get_honeytoken(
    honeytoken_id: str,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
) -> HoneytokenRecord:
    """Retrieve details of a specific synthetic honeytoken."""
    tenant_id = _extract_tenant_id(current_user)
    token = deception_service.get_honeytoken(tenant_id, honeytoken_id)
    if not token:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Honeytoken not found.")
    return token


@router.post("/events", response_model=DeceptionInteractionRecord, status_code=status.HTTP_201_CREATED)
def ingest_interaction_event(
    event: DeceptionInteractionEvent,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ASSETS_MANAGE)),
) -> DeceptionInteractionRecord:
    """
    Ingest a decoy or honeytoken interaction event.
    Applies 64KB resource limits, signs HMAC-SHA256 audit seal, and triggers RULE-015 in SIEM.
    """
    tenant_id = _extract_tenant_id(current_user)
    user_id = getattr(current_user, "sub", "deception-collector")
    return deception_service.ingest_interaction(tenant_id, event, user_id=user_id)


@router.get("/events", response_model=List[DeceptionInteractionRecord])
def list_interaction_events(
    limit: int = Query(50, ge=1, le=500),
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ALERTS_READ)),
) -> List[DeceptionInteractionRecord]:
    """List historical deception interaction events and forensic evidence."""
    tenant_id = _extract_tenant_id(current_user)
    return deception_service.list_interactions(tenant_id, limit=limit)


@router.get("/overview", response_model=DeceptionOverviewMetrics)
def get_deception_overview(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ALERTS_READ)),
) -> DeceptionOverviewMetrics:
    """Retrieve deception status metrics for dashboard integration."""
    tenant_id = _extract_tenant_id(current_user)
    return deception_service.get_overview_metrics(tenant_id)
