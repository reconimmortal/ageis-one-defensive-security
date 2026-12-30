"""
AEGIS ONE — Phase 9 Connectors API Endpoints
"""

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel

from backend.app.connectors.base import ConnectorHealthStatus, SSRFBlockedError
from backend.app.connectors.registry import connector_registry
from backend.app.core.rbac import PermissionCode, require_permission, require_tenant_id
from backend.app.core.security import TokenPayload
from backend.app.models.orchestration import ConnectorAuthMode, ConnectorDomain, ConnectorRegistration

router = APIRouter(prefix="/orchestration/connectors", tags=["Orchestration Connectors"])


def _tenant_id(user: TokenPayload) -> str:
    return require_tenant_id(user)


def _actor(user: TokenPayload) -> str:
    return getattr(user, "email", getattr(user, "sub", "unknown"))


class RegisterConnectorRequest(BaseModel):
    name: str
    domain: ConnectorDomain
    auth_mode: ConnectorAuthMode = ConnectorAuthMode.NONE
    base_url: Optional[str] = None
    secret: Optional[str] = None


class RotateSecretRequest(BaseModel):
    new_secret: str


@router.post("", response_model=ConnectorRegistration, status_code=status.HTTP_201_CREATED)
async def register_connector(
    req: RegisterConnectorRequest,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_CONNECTORS)),
) -> ConnectorRegistration:
    try:
        return await connector_registry.register(
            tenant_id=_tenant_id(user),
            name=req.name,
            domain=req.domain,
            auth_mode=req.auth_mode,
            base_url=req.base_url,
            secret=req.secret,
            actor_email=_actor(user),
        )
    except SSRFBlockedError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("", response_model=List[ConnectorRegistration])
async def list_connectors(
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_READ)),
) -> List[ConnectorRegistration]:
    return await connector_registry.list_connectors(_tenant_id(user))


@router.post("/{connector_id}/rotate-secret", response_model=ConnectorRegistration)
async def rotate_connector_secret(
    connector_id: str,
    req: RotateSecretRequest,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_CONNECTORS)),
) -> ConnectorRegistration:
    try:
        return await connector_registry.rotate_secret(connector_id, _tenant_id(user), req.new_secret, _actor(user))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found") from exc


@router.post("/{connector_id}/disable", response_model=ConnectorRegistration)
async def disable_connector(
    connector_id: str,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_CONNECTORS)),
) -> ConnectorRegistration:
    try:
        return await connector_registry.disable_connector(connector_id, _tenant_id(user), _actor(user))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found") from exc


@router.get("/{connector_id}/health", response_model=ConnectorHealthStatus)
async def connector_health(
    connector_id: str,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_READ)),
) -> ConnectorHealthStatus:
    try:
        return await connector_registry.health_check_connector(connector_id, _tenant_id(user))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found") from exc
