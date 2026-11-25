"""
AEGIS ONE — Phase 9 Playbooks API Endpoints
"""
from typing import Any, Dict, List
from fastapi import APIRouter, Depends, HTTPException, status

from backend.app.core.rbac import PermissionCode, require_permission
from backend.app.core.security import TokenPayload
from backend.app.models.orchestration import PlaybookDefinition, PlaybookVersion
from backend.app.services.playbook_service import playbook_service
from backend.app.services.playbook_templates import get_all_templates, get_template, instantiate_template

router = APIRouter(prefix="/orchestration/playbooks", tags=["Orchestration Playbooks"])


def _tenant_id(user: TokenPayload) -> str:
    return getattr(user, "organization_id", None) or getattr(user, "tenant_id", "default-tenant")


def _actor(user: TokenPayload) -> str:
    return getattr(user, "email", getattr(user, "sub", "unknown"))


@router.get("/templates", response_model=List[PlaybookDefinition])
async def list_templates(
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_READ)),
) -> List[PlaybookDefinition]:
    return list(get_all_templates().values())


@router.post("/templates/{tpl_id}/instantiate", response_model=PlaybookDefinition, status_code=status.HTTP_201_CREATED)
async def instantiate_from_template(
    tpl_id: str,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_READ)),
) -> PlaybookDefinition:
    if get_template(tpl_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Template '{tpl_id}' not found")
    draft = instantiate_template(tpl_id, _tenant_id(user), _actor(user))
    return await playbook_service.create_playbook_draft(draft, _actor(user))


@router.post("", response_model=PlaybookDefinition, status_code=status.HTTP_201_CREATED)
async def create_playbook(
    definition: PlaybookDefinition,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_MANAGE)),
) -> PlaybookDefinition:
    tenant_id = _tenant_id(user)
    if definition.tenant_id != tenant_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant playbook creation denied")
    try:
        return await playbook_service.create_playbook_draft(definition, _actor(user))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc))


@router.get("", response_model=List[PlaybookDefinition])
async def list_playbooks(
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_READ)),
) -> List[PlaybookDefinition]:
    return await playbook_service.list_playbooks(_tenant_id(user))


@router.get("/{playbook_id}", response_model=PlaybookDefinition)
async def get_playbook(
    playbook_id: str,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_READ)),
) -> PlaybookDefinition:
    pb = await playbook_service.get_playbook(playbook_id, _tenant_id(user))
    if pb is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Playbook not found")
    return pb


@router.post("/{playbook_id}/publish", response_model=PlaybookDefinition)
async def publish_playbook(
    playbook_id: str,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_PUBLISH)),
) -> PlaybookDefinition:
    try:
        return await playbook_service.publish_version(playbook_id, _tenant_id(user), _actor(user))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.post("/{playbook_id}/disable", status_code=status.HTTP_204_NO_CONTENT)
async def disable_playbook(
    playbook_id: str,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_MANAGE)),
) -> None:
    await playbook_service.disable_playbook(playbook_id, _tenant_id(user), _actor(user))


@router.post("/{playbook_id}/retire", status_code=status.HTTP_204_NO_CONTENT)
async def retire_playbook(
    playbook_id: str,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_MANAGE)),
) -> None:
    await playbook_service.retire_playbook(playbook_id, _tenant_id(user), _actor(user))


@router.get("/{playbook_id}/versions", response_model=List[PlaybookVersion])
async def get_playbook_versions(
    playbook_id: str,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_READ)),
) -> List[PlaybookVersion]:
    return await playbook_service.get_version_history(playbook_id, _tenant_id(user))


@router.get("/{playbook_id}/export")
async def export_playbook(
    playbook_id: str,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_EXPORT)),
) -> Dict[str, Any]:
    try:
        return await playbook_service.export_signed_json(playbook_id, _tenant_id(user))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))


@router.post("/import", response_model=PlaybookDefinition, status_code=status.HTTP_201_CREATED)
async def import_playbook(
    payload: Dict[str, Any],
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_MANAGE)),
) -> PlaybookDefinition:
    try:
        return await playbook_service.import_signed_json(payload, _tenant_id(user), _actor(user))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
