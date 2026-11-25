"""
AEGIS ONE — Phase 9 Triggers API Endpoints
"""
from typing import Any, Dict, List
from fastapi import APIRouter, Depends, status

from backend.app.core.rbac import PermissionCode, require_permission
from backend.app.core.security import TokenPayload
from backend.app.models.orchestration import TriggerEnvelope
from backend.app.services.trigger_intake_service import trigger_intake_service

router = APIRouter(prefix="/orchestration/triggers", tags=["Orchestration Triggers"])


def _tenant_id(user: TokenPayload) -> str:
    return getattr(user, "organization_id", None) or getattr(user, "tenant_id", "default-tenant")


def _actor(user: TokenPayload) -> str:
    return getattr(user, "email", getattr(user, "sub", "unknown"))


@router.post("/manual", response_model=TriggerEnvelope, status_code=status.HTTP_201_CREATED)
async def submit_manual_trigger(
    payload: Dict[str, Any],
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_READ)),
) -> TriggerEnvelope:
    return await trigger_intake_service.submit_manual_trigger(payload, _tenant_id(user), _actor(user))


@router.get("", response_model=List[TriggerEnvelope])
async def list_pending_triggers(
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_READ)),
) -> List[TriggerEnvelope]:
    return await trigger_intake_service.get_pending_triggers(_tenant_id(user))


@router.get("/dlq", response_model=List[TriggerEnvelope])
async def list_dlq_triggers(
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_READ)),
) -> List[TriggerEnvelope]:
    return await trigger_intake_service.get_dlq(_tenant_id(user))
