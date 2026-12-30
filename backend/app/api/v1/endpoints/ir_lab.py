"""AEGIS ONE — Module 19: Incident Response Lab API Endpoints."""

from __future__ import annotations

from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from backend.app.core.rbac import PermissionCode, require_permission, require_tenant_id
from backend.app.core.security import TokenPayload
from backend.app.services.ir_lab_service import (
    CreateIRIncidentRequest,
    IRIncident,
    IRState,
    ir_lab_service,
)

router = APIRouter()


class TransitionIncidentRequest(BaseModel):
    target_state: IRState
    note: str = Field(default="", max_length=1000)
    hitl_approved: bool = False


@router.get("/incidents", response_model=List[IRIncident], summary="List IR Lab incidents")
async def list_ir_incidents(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ALERTS_READ)),
) -> List[IRIncident]:
    tenant_id = require_tenant_id(current_user)
    return ir_lab_service.list_incidents(tenant_id)


@router.post(
    "/incidents",
    response_model=IRIncident,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new IR Lab incident",
)
async def create_ir_incident(
    payload: CreateIRIncidentRequest,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ALERTS_TRIAGE)),
) -> IRIncident:
    tenant_id = require_tenant_id(current_user)
    actor = current_user.email or current_user.sub
    return ir_lab_service.create_incident(tenant_id, actor, payload)


@router.post(
    "/incidents/{incident_id}/transition",
    response_model=IRIncident,
    summary="Transition IR Lab incident lifecycle state (HITL required for CONTAINED)",
)
async def transition_ir_incident(
    incident_id: str,
    payload: TransitionIncidentRequest,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ALERTS_TRIAGE)),
) -> IRIncident:
    tenant_id = require_tenant_id(current_user)
    actor = current_user.email or current_user.sub
    try:
        return ir_lab_service.transition(
            tenant_id=tenant_id,
            incident_id=incident_id,
            target_state=payload.target_state,
            actor=actor,
            note=payload.note,
            hitl_approved=payload.hitl_approved,
        )
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
