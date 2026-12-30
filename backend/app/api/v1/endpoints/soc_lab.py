"""AEGIS ONE — Module 17: Advanced SOC Home Lab API Endpoints."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel

from backend.app.core.rbac import PermissionCode, require_permission, require_tenant_id
from backend.app.core.security import TokenPayload
from backend.app.services.soc_lab_service import (
    NormalizedSOCEvent,
    RawSOCEvent,
    Severity,
    SOCLabSummary,
    get_sample_soc_events,
    soc_lab_service,
)

router = APIRouter()


class IngestSOCEventResponse(BaseModel):
    event: NormalizedSOCEvent
    duplicate: bool


@router.get("/summary", response_model=SOCLabSummary, summary="SOC Home Lab summary")
async def get_soc_lab_summary(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ALERTS_READ)),
) -> SOCLabSummary:
    tenant_id = require_tenant_id(current_user)
    return soc_lab_service.summary(tenant_id)


@router.get("/events", response_model=List[NormalizedSOCEvent], summary="List normalized SOC Lab events")
async def list_soc_lab_events(
    severity: Optional[Severity] = Query(default=None),
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ALERTS_READ)),
) -> List[NormalizedSOCEvent]:
    tenant_id = require_tenant_id(current_user)
    return soc_lab_service.list_events(tenant_id, severity=severity)


@router.post(
    "/events",
    response_model=IngestSOCEventResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest and normalize a SOC Lab event",
)
async def ingest_soc_lab_event(
    payload: RawSOCEvent,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ALERTS_TRIAGE)),
) -> IngestSOCEventResponse:
    tenant_id = require_tenant_id(current_user)
    event, duplicate = soc_lab_service.ingest_event(tenant_id, payload)
    return IngestSOCEventResponse(event=event, duplicate=duplicate)


@router.post(
    "/samples/load",
    response_model=List[NormalizedSOCEvent],
    status_code=status.HTTP_201_CREATED,
    summary="Load harmless offline sample SOC Lab events",
)
async def load_soc_lab_samples(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.ALERTS_TRIAGE)),
) -> List[NormalizedSOCEvent]:
    tenant_id = require_tenant_id(current_user)
    loaded: List[NormalizedSOCEvent] = []
    for sample in get_sample_soc_events():
        ev, _ = soc_lab_service.ingest_event(tenant_id, sample)
        loaded.append(ev)
    return loaded
