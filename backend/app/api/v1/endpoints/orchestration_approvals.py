"""
AEGIS ONE — Phase 9 Approvals API Endpoints
"""

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel

from backend.app.core.rbac import PermissionCode, require_permission, require_tenant_id
from backend.app.core.security import TokenPayload
from backend.app.models.orchestration import ApprovalRecord
from backend.app.services.approval_service import approval_service
from backend.app.services.orchestration_policy_service import orchestration_policy_service

router = APIRouter(prefix="/orchestration/approvals", tags=["Orchestration Approvals"])


def _tenant_id(user: TokenPayload) -> str:
    return require_tenant_id(user)


def _actor(user: TokenPayload) -> str:
    return getattr(user, "email", getattr(user, "sub", "unknown"))


class ApprovalRequestCreate(BaseModel):
    run_id: str
    plan_digest: str
    evidence_digest: str = ""
    target_scope_summary: str = ""


class ApprovalDecisionBody(BaseModel):
    reason: str = ""


@router.post("", response_model=ApprovalRecord, status_code=status.HTTP_201_CREATED)
async def request_approval(
    body: ApprovalRequestCreate,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_READ)),
) -> ApprovalRecord:
    tenant_id = _tenant_id(user)
    policy = await orchestration_policy_service.get_policy(tenant_id)
    return await approval_service.request_approval(
        run_id=body.run_id,
        plan_digest=body.plan_digest,
        target_scope_summary=body.target_scope_summary,
        evidence_digest=body.evidence_digest,
        requested_by=_actor(user),
        tenant_id=tenant_id,
        ttl_seconds=policy.approval_ttl_seconds,
    )


@router.get("", response_model=List[ApprovalRecord])
async def list_approvals(
    status_filter: Optional[str] = None,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_READ)),
) -> List[ApprovalRecord]:
    return await approval_service.list_approvals(_tenant_id(user), status=status_filter)


@router.get("/{approval_id}", response_model=ApprovalRecord)
async def get_approval(
    approval_id: str,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_READ)),
) -> ApprovalRecord:
    try:
        return await approval_service.get_approval(approval_id, _tenant_id(user))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval not found") from exc


@router.post("/{approval_id}/approve", response_model=ApprovalRecord)
async def approve(
    approval_id: str,
    body: ApprovalDecisionBody,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_APPROVE)),
) -> ApprovalRecord:
    tenant_id = _tenant_id(user)
    policy = await orchestration_policy_service.get_policy(tenant_id)
    try:
        return await approval_service.decide_approval(
            approval_id=approval_id,
            approver_email=_actor(user),
            approver_id=getattr(user, "sub", "unknown"),
            decision="approve",
            reason=body.reason,
            tenant_id=tenant_id,
            require_sod=policy.require_sod,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.post("/{approval_id}/reject", response_model=ApprovalRecord)
async def reject(
    approval_id: str,
    body: ApprovalDecisionBody,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_APPROVE)),
) -> ApprovalRecord:
    tenant_id = _tenant_id(user)
    policy = await orchestration_policy_service.get_policy(tenant_id)
    try:
        return await approval_service.decide_approval(
            approval_id=approval_id,
            approver_email=_actor(user),
            approver_id=getattr(user, "sub", "unknown"),
            decision="reject",
            reason=body.reason,
            tenant_id=tenant_id,
            require_sod=policy.require_sod,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.post("/{approval_id}/cancel", response_model=ApprovalRecord)
async def cancel(
    approval_id: str,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_READ)),
) -> ApprovalRecord:
    try:
        return await approval_service.cancel_approval(approval_id, _actor(user), _tenant_id(user))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.post("/{approval_id}/revoke", response_model=ApprovalRecord)
async def revoke(
    approval_id: str,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_MANAGE)),
) -> ApprovalRecord:
    try:
        return await approval_service.revoke_approval(approval_id, _actor(user), _tenant_id(user))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
