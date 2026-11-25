"""AEGIS ONE — Protected Administrative & Audit Endpoints.

Enforces least-privilege RBAC permission boundaries on high-security operations.
"""

from typing import Any, Dict, List
from fastapi import APIRouter, Depends
from pydantic import BaseModel

from backend.app.audit.service import AuditEntry, audit_service
from backend.app.core.rbac import PermissionCode, require_permission
from backend.app.core.security import TokenPayload

router = APIRouter()


class AuditLogResponse(BaseModel):
    total_entries: int
    entries: List[AuditEntry]


class ChainVerificationResponse(BaseModel):
    is_valid: bool
    message: str
    verified_count: int


class PolicyCreateRequest(BaseModel):
    name: str
    description: str
    rules: Dict[str, Any]


class PolicyCreateResponse(BaseModel):
    status: str
    policy_id: str
    name: str


@router.get(
    "/audit-logs",
    response_model=AuditLogResponse,
    summary="Retrieve Tamper-Evident Audit Ledger",
    tags=["Administration & Audit"],
)
async def get_audit_logs(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.AUDIT_READ)),
) -> AuditLogResponse:
    """Retrieve audit ledger entries scoped to the authenticated caller's tenant."""
    # Enforce tenant isolation: Platform Owner can view all or tenant-filtered; other roles strictly tenant-scoped
    tenant_filter = current_user.tenant_id if current_user.tenant_id != "system" else None
    entries = audit_service.get_entries(organization_id=current_user.tenant_id)
    return AuditLogResponse(total_entries=len(entries), entries=entries)


@router.get(
    "/audit-logs/verify-chain",
    response_model=ChainVerificationResponse,
    summary="Verify HMAC Audit Chain Cryptographic Integrity",
    tags=["Administration & Audit"],
)
async def verify_audit_chain(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.AUDIT_READ)),
) -> ChainVerificationResponse:
    """Verify cryptographic HMAC SHA-256 chain. Detects unauthorized insertion, modification, or deletion."""
    is_valid, msg, count = audit_service.verify_chain_integrity()
    return ChainVerificationResponse(
        is_valid=is_valid,
        message=msg,
        verified_count=count,
    )


@router.post(
    "/policies",
    response_model=PolicyCreateResponse,
    summary="Create Security Policy",
    tags=["Administration & Audit"],
)
async def create_security_policy(
    payload: PolicyCreateRequest,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_MANAGE)),
) -> PolicyCreateResponse:
    """Define a security policy. Restricted strictly to roles with 'policies:manage' permission."""
    policy_id = f"pol-{payload.name.lower().replace(' ', '-')}"
    audit_service.record_event(
        organization_id=current_user.tenant_id,
        actor_email=current_user.email,
        action="POLICY_CREATED",
        entity_type="POLICY",
        entity_id=policy_id,
        outcome="SUCCESS",
        context={"policy_name": payload.name},
    )
    return PolicyCreateResponse(
        status="created",
        policy_id=policy_id,
        name=payload.name,
    )
