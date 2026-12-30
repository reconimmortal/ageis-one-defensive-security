"""AEGIS ONE — Module 18: Phishing Investigation Lab API Endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from backend.app.core.rbac import PermissionCode, require_permission, require_tenant_id
from backend.app.core.security import TokenPayload
from backend.app.services.phishing_lab_service import (
    PhishingAnalysisReport,
    analyze_raw_email,
    get_sample_phishing_email,
)

router = APIRouter()


class AnalyzeEmailRequest(BaseModel):
    raw_email: str = Field(min_length=1, max_length=512 * 1024)


@router.get("/sample", summary="Get harmless offline sample phishing email")
async def get_sample_email(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
) -> dict[str, str]:
    require_tenant_id(current_user)
    return {"raw_email": get_sample_phishing_email(), "offline_only": "true"}


@router.post(
    "/analyze",
    response_model=PhishingAnalysisReport,
    summary="Analyze raw RFC 5322 email offline (never visits URLs or executes attachments)",
)
async def analyze_email_endpoint(
    payload: AnalyzeEmailRequest,
    current_user: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
) -> PhishingAnalysisReport:
    require_tenant_id(current_user)
    try:
        return analyze_raw_email(payload.raw_email)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
