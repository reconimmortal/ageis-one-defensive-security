"""
AEGIS ONE — Phase 9 Outcomes, Evidence & Dashboard Summary API Endpoints
"""

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel

from backend.app.core.rbac import PermissionCode, require_permission, require_tenant_id
from backend.app.core.security import TokenPayload
from backend.app.models.orchestration import ApprovalStatus, ExecutionOutcome
from backend.app.services.approval_service import approval_service
from backend.app.services.controlled_executor import controlled_executor
from backend.app.services.outcome_service import outcome_service
from backend.app.services.playbook_service import playbook_service

router = APIRouter(prefix="/orchestration", tags=["Orchestration Outcomes"])


def _tenant_id(user: TokenPayload) -> str:
    return require_tenant_id(user)


def _actor(user: TokenPayload) -> str:
    return getattr(user, "email", getattr(user, "sub", "unknown"))


class OutcomeFeedbackBody(BaseModel):
    analyst_feedback: Optional[str] = None
    analyst_notes: Optional[str] = None
    evidence_links: List[str] = []


@router.post("/runs/{run_id}/outcome", response_model=ExecutionOutcome, status_code=status.HTTP_201_CREATED)
async def record_run_outcome(
    run_id: str,
    body: OutcomeFeedbackBody,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_READ)),
) -> ExecutionOutcome:
    try:
        return await outcome_service.record_outcome(
            run_id=run_id,
            tenant_id=_tenant_id(user),
            actor_email=_actor(user),
            analyst_feedback=body.analyst_feedback,
            analyst_notes=body.analyst_notes,
            evidence_links=body.evidence_links,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found") from exc


@router.get("/evidence/{run_id}")
async def get_evidence_dossier(
    run_id: str,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_READ)),
) -> Dict[str, Any]:
    try:
        return await outcome_service.generate_report(run_id, _tenant_id(user))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found") from exc


@router.get("/dashboard/summary")
async def get_dashboard_summary(
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_READ)),
) -> Dict[str, Any]:
    tenant_id = _tenant_id(user)
    playbooks = await playbook_service.list_playbooks(tenant_id)
    runs = await controlled_executor.list_runs(tenant_id, limit=100)
    pending_approvals = await approval_service.list_approvals(tenant_id, status=ApprovalStatus.PENDING.value)
    outcomes = await outcome_service.list_outcomes(tenant_id, limit=100)
    return {
        "tenant_id": tenant_id,
        "playbooks_count": len(playbooks),
        "runs_count": len(runs),
        "pending_approvals_count": len(pending_approvals),
        "outcomes_count": len(outcomes),
        "active_runs_count": controlled_executor.get_active_run_count(tenant_id),
    }


@router.get("/reports/export")
async def export_reports(
    format: str = "csv",
    run_id: Optional[str] = None,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_EXPORT)),
) -> Response:
    tenant_id = _tenant_id(user)
    if format == "html":
        if not run_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="run_id required for HTML dossier export"
            )
        try:
            html_doc = await outcome_service.export_html(run_id, tenant_id)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found") from exc
        return Response(content=html_doc, media_type="text/html")

    csv_data = await outcome_service.export_csv(tenant_id)
    return Response(content=csv_data, media_type="text/csv")
