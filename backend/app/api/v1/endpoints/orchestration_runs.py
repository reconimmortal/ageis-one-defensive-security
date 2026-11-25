"""
AEGIS ONE — Phase 9 Execution Runs API Endpoints
Dry-run simulation, run inspection, controlled execution, and cancellation.
"""
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel

from backend.app.core.rbac import PermissionCode, require_permission
from backend.app.core.security import TokenPayload
from backend.app.models.orchestration import DryRunPreview, ExecutionRun, TriggerEnvelope
from backend.app.services.condition_evaluator import condition_evaluator
from backend.app.services.controlled_executor import controlled_executor
from backend.app.services.dry_run_simulator import dry_run_simulator
from backend.app.services.playbook_service import playbook_service
from backend.app.services.playbook_templates import get_template

router = APIRouter(prefix="/orchestration/runs", tags=["Orchestration Runs"])


def _tenant_id(user: TokenPayload) -> str:
    return getattr(user, "organization_id", None) or getattr(user, "tenant_id", "default-tenant")


def _actor(user: TokenPayload) -> str:
    return getattr(user, "email", getattr(user, "sub", "unknown"))


class DryRunRequest(BaseModel):
    playbook_id: str
    trigger: TriggerEnvelope


class ExecuteRunRequest(BaseModel):
    approval_id: str


@router.post("/dry-run", response_model=DryRunPreview, status_code=status.HTTP_201_CREATED)
async def create_dry_run(
    req: DryRunRequest,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_READ)),
) -> DryRunPreview:
    tenant_id = _tenant_id(user)
    if req.trigger.tenant_id != tenant_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant trigger denied")

    playbook = await playbook_service.get_playbook(req.playbook_id, tenant_id)
    if playbook is None:
        playbook = get_template(req.playbook_id)
    if playbook is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Playbook '{req.playbook_id}' not found")

    cond_result = await condition_evaluator.evaluate(req.trigger, playbook, tenant_id)
    return await dry_run_simulator.simulate(req.trigger, playbook, cond_result, tenant_id)


@router.get("", response_model=List[ExecutionRun])
async def list_runs(
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_READ)),
) -> List[ExecutionRun]:
    return await controlled_executor.list_runs(_tenant_id(user))


@router.get("/{run_id}", response_model=ExecutionRun)
async def get_run(
    run_id: str,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_READ)),
) -> ExecutionRun:
    try:
        return await controlled_executor.get_run(run_id, _tenant_id(user))
    except ValueError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found")


@router.post("/{run_id}/execute", response_model=ExecutionRun)
async def execute_run(
    run_id: str,
    req: ExecuteRunRequest,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_EXECUTE)),
) -> ExecutionRun:
    try:
        return await controlled_executor.dispatch_run(
            run_id=run_id,
            approval_id=req.approval_id,
            tenant_id=_tenant_id(user),
            actor_email=_actor(user),
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))


@router.post("/{run_id}/cancel", response_model=ExecutionRun)
async def cancel_run(
    run_id: str,
    user: TokenPayload = Depends(require_permission(PermissionCode.ORCHESTRATION_EXECUTE)),
) -> ExecutionRun:
    try:
        return await controlled_executor.cancel_run(run_id, _tenant_id(user), _actor(user))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
