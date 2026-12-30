"""AEGIS ONE — Health & Liveness Endpoints.

Provides Kubernetes-compatible liveness and readiness probes along with
detailed component health telemetry.
"""

import time

from fastapi import APIRouter, Response, status
from pydantic import BaseModel

from backend.app.core.config import settings
from backend.app.db.session import check_db_connectivity

router = APIRouter()
START_TIME = time.time()


class LivenessResponse(BaseModel):
    status: str
    uptime_seconds: float
    instance_id: str
    environment: str
    version: str


class ReadinessResponse(BaseModel):
    status: str
    database: str
    instance_id: str


class DetailedHealthResponse(BaseModel):
    platform: str
    status: str
    uptime_seconds: float
    version: str
    components: dict[str, str]


@router.get(
    "/healthz/liveness",
    response_model=LivenessResponse,
    summary="Liveness Probe",
    tags=["Health & Diagnostics"],
)
async def liveness_probe() -> LivenessResponse:
    """Fast probe verifying that the application event loop is responsive."""
    return LivenessResponse(
        status="alive",
        uptime_seconds=round(time.time() - START_TIME, 2),
        instance_id=settings.AEGIS_INSTANCE_ID,
        environment=settings.AEGIS_ENV,
        version="0.1.0-alpha.3",
    )


@router.get(
    "/healthz/readiness",
    response_model=ReadinessResponse,
    summary="Readiness Probe",
    tags=["Health & Diagnostics"],
)
async def readiness_probe(response: Response) -> ReadinessResponse:
    """Verifies critical downstream connectivity (database) before routing traffic."""
    db_ok = await check_db_connectivity(timeout_seconds=2.0)
    if not db_ok:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return ReadinessResponse(
            status="degraded",
            database="disconnected",
            instance_id=settings.AEGIS_INSTANCE_ID,
        )

    return ReadinessResponse(
        status="ready",
        database="connected",
        instance_id=settings.AEGIS_INSTANCE_ID,
    )


@router.get(
    "/health",
    response_model=DetailedHealthResponse,
    summary="Detailed Health Status",
    tags=["Health & Diagnostics"],
)
async def detailed_health() -> DetailedHealthResponse:
    """Comprehensive diagnostic health report for SOC administrators."""
    db_ok = await check_db_connectivity(timeout_seconds=2.0)
    components = {
        "api_gateway": "healthy",
        "database": "connected" if db_ok else "unreachable",
        "human_in_the_loop_gate": "active" if settings.AEGIS_REQUIRE_HUMAN_APPROVAL_FOR_REMEDIATION else "inactive",
    }
    overall_status = "healthy" if db_ok else "degraded"

    return DetailedHealthResponse(
        platform=settings.AEGIS_PLATFORM_NAME,
        status=overall_status,
        uptime_seconds=round(time.time() - START_TIME, 2),
        version="0.1.0-alpha.3",
        components=components,
    )
