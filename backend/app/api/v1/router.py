"""AEGIS ONE — API v1 Master Router.

Aggregates all version 1 endpoints under the /api/v1 prefix.
"""

from fastapi import APIRouter
from backend.app.api.v1.endpoints import admin, auth, health, endpoint_security, siem, threat_intel, network, deception
from backend.app.api.v1.endpoints import (
    orchestration_policy,
    orchestration_playbooks,
    orchestration_triggers,
    orchestration_runs,
    orchestration_approvals,
    orchestration_connectors,
    orchestration_outcomes,
)

api_router = APIRouter()

# Register sub-routers
api_router.include_router(health.router, tags=["Health & Diagnostics"])
api_router.include_router(auth.router, prefix="/auth", tags=["Authentication"])
api_router.include_router(admin.router, prefix="/admin", tags=["Administration & Audit"])
api_router.include_router(endpoint_security.router, tags=["Endpoint Security"])
api_router.include_router(siem.router, prefix="/siem", tags=["SIEM & Threat Detection"])
# Phase 7: Threat Intelligence, Security Graph, HITL, and AI Analysis endpoints
api_router.include_router(
    threat_intel.router,
    prefix="/threat-intel",
    tags=["Threat Intelligence & Security Graph"],
)
# Phase 8: Network Security & Passive NDR endpoints
api_router.include_router(
    network.router,
    prefix="/network",
    tags=["Network Security & NDR"],
)
# Phase 8.7: Deception Technology & Honeypots
api_router.include_router(
    deception.router,
    tags=["Deception Technology & Honeypots"],
)
# Phase 9: Automated Orchestration & Playbooks
api_router.include_router(orchestration_policy.router, tags=["Orchestration Policy"])
api_router.include_router(orchestration_playbooks.router, tags=["Orchestration Playbooks"])
api_router.include_router(orchestration_triggers.router, tags=["Orchestration Triggers"])
api_router.include_router(orchestration_runs.router, tags=["Orchestration Runs"])
api_router.include_router(orchestration_approvals.router, tags=["Orchestration Approvals"])
api_router.include_router(orchestration_connectors.router, tags=["Orchestration Connectors"])
api_router.include_router(orchestration_outcomes.router, tags=["Orchestration Outcomes"])
