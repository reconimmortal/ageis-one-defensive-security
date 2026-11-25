"""AEGIS ONE — API v1 Master Router.

Aggregates all version 1 endpoints under the /api/v1 prefix.
"""

from fastapi import APIRouter
from backend.app.api.v1.endpoints import admin, auth, health, endpoint_security, siem, threat_intel, network, deception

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
