"""AEGIS ONE Phase 7 — Threat Intelligence, Security Graph & HITL REST API Endpoints.

Exposes:
- Threat Intelligence feed source management (register, list).
- IoC indicator ingestion, querying, revocation, and retroactive scanning.
- IoC match results retrieval.
- Security Context Graph: node upsert, edge creation, graph query, attack paths, choke points.
- HITL Action Proposal: list pending proposals, approve/reject proposals.
- AI specialist agent analysis for incidents.

SECURITY CONTROLS:
- All endpoints enforce Phase 4 RBAC via require_permission().
- Tenant ID is ALWAYS extracted server-side from the authenticated JWT token_payload —
  client-supplied tenant IDs are ignored to prevent cross-tenant escalation.
- All inputs from external sources (threat intel payloads) are sanitized by the service layer.
- automated_actions_permitted is ALWAYS False — no autonomous execution.
"""

import logging
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from backend.app.core.rbac import PermissionCode, require_permission
from backend.app.core.security import TokenPayload
from backend.app.models.graph import GraphEdgeType, GraphNodeType, HITLActionStatus
from backend.app.models.threat_intel import IndicatorType
from backend.app.services.hitl_service import hitl_service
from backend.app.services.security_graph_service import security_graph_service
from backend.app.services.threat_intel_service import threat_intel_service
from backend.app.services.ai_interfaces import (
    AgentAnalysisRequest,
    IncidentAnalysisAgent,
)
from backend.app.services.siem_service import siem_service

logger = logging.getLogger("aegis.backend.api.threat_intel")

router = APIRouter()

# Singleton specialist agent instance
_incident_agent = IncidentAnalysisAgent()


# ==============================================================================
# Request / Response Schemas
# ==============================================================================

class RegisterSourceRequest(BaseModel):
    name: str = Field(description="Display name of the threat feed source")
    source_type: str = Field(default="STIX", description="Feed format: STIX, TAXII, MISP, CUSTOM_FEED")
    url: Optional[str] = Field(default=None, description="Feed URL or endpoint (informational only)")
    confidence_weight: float = Field(default=1.0, ge=0.1, le=1.0, description="Reputation multiplier for this source")


class IngestIndicatorsRequest(BaseModel):
    indicators: List[Dict[str, Any]] = Field(
        description="List of IoC indicator dicts. Each must have 'indicator_type' and 'value'."
    )
    source_id: Optional[str] = Field(default=None, description="Feed source ID to associate indicators with")


class RetroactiveScanRequest(BaseModel):
    max_events: int = Field(default=500, ge=1, le=5000, description="Maximum number of historical events to scan")


class UpsertNodeRequest(BaseModel):
    node_id: str = Field(description="Unique node identifier within tenant")
    node_type: str = Field(description="Node type: ASSET, USER, IP_ADDRESS, EVENT, ALERT, INCIDENT, IOC, VULNERABILITY")
    label: str = Field(description="Human-readable display label")
    properties: Optional[Dict[str, Any]] = Field(default=None, description="Arbitrary node properties")
    is_crown_jewel: bool = Field(default=False, description="Mark node as a crown jewel asset")
    exposure_level: str = Field(default="INTERNAL", description="Exposure level: INTERNAL | DMZ | INTERNET_FACING")


class AddEdgeRequest(BaseModel):
    source_id: str = Field(description="Source node ID")
    target_id: str = Field(description="Target node ID")
    relationship: str = Field(description="Edge relationship type")
    weight: float = Field(default=1.0, ge=0.0, description="Edge weight/strength")
    is_predicted: bool = Field(default=False, description="True for predicted risk vectors; False for confirmed telemetry")


class ReviewProposalRequest(BaseModel):
    approved: bool = Field(description="True to approve, False to reject")
    review_note: Optional[str] = Field(default=None, description="Optional reviewer note (advisory only)")


# ==============================================================================
# Threat Intelligence Feed Sources
# ==============================================================================

@router.post(
    "/sources",
    summary="Register a threat intelligence feed source",
    tags=["Threat Intelligence"],
    status_code=status.HTTP_201_CREATED,
)
async def register_threat_source(
    request: RegisterSourceRequest,
    token_payload: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_MANAGE)),
) -> Dict[str, Any]:
    """Register a new threat intelligence feed source for the authenticated tenant."""
    tenant_id = token_payload.organization_id or "system"
    source = threat_intel_service.register_source(
        name=request.name,
        source_type=request.source_type,
        url=request.url,
        confidence_weight=request.confidence_weight,
        tenant_id=tenant_id,
    )
    return {
        "status": "created",
        "source_id": source.source_id,
        "name": source.name,
        "source_type": source.source_type,
        "confidence_weight": source.confidence_weight,
        "tenant_id": tenant_id,
    }


@router.get(
    "/sources",
    summary="List threat intelligence feed sources",
    tags=["Threat Intelligence"],
)
async def list_threat_sources(
    token_payload: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
) -> Dict[str, Any]:
    """List all threat intelligence sources accessible to the authenticated tenant."""
    tenant_id = token_payload.organization_id or "system"
    sources = threat_intel_service.list_sources(tenant_id=tenant_id)
    return {
        "tenant_id": tenant_id,
        "total": len(sources),
        "sources": [s.model_dump() for s in sources],
    }


# ==============================================================================
# IoC Indicator Management
# ==============================================================================

@router.post(
    "/indicators",
    summary="Bulk ingest IoC indicators",
    tags=["Threat Intelligence"],
    status_code=status.HTTP_201_CREATED,
)
async def ingest_indicators(
    request: IngestIndicatorsRequest,
    token_payload: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_MANAGE)),
) -> Dict[str, Any]:
    """Ingest, validate, and store threat IoC indicators for the authenticated tenant."""
    tenant_id = token_payload.organization_id or "system"
    result = threat_intel_service.ingest_indicators(
        indicators_data=request.indicators,
        source_id=request.source_id,
        tenant_id=tenant_id,
        actor_email=token_payload.email or "api_user",
    )
    return {"tenant_id": tenant_id, **result}


@router.get(
    "/indicators",
    summary="Query IoC indicators",
    tags=["Threat Intelligence"],
)
async def query_indicators(
    indicator_type: Optional[str] = Query(default=None, description="Filter by type: IP, DOMAIN, SHA256, URL, CVE"),
    threat_actor: Optional[str] = Query(default=None, description="Filter by threat actor name"),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    token_payload: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_READ)),
) -> Dict[str, Any]:
    """Query active IoC indicators for the authenticated tenant."""
    tenant_id = token_payload.organization_id or "system"
    indicators = threat_intel_service.get_indicators(
        tenant_id=tenant_id,
        indicator_type=indicator_type,
        threat_actor=threat_actor,
    )
    paged = indicators[offset: offset + limit]
    return {
        "tenant_id": tenant_id,
        "total": len(indicators),
        "returned": len(paged),
        "offset": offset,
        "indicators": [i.model_dump() for i in paged],
    }


@router.post(
    "/indicators/retroactive-scan",
    summary="Trigger retroactive IoC scan against historical events",
    tags=["Threat Intelligence"],
)
async def retroactive_ioc_scan(
    request: RetroactiveScanRequest,
    token_payload: TokenPayload = Depends(require_permission(PermissionCode.ALERTS_TRIAGE)),
) -> Dict[str, Any]:
    """Run retroactive IoC matching against stored SIEM events for the authenticated tenant."""
    tenant_id = token_payload.organization_id or "system"
    _, recent_events = siem_service.get_events(tenant_id=tenant_id, limit=request.max_events)
    matches = threat_intel_service.match_retroactive(events=recent_events, tenant_id=tenant_id)
    return {
        "tenant_id": tenant_id,
        "events_scanned": len(recent_events),
        "matches_found": len(matches),
        "matches": [m.model_dump() for m in matches],
    }


# ==============================================================================
# IoC Match Results
# ==============================================================================

@router.get(
    "/matches",
    summary="Get IoC match results for tenant",
    tags=["Threat Intelligence"],
)
async def get_ioc_matches(
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    token_payload: TokenPayload = Depends(require_permission(PermissionCode.ALERTS_READ)),
) -> Dict[str, Any]:
    """Retrieve stored IoC match results for the authenticated tenant."""
    tenant_id = token_payload.organization_id or "system"
    all_matches = threat_intel_service.get_matches(tenant_id=tenant_id)
    paged = all_matches[offset: offset + limit]
    return {
        "tenant_id": tenant_id,
        "total": len(all_matches),
        "returned": len(paged),
        "offset": offset,
        "matches": [m.model_dump() for m in paged],
    }


# ==============================================================================
# Security Context Graph
# ==============================================================================

@router.get(
    "/graph",
    summary="Get security context graph for tenant",
    tags=["Security Graph"],
)
async def get_security_graph(
    token_payload: TokenPayload = Depends(require_permission(PermissionCode.ALERTS_READ)),
) -> Dict[str, Any]:
    """Retrieve the full Security Context Graph (nodes and edges) for the authenticated tenant."""
    tenant_id = token_payload.organization_id or "system"
    return security_graph_service.get_graph_for_tenant(tenant_id=tenant_id)


@router.post(
    "/graph/nodes",
    summary="Upsert a security graph node",
    tags=["Security Graph"],
    status_code=status.HTTP_201_CREATED,
)
async def upsert_graph_node(
    request: UpsertNodeRequest,
    token_payload: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_MANAGE)),
) -> Dict[str, Any]:
    """Create or update a security entity node in the tenant's Security Context Graph."""
    tenant_id = token_payload.organization_id or "system"
    try:
        node_type = GraphNodeType(request.node_type.upper())
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid node_type '{request.node_type}'. Valid types: {[t.value for t in GraphNodeType]}",
        )

    node = security_graph_service.upsert_node(
        node_id=request.node_id,
        node_type=node_type,
        label=request.label,
        tenant_id=tenant_id,
        properties=request.properties,
        is_crown_jewel=request.is_crown_jewel,
        exposure_level=request.exposure_level,
        actor_email=token_payload.email or "api_user",
    )
    return {"status": "upserted", "node": node.model_dump()}


@router.post(
    "/graph/edges",
    summary="Add a directed edge to the security graph",
    tags=["Security Graph"],
    status_code=status.HTTP_201_CREATED,
)
async def add_graph_edge(
    request: AddEdgeRequest,
    token_payload: TokenPayload = Depends(require_permission(PermissionCode.POLICIES_MANAGE)),
) -> Dict[str, Any]:
    """Add a directed relationship edge between two nodes in the tenant's Security Context Graph.

    Set is_predicted=true for predicted risk vectors (clearly distinguished from confirmed telemetry).
    """
    tenant_id = token_payload.organization_id or "system"
    try:
        rel = GraphEdgeType(request.relationship.upper())
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid relationship '{request.relationship}'. Valid types: {[t.value for t in GraphEdgeType]}",
        )

    edge = security_graph_service.add_edge(
        source_id=request.source_id,
        target_id=request.target_id,
        relationship=rel,
        tenant_id=tenant_id,
        weight=request.weight,
        is_predicted=request.is_predicted,
        actor_email=token_payload.email or "api_user",
    )
    return {
        "status": "created",
        "edge": edge.model_dump(),
        "is_predicted_note": "This edge is a predicted risk vector — not confirmed telemetry." if edge.is_predicted else "This edge is based on confirmed telemetry.",
    }


@router.get(
    "/graph/attack-paths/{node_id}",
    summary="Get calculated attack paths from a source node to crown jewels",
    tags=["Security Graph"],
)
async def get_attack_paths(
    node_id: str,
    max_hops: int = Query(default=6, ge=1, le=10),
    include_predicted: bool = Query(default=True),
    token_payload: TokenPayload = Depends(require_permission(PermissionCode.ALERTS_READ)),
) -> Dict[str, Any]:
    """Discover attack paths from a source node to crown jewel assets in the tenant graph.

    Paths containing predicted edges are clearly marked is_fully_confirmed=False.
    Predictions are advisory only and require analyst validation.
    """
    tenant_id = token_payload.organization_id or "system"
    paths = security_graph_service.find_attack_paths(
        source_node_id=node_id,
        tenant_id=tenant_id,
        max_hops=max_hops,
        include_predicted=include_predicted,
    )
    return {
        "tenant_id": tenant_id,
        "source_node_id": node_id,
        "attack_paths_found": len(paths),
        "disclaimer": "Paths marked is_fully_confirmed=false contain predicted risk vectors and are advisory only.",
        "attack_paths": [p.model_dump() for p in paths],
    }


@router.get(
    "/graph/choke-points",
    summary="Identify strategic defensive choke points in the security graph",
    tags=["Security Graph"],
)
async def get_choke_points(
    token_payload: TokenPayload = Depends(require_permission(PermissionCode.ALERTS_READ)),
) -> Dict[str, Any]:
    """Identify nodes whose isolation would disrupt the most attack paths to crown jewels."""
    tenant_id = token_payload.organization_id or "system"
    choke_points = security_graph_service.identify_choke_points(tenant_id=tenant_id)
    return {
        "tenant_id": tenant_id,
        "choke_points_identified": len(choke_points),
        "disclaimer": "Choke point recommendations are advisory — no automated isolation will be performed.",
        "choke_points": [cp.model_dump() for cp in choke_points],
    }


# ==============================================================================
# HITL Action Proposal Management
# ==============================================================================

@router.get(
    "/hitl/proposals",
    summary="List HITL action proposals",
    tags=["HITL Governance"],
)
async def list_hitl_proposals(
    pending_only: bool = Query(default=False, description="If true, return only PENDING_REVIEW proposals"),
    incident_id: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    token_payload: TokenPayload = Depends(require_permission(PermissionCode.ALERTS_TRIAGE)),
) -> Dict[str, Any]:
    """List HITL action proposals for the authenticated tenant."""
    tenant_id = token_payload.organization_id or "system"
    filter_status = HITLActionStatus.PENDING_REVIEW if pending_only else None
    proposals = hitl_service.get_proposals(
        tenant_id=tenant_id,
        status=filter_status,
        incident_id=incident_id,
        limit=limit,
        offset=offset,
    )
    return {
        "tenant_id": tenant_id,
        "total_returned": len(proposals),
        "automated_actions_permitted": hitl_service.automated_actions_permitted,
        "note": "Proposals are advisory only. Approval does not trigger automated actions.",
        "proposals": [p.model_dump() for p in proposals],
    }


@router.patch(
    "/hitl/proposals/{proposal_id}",
    summary="Approve or reject a HITL action proposal",
    tags=["HITL Governance"],
)
async def review_hitl_proposal(
    proposal_id: str,
    request: ReviewProposalRequest,
    token_payload: TokenPayload = Depends(require_permission(PermissionCode.REMEDIATION_AUTHORIZE)),
) -> Dict[str, Any]:
    """Record human review decision for a HITL action proposal.

    IMPORTANT: Approval is advisory only. No automated action is ever executed.
    The remediation:authorize permission is required to reflect that this is a consequential decision.
    """
    tenant_id = token_payload.organization_id or "system"
    reviewer_email = token_payload.email or "api_user"

    proposal = hitl_service.review_proposal(
        proposal_id=proposal_id,
        tenant_id=tenant_id,
        reviewer_email=reviewer_email,
        approved=request.approved,
        review_note=request.review_note,
    )
    if proposal is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"HITL proposal '{proposal_id}' not found for this tenant.",
        )

    return {
        "status": "reviewed",
        "proposal_id": proposal_id,
        "new_status": proposal.status.value,
        "reviewed_by": reviewer_email,
        "automated_actions_permitted": False,
        "note": "Advisory decision recorded. No automated action has been or will be executed.",
        "proposal": proposal.model_dump(),
    }


# ==============================================================================
# AI Specialist Agent Analysis
# ==============================================================================

@router.get(
    "/agent-analysis/incident/{incident_id}",
    summary="Run AI specialist analysis for a security incident",
    tags=["AI Analysis"],
)
async def analyze_incident_with_agent(
    incident_id: str,
    token_payload: TokenPayload = Depends(require_permission(PermissionCode.ALERTS_TRIAGE)),
) -> Dict[str, Any]:
    """Trigger the Phase 7 Incident Analysis Agent for a specified incident.

    Returns advisory analysis with hypotheses, root cause explanation, and recommended actions.
    No automated actions are performed. HITL proposal creation requires the /hitl/proposals endpoint.
    """
    tenant_id = token_payload.organization_id or "system"
    incident = siem_service.get_incident(incident_id=incident_id, tenant_id=tenant_id)
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found for this tenant.",
        )

    response = await _incident_agent.synthesize_incident(incident)
    return {
        "tenant_id": tenant_id,
        "incident_id": incident_id,
        "automated_actions_permitted": False,
        "analysis": response.model_dump(),
    }
