"""
AEGIS ONE — Phase 9 Action Registry
Maps closed AllowedActionType enum to safe, tenant-isolated internal handlers.

Safety invariants:
- Only the 8 AllowedActionType values are registered
- Zero arbitrary command execution, zero EndpointService calls
- All handlers enforce tenant_id isolation and return structured dicts
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from typing import Any, Dict

from backend.app.models.graph import GraphNodeType
from backend.app.models.orchestration import AllowedActionType
from backend.app.models.siem import IncidentStatus
from backend.app.services.deception_service import deception_service
from backend.app.services.network_asset_service import network_asset_service
from backend.app.services.network_dashboard_service import network_dashboard_service
from backend.app.services.security_graph_service import security_graph_service
from backend.app.services.siem_service import siem_service

logger = logging.getLogger(__name__)


class BaseActionHandler(ABC):
    """Abstract base for all allowlisted orchestration action handlers."""

    action_type: AllowedActionType
    is_mutating: bool = False
    is_idempotent: bool = True
    max_timeout_seconds: int = 30

    def validate_parameters(self, parameters: Dict[str, Any]) -> bool:
        """Validate action parameters before dispatch."""
        return isinstance(parameters, dict)

    @abstractmethod
    async def execute(
        self,
        tenant_id: str,
        parameters: Dict[str, Any],
        actor_email: str,
    ) -> Dict[str, Any]:
        """Execute the action strictly within tenant_id boundary."""


class ReadSiemContextHandler(BaseActionHandler):
    action_type = AllowedActionType.READ_SIEM_CONTEXT
    is_mutating = False
    is_idempotent = True

    async def execute(self, tenant_id: str, parameters: Dict[str, Any], actor_email: str) -> Dict[str, Any]:
        incident_id = parameters.get("incident_id")
        if incident_id:
            inc = siem_service.get_incident(incident_id, tenant_id=tenant_id)
            return {
                "found": inc is not None,
                "incident_id": incident_id,
                "status": inc.status.value if inc else None,
            }
        total, alerts = siem_service.get_alerts(tenant_id=tenant_id, limit=10)
        return {"total_alerts": total, "sampled": len(alerts)}


class ReadGraphAttackPathsHandler(BaseActionHandler):
    action_type = AllowedActionType.READ_GRAPH_ATTACK_PATHS
    is_mutating = False
    is_idempotent = True

    async def execute(self, tenant_id: str, parameters: Dict[str, Any], actor_email: str) -> Dict[str, Any]:
        source_node_id = parameters.get("source_node_id")
        if source_node_id:
            paths = security_graph_service.find_attack_paths(source_node_id, tenant_id=tenant_id)
            return {"source_node_id": source_node_id, "attack_paths_count": len(paths)}
        graph = security_graph_service.get_graph_for_tenant(tenant_id=tenant_id)
        return {
            "node_count": len(graph.get("nodes", [])),
            "edge_count": len(graph.get("edges", [])),
        }


class ReadNetworkInvestigationHandler(BaseActionHandler):
    action_type = AllowedActionType.READ_NETWORK_INVESTIGATION
    is_mutating = False
    is_idempotent = True

    async def execute(self, tenant_id: str, parameters: Dict[str, Any], actor_email: str) -> Dict[str, Any]:
        asset_id = parameters.get("asset_id")
        if asset_id:
            inv = network_dashboard_service.get_investigation(tenant_id=tenant_id, asset_id=asset_id)
            return {"found": inv is not None, "asset_id": asset_id}
        authentic_alerts = network_dashboard_service.get_authentic_alerts(tenant_id=tenant_id)
        return {"authentic_network_alerts": len(authentic_alerts)}


class SiemAnnotateIncidentHandler(BaseActionHandler):
    action_type = AllowedActionType.SIEM_ANNOTATE_INCIDENT
    is_mutating = True
    is_idempotent = True

    async def execute(self, tenant_id: str, parameters: Dict[str, Any], actor_email: str) -> Dict[str, Any]:
        incident_id = parameters.get("incident_id")
        note = str(parameters.get("annotation", "Orchestrated advisory triage note"))[:500]
        if not incident_id:
            return {"annotated": False, "reason": "No incident_id provided; advisory recorded in audit only"}
        inc = siem_service.update_incident_status(
            incident_id=incident_id,
            new_status=IncidentStatus.TRIAGED,
            actor_email=actor_email,
            tenant_id=tenant_id,
            note=note,
        )
        return {"annotated": inc is not None, "incident_id": incident_id, "status": "TRIAGED" if inc else "NOT_FOUND"}


class GraphAddAnnotationHandler(BaseActionHandler):
    action_type = AllowedActionType.GRAPH_ADD_ANNOTATION
    is_mutating = True
    is_idempotent = True

    async def execute(self, tenant_id: str, parameters: Dict[str, Any], actor_email: str) -> Dict[str, Any]:
        node_id = parameters.get("node_id", f"advisory-{tenant_id[:8]}")
        label = str(parameters.get("label", "ORCHESTRATION_ADVISORY"))[:128]
        note = str(parameters.get("note", ""))[:500]
        node = security_graph_service.upsert_node(
            node_id=node_id,
            node_type=GraphNodeType.ASSET,
            label=label,
            tenant_id=tenant_id,
            properties={"advisory_note": note, "annotated_by": actor_email},
            actor_email=actor_email,
        )
        return {"annotated": True, "node_id": node.node_id, "label": node.label}


class NetworkFlagAssetAdvisoryHandler(BaseActionHandler):
    action_type = AllowedActionType.NETWORK_FLAG_ASSET_ADVISORY
    is_mutating = True
    is_idempotent = True

    async def execute(self, tenant_id: str, parameters: Dict[str, Any], actor_email: str) -> Dict[str, Any]:
        asset_id = parameters.get("asset_id")
        reason = str(parameters.get("reason", "Orchestrated advisory flag"))[:500]
        if not asset_id:
            return {"flagged": False, "reason": "No asset_id provided"}
        ok, msg, _ = network_asset_service.flag_unauthorized_asset(
            tenant_id=tenant_id,
            asset_id=asset_id,
            actor_email=actor_email,
            reason=reason,
        )
        return {"flagged": ok, "asset_id": asset_id, "message": msg}


class DeceptionRevokeHoneytokenHandler(BaseActionHandler):
    action_type = AllowedActionType.DECEPTION_REVOKE_HONEYTOKEN
    is_mutating = True
    is_idempotent = True

    async def execute(self, tenant_id: str, parameters: Dict[str, Any], actor_email: str) -> Dict[str, Any]:
        honeytoken_id = parameters.get("honeytoken_id")
        if not honeytoken_id:
            return {"revoked": False, "reason": "No honeytoken_id provided"}
        ok, msg, _ = deception_service.revoke_honeytoken(
            tenant_id=tenant_id,
            honeytoken_id=honeytoken_id,
            actor_email=actor_email,
        )
        return {"revoked": ok, "honeytoken_id": honeytoken_id, "message": msg}


class CreateItsmAdvisoryTicketHandler(BaseActionHandler):
    action_type = AllowedActionType.CREATE_ITSM_ADVISORY_TICKET
    is_mutating = True
    is_idempotent = True

    def validate_parameters(self, parameters: Dict[str, Any]) -> bool:
        if not isinstance(parameters, dict):
            return False
        title = parameters.get("title") or parameters.get("summary")
        if title is not None and (not isinstance(title, str) or len(title.strip()) == 0):
            return False
        return True

    async def execute(self, tenant_id: str, parameters: Dict[str, Any], actor_email: str) -> Dict[str, Any]:
        # Delegates to stub/mock ticketing connector; external ITSM requires configured credentials.
        from backend.app.connectors.adapters.mock_connectors import MockTicketingConnector

        connector = MockTicketingConnector()
        res = await connector.execute_step(
            action_type=self.action_type.value,
            parameters=parameters,
            idempotency_key=parameters.get("idempotency_key", ""),
        )
        output = dict(res.output or {})
        output["is_stub"] = True
        output["connector_mode"] = "LOCAL_STUB_NO_EXTERNAL_ITSM"
        return output


class ActionRegistry:
    """Closed registry mapping AllowedActionType -> BaseActionHandler."""

    def __init__(self) -> None:
        handlers = [
            ReadSiemContextHandler(),
            ReadGraphAttackPathsHandler(),
            ReadNetworkInvestigationHandler(),
            SiemAnnotateIncidentHandler(),
            GraphAddAnnotationHandler(),
            NetworkFlagAssetAdvisoryHandler(),
            DeceptionRevokeHoneytokenHandler(),
            CreateItsmAdvisoryTicketHandler(),
        ]
        self._handlers: Dict[AllowedActionType, BaseActionHandler] = {h.action_type: h for h in handlers}

    def get_handler(self, action_type: AllowedActionType) -> BaseActionHandler:
        handler = self._handlers.get(action_type)
        if handler is None:
            raise ValueError(f"Action type '{action_type}' is not in the allowlist")
        return handler

    def as_dict(self) -> Dict[AllowedActionType, BaseActionHandler]:
        return dict(self._handlers)


action_registry = ActionRegistry()
