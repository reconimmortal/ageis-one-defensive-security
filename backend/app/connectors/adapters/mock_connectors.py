"""
AEGIS ONE — Phase 9 Mock & Stub Connectors
Safe local stub adapters — zero external network calls.
"""

from __future__ import annotations

from typing import Any, Dict
from uuid import uuid4

from backend.app.connectors.base import (
    BaseConnector,
    ConnectorCapabilities,
    ConnectorDryRunResult,
    ConnectorExecutionResult,
    ConnectorHealthStatus,
    TargetValidationResult,
)


class StubDryRunConnector(BaseConnector):
    """Always returns simulated dry-run results with zero side effects."""

    capabilities = ConnectorCapabilities(
        supports_dry_run=True,
        supports_idempotency=True,
        is_stub=True,
        supported_actions=["*"],
    )

    async def validate_target(self, target: Dict[str, Any]) -> TargetValidationResult:
        return TargetValidationResult(valid=True, reason="Stub validation passed")

    async def dry_run_step(self, action_type: str, parameters: Dict[str, Any]) -> ConnectorDryRunResult:
        return ConnectorDryRunResult(
            is_simulated=True,
            preview_summary=f"[STUB DRY-RUN] Would execute '{action_type}' with {len(parameters)} parameter(s)",
            would_affect={"parameters": parameters},
        )

    async def execute_step(
        self,
        action_type: str,
        parameters: Dict[str, Any],
        idempotency_key: str = "",
    ) -> ConnectorExecutionResult:
        return ConnectorExecutionResult(
            success=True,
            is_stub=True,
            output={
                "stub": True,
                "action_type": action_type,
                "idempotency_key": idempotency_key,
                "note": "Executed via StubDryRunConnector (no external system modified)",
            },
        )

    async def health_check(self) -> ConnectorHealthStatus:
        return ConnectorHealthStatus(healthy=True, status="HEALTHY", detail="Stub connector ready")


class MockTicketingConnector(BaseConnector):
    """Simulates ITSM advisory ticket creation with synthetic ticket IDs and idempotency support."""

    capabilities = ConnectorCapabilities(
        supports_dry_run=True,
        supports_idempotency=True,
        is_stub=True,
        supported_actions=["CREATE_ITSM_ADVISORY_TICKET"],
    )

    _idempotency_cache: Dict[str, Dict[str, Any]] = {}

    async def validate_target(self, target: Dict[str, Any]) -> TargetValidationResult:
        return TargetValidationResult(valid=True, reason="Mock ITSM target valid")

    async def dry_run_step(self, action_type: str, parameters: Dict[str, Any]) -> ConnectorDryRunResult:
        return ConnectorDryRunResult(
            is_simulated=True,
            preview_summary=f"[MOCK ITSM DRY-RUN] Would create advisory ticket: {parameters.get('summary', 'Advisory')}",
            would_affect={"priority": parameters.get("priority", "MEDIUM")},
        )

    async def execute_step(
        self,
        action_type: str,
        parameters: Dict[str, Any],
        idempotency_key: str = "",
    ) -> ConnectorExecutionResult:
        if idempotency_key and idempotency_key in self._idempotency_cache:
            cached = self._idempotency_cache[idempotency_key]
            return ConnectorExecutionResult(success=True, is_stub=True, output={**cached, "deduplicated": True})

        ticket_id = f"AEGIS-ITSM-{uuid4().hex[:8].upper()}"
        output = {
            "ticket_id": ticket_id,
            "priority": str(parameters.get("priority", "MEDIUM")),
            "summary": str(parameters.get("summary", "Advisory ticket"))[:256],
            "status": "OPEN_ADVISORY",
            "is_stub": True,
            "idempotency_key": idempotency_key,
        }
        if idempotency_key:
            self._idempotency_cache[idempotency_key] = output
        return ConnectorExecutionResult(success=True, is_stub=True, output=output)

    async def health_check(self) -> ConnectorHealthStatus:
        return ConnectorHealthStatus(healthy=True, status="HEALTHY", detail="Mock ITSM connector operational")
