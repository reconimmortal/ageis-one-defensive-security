"""
AEGIS ONE — Phase 9 Tenant Orchestration Policy Service
Manages per-tenant orchestration settings, emergency halt, and action allowlist.

Safety invariants:
- orchestration_enabled defaults to False (opt-in only)
- dry_run_only defaults to True (live execution requires explicit policy update)
- require_human_approval defaults to True and cannot be disabled without explicit override
- emergency_halt is a one-way latch: once set, only an explicit clear resets it
"""
from __future__ import annotations

import json
import logging
from datetime import datetime
from typing import List, Optional

from sqlalchemy import select

from backend.app.db.session import AsyncSessionLocal
from backend.app.db.models.orchestration_orm import OrchTenantPolicy
from backend.app.models.orchestration import (
    AllowedActionType,
    TenantOrchestrationPolicy,
)

logger = logging.getLogger(__name__)


class TenantPolicyService:
    """Service for reading and updating per-tenant orchestration policies."""

    async def get_policy(self, tenant_id: str) -> TenantOrchestrationPolicy:
        """Return the current policy for the tenant, or a safe default if not configured."""
        async with AsyncSessionLocal() as session:
            result = await session.execute(
                select(OrchTenantPolicy).where(OrchTenantPolicy.tenant_id == tenant_id)
            )
            row = result.scalar_one_or_none()

        if row is None:
            # Safe defaults: everything disabled
            return TenantOrchestrationPolicy(
                tenant_id=tenant_id,
                orchestration_enabled=False,
                dry_run_only=True,
                require_human_approval=True,
                require_sod=True,
                allowed_action_types=[],
            )

        allowed = []
        try:
            raw = json.loads(row.allowed_action_types or "[]")
            for item in raw:
                try:
                    allowed.append(AllowedActionType(item))
                except ValueError:
                    pass
        except (json.JSONDecodeError, TypeError):
            allowed = []

        return TenantOrchestrationPolicy(
            tenant_id=row.tenant_id,
            orchestration_enabled=bool(row.orchestration_enabled),
            dry_run_only=bool(row.dry_run_only),
            require_human_approval=bool(row.require_human_approval),
            require_sod=bool(row.require_sod),
            approval_ttl_seconds=row.approval_ttl_seconds,
            max_concurrent_runs=row.max_concurrent_runs,
            allowed_action_types=allowed,
            emergency_halt=bool(row.emergency_halt),
            emergency_halt_at=row.emergency_halt_at,
            emergency_halt_by=row.emergency_halt_by,
            updated_at=row.updated_at,
            updated_by=row.updated_by,
        )

    async def update_policy(
        self,
        tenant_id: str,
        updates: TenantOrchestrationPolicy,
        actor_email: str,
    ) -> TenantOrchestrationPolicy:
        """Persist policy updates for a tenant. Validates action types against allowlist."""
        # Validate that only known AllowedActionType values are set
        for action_type in updates.allowed_action_types:
            if action_type not in AllowedActionType.__members__.values():
                raise ValueError(f"Unknown action type in policy: {action_type}")

        allowed_json = json.dumps([a.value for a in updates.allowed_action_types])

        async with AsyncSessionLocal() as session:
            async with session.begin():
                result = await session.execute(
                    select(OrchTenantPolicy).where(OrchTenantPolicy.tenant_id == tenant_id)
                )
                row = result.scalar_one_or_none()

                now = datetime.utcnow()
                if row is None:
                    row = OrchTenantPolicy(
                        tenant_id=tenant_id,
                        orchestration_enabled=updates.orchestration_enabled,
                        dry_run_only=updates.dry_run_only,
                        require_human_approval=updates.require_human_approval,
                        require_sod=updates.require_sod,
                        approval_ttl_seconds=updates.approval_ttl_seconds,
                        max_concurrent_runs=updates.max_concurrent_runs,
                        allowed_action_types=allowed_json,
                        emergency_halt=False,
                        updated_at=now,
                        updated_by=actor_email,
                    )
                    session.add(row)
                else:
                    row.orchestration_enabled = updates.orchestration_enabled
                    row.dry_run_only = updates.dry_run_only
                    row.require_human_approval = updates.require_human_approval
                    row.require_sod = updates.require_sod
                    row.approval_ttl_seconds = updates.approval_ttl_seconds
                    row.max_concurrent_runs = updates.max_concurrent_runs
                    row.allowed_action_types = allowed_json
                    row.updated_at = now
                    row.updated_by = actor_email

        logger.info(
            "orchestration_policy_updated",
            extra={"tenant_id": tenant_id, "actor": actor_email},
        )
        return await self.get_policy(tenant_id)

    async def emergency_halt(self, tenant_id: str, actor_email: str) -> TenantOrchestrationPolicy:
        """Activate emergency halt for the tenant — immediately stops all orchestration."""
        async with AsyncSessionLocal() as session:
            async with session.begin():
                result = await session.execute(
                    select(OrchTenantPolicy).where(OrchTenantPolicy.tenant_id == tenant_id)
                )
                row = result.scalar_one_or_none()
                now = datetime.utcnow()
                if row is None:
                    row = OrchTenantPolicy(
                        tenant_id=tenant_id,
                        orchestration_enabled=False,
                        emergency_halt=True,
                        emergency_halt_at=now,
                        emergency_halt_by=actor_email,
                        updated_at=now,
                        updated_by=actor_email,
                    )
                    session.add(row)
                else:
                    row.emergency_halt = True
                    row.emergency_halt_at = now
                    row.emergency_halt_by = actor_email
                    row.orchestration_enabled = False
                    row.updated_at = now
                    row.updated_by = actor_email

        logger.warning(
            "orchestration_emergency_halt_activated",
            extra={"tenant_id": tenant_id, "actor": actor_email},
        )
        return await self.get_policy(tenant_id)

    async def clear_halt(self, tenant_id: str, actor_email: str) -> TenantOrchestrationPolicy:
        """Clear an emergency halt. Requires explicit operator action."""
        async with AsyncSessionLocal() as session:
            async with session.begin():
                result = await session.execute(
                    select(OrchTenantPolicy).where(OrchTenantPolicy.tenant_id == tenant_id)
                )
                row = result.scalar_one_or_none()
                if row is None:
                    raise ValueError(f"No policy found for tenant {tenant_id}")
                now = datetime.utcnow()
                row.emergency_halt = False
                row.emergency_halt_at = None
                row.emergency_halt_by = None
                row.updated_at = now
                row.updated_by = actor_email

        logger.warning(
            "orchestration_emergency_halt_cleared",
            extra={"tenant_id": tenant_id, "actor": actor_email},
        )
        return await self.get_policy(tenant_id)

    async def is_halt_active(self, tenant_id: str) -> bool:
        """Check if emergency halt is active for the tenant."""
        policy = await self.get_policy(tenant_id)
        return policy.emergency_halt

    async def check_action_allowed(self, tenant_id: str, action_type: AllowedActionType) -> bool:
        """Return True if the action type is in the tenant's configured allowlist."""
        policy = await self.get_policy(tenant_id)
        if policy.emergency_halt:
            return False
        if not policy.orchestration_enabled:
            return False
        return action_type in policy.allowed_action_types


orchestration_policy_service = TenantPolicyService()
