"""
AEGIS ONE — Phase 9 Approval Service
Human approval gate with cryptographic plan_digest binding.

Safety invariants:
- Approver != Requester (SoD enforced when policy.require_sod=True)
- Approval TTL enforced — expired approvals cannot be consumed
- Single-use: APPROVED → CONSUMED is atomic; consumed approvals cannot be reused
- Tampered plan_digest aborts consumption
- Self-approval returns 403
"""

from __future__ import annotations

import hmac
import logging
from datetime import datetime, timedelta
from typing import List, Optional
from uuid import uuid4

from sqlalchemy import or_, select, update

from backend.app.core.rbac import check_separation_of_duties
from backend.app.db.models.orchestration_orm import OrchApproval
from backend.app.db.session import AsyncSessionLocal
from backend.app.models.orchestration import ApprovalRecord, ApprovalStatus

logger = logging.getLogger(__name__)


class ApprovalService:
    """Human approval gate for orchestration execution runs."""

    async def request_approval(
        self,
        run_id: str,
        plan_digest: str,
        target_scope_summary: str,
        evidence_digest: str,
        requested_by: str,
        tenant_id: str,
        ttl_seconds: int = 3600,
    ) -> ApprovalRecord:
        """Create a new approval request."""
        approval_id = str(uuid4())
        now = datetime.utcnow()
        expires_at = now + timedelta(seconds=ttl_seconds)

        async with AsyncSessionLocal() as session:
            async with session.begin():
                row = OrchApproval(
                    approval_id=approval_id,
                    tenant_id=tenant_id,
                    run_id=run_id,
                    plan_digest=plan_digest,
                    evidence_digest=evidence_digest,
                    target_scope_summary=target_scope_summary,
                    requested_by=requested_by,
                    requested_at=now,
                    status=ApprovalStatus.PENDING.value,
                    expires_at=expires_at,
                )
                session.add(row)

        logger.info("approval_requested", extra={"approval_id": approval_id, "run_id": run_id, "tenant": tenant_id})
        return self._row_to_record(row)

    async def decide_approval(
        self,
        approval_id: str,
        approver_email: str,
        approver_id: str,
        decision: str,  # "approve" or "reject"
        reason: str,
        tenant_id: str,
        require_sod: bool = True,
    ) -> ApprovalRecord:
        """
        Approve or reject a pending approval request.
        Enforces SoD: approver cannot be the requester.
        """
        if decision not in ("approve", "reject"):
            raise ValueError("Decision must be 'approve' or 'reject'")

        async with AsyncSessionLocal() as session:
            async with session.begin():
                result = await session.execute(
                    select(OrchApproval).where(
                        OrchApproval.approval_id == approval_id,
                        OrchApproval.tenant_id == tenant_id,
                    )
                )
                row = result.scalar_one_or_none()
                if row is None:
                    raise ValueError(f"Approval {approval_id} not found for tenant {tenant_id}")

                if row.status != ApprovalStatus.PENDING.value:
                    raise ValueError(f"Approval {approval_id} is not in PENDING state (current: {row.status})")

                # TTL check
                if row.expires_at and datetime.utcnow() > row.expires_at:
                    row.status = ApprovalStatus.EXPIRED.value
                    raise ValueError(f"Approval {approval_id} has expired")

                # SoD check
                if not check_separation_of_duties(row.requested_by, approver_email, require_sod):
                    raise PermissionError(
                        f"Separation of duties violation: approver cannot be the same as requester ({row.requested_by})"
                    )

                now = datetime.utcnow()
                row.approver_email = approver_email
                row.approver_id = approver_id
                row.decided_at = now
                row.decision_reason = reason
                row.status = ApprovalStatus.APPROVED.value if decision == "approve" else ApprovalStatus.REJECTED.value

        logger.info(
            "approval_decision",
            extra={"approval_id": approval_id, "decision": decision, "approver": approver_email, "tenant": tenant_id},
        )
        return await self.get_approval(approval_id, tenant_id)

    async def cancel_approval(self, approval_id: str, requester_email: str, tenant_id: str) -> ApprovalRecord:
        """Cancel a PENDING approval (by the requester)."""
        async with AsyncSessionLocal() as session:
            async with session.begin():
                result = await session.execute(
                    select(OrchApproval).where(
                        OrchApproval.approval_id == approval_id,
                        OrchApproval.tenant_id == tenant_id,
                    )
                )
                row = result.scalar_one_or_none()
                if row is None:
                    raise ValueError(f"Approval {approval_id} not found")
                if row.status != ApprovalStatus.PENDING.value:
                    raise ValueError(f"Only PENDING approvals can be cancelled (current: {row.status})")
                row.status = ApprovalStatus.CANCELLED.value
                row.decided_at = datetime.utcnow()
                row.decision_reason = f"Cancelled by {requester_email}"

        return await self.get_approval(approval_id, tenant_id)

    async def revoke_approval(self, approval_id: str, actor_email: str, tenant_id: str) -> ApprovalRecord:
        """Revoke an APPROVED approval before it is consumed (e.g., by a Security Admin)."""
        async with AsyncSessionLocal() as session:
            async with session.begin():
                result = await session.execute(
                    select(OrchApproval).where(
                        OrchApproval.approval_id == approval_id,
                        OrchApproval.tenant_id == tenant_id,
                    )
                )
                row = result.scalar_one_or_none()
                if row is None:
                    raise ValueError(f"Approval {approval_id} not found")
                if row.status != ApprovalStatus.APPROVED.value:
                    raise ValueError(f"Only APPROVED approvals can be revoked (current: {row.status})")
                now = datetime.utcnow()
                row.status = ApprovalStatus.REVOKED.value
                row.revoked_at = now
                row.revoked_by = actor_email

        logger.warning(
            "approval_revoked", extra={"approval_id": approval_id, "actor": actor_email, "tenant": tenant_id}
        )
        return await self.get_approval(approval_id, tenant_id)

    async def consume_approval_for_execution(
        self,
        approval_id: str,
        current_plan_digest: str,
        tenant_id: str,
        expected_run_id: Optional[str] = None,
    ) -> ApprovalRecord:
        """
        Atomically consume an APPROVED approval for execution.
        Verifies:
        1. Status is APPROVED
        2. expected_run_id (if provided) matches row.run_id
        3. TTL not expired
        4. plan_digest matches the approved digest (tamper detection)
        5. Conditional atomic UPDATE sets status to CONSUMED (single-use, rowcount == 1)
        """
        now = datetime.utcnow()
        async with AsyncSessionLocal() as session:
            async with session.begin():
                result = await session.execute(
                    select(OrchApproval).where(
                        OrchApproval.approval_id == approval_id,
                        OrchApproval.tenant_id == tenant_id,
                    )
                )
                row = result.scalar_one_or_none()
                if row is None:
                    raise ValueError(f"Approval {approval_id} not found")

                if expected_run_id is not None and row.run_id != expected_run_id:
                    raise ValueError(
                        f"APPROVAL_RUN_MISMATCH: approval {approval_id} is bound to run {row.run_id}, not {expected_run_id}"
                    )

                if row.status != ApprovalStatus.APPROVED.value:
                    raise ValueError(f"Approval {approval_id} is not APPROVED (current: {row.status})")

                # TTL check
                if row.expires_at and now > row.expires_at:
                    row.status = ApprovalStatus.EXPIRED.value
                    raise ValueError(f"Approval {approval_id} has expired")

                # Plan digest verification (constant-time comparison)
                if not hmac.compare_digest(row.plan_digest, current_plan_digest):
                    raise ValueError(
                        f"APPROVAL_DIGEST_MISMATCH: plan_digest does not match approved digest for {approval_id}"
                    )

                # Conditional atomic UPDATE — safe against concurrent PostgreSQL READ COMMITTED transactions
                conditions = [
                    OrchApproval.approval_id == approval_id,
                    OrchApproval.tenant_id == tenant_id,
                    OrchApproval.status == ApprovalStatus.APPROVED.value,
                    OrchApproval.plan_digest == current_plan_digest,
                    or_(OrchApproval.expires_at.is_(None), OrchApproval.expires_at > now),
                ]
                if expected_run_id is not None:
                    conditions.append(OrchApproval.run_id == expected_run_id)

                upd = await session.execute(
                    update(OrchApproval)
                    .where(*conditions)
                    .values(status=ApprovalStatus.CONSUMED.value, consumed_at=now)
                )
                if upd.rowcount != 1:
                    raise ValueError(
                        f"Approval {approval_id} could not be atomically consumed (concurrently consumed or invalidated)"
                    )

        logger.info("approval_consumed", extra={"approval_id": approval_id, "tenant": tenant_id})
        return await self.get_approval(approval_id, tenant_id)

    async def expire_stale_approvals(self, tenant_id: str) -> int:
        """Mark all expired PENDING approvals as EXPIRED. Returns count expired."""
        async with AsyncSessionLocal() as session:
            async with session.begin():
                result = await session.execute(
                    select(OrchApproval).where(
                        OrchApproval.tenant_id == tenant_id,
                        OrchApproval.status == ApprovalStatus.PENDING.value,
                    )
                )
                rows = result.scalars().all()
                now = datetime.utcnow()
                expired_count = 0
                for row in rows:
                    if row.expires_at and now > row.expires_at:
                        row.status = ApprovalStatus.EXPIRED.value
                        expired_count += 1
        return expired_count

    async def get_approval(self, approval_id: str, tenant_id: str) -> ApprovalRecord:
        """Get a specific approval by ID — tenant-isolated."""
        async with AsyncSessionLocal() as session:
            result = await session.execute(
                select(OrchApproval).where(
                    OrchApproval.approval_id == approval_id,
                    OrchApproval.tenant_id == tenant_id,
                )
            )
            row = result.scalar_one_or_none()
            if row is None:
                raise ValueError(f"Approval {approval_id} not found for tenant {tenant_id}")
            return self._row_to_record(row)

    async def list_approvals(self, tenant_id: str, status: Optional[str] = None) -> List[ApprovalRecord]:
        """List approvals for a tenant, optionally filtered by status."""
        async with AsyncSessionLocal() as session:
            query = select(OrchApproval).where(OrchApproval.tenant_id == tenant_id)
            if status:
                query = query.where(OrchApproval.status == status)
            query = query.order_by(OrchApproval.requested_at.desc())
            result = await session.execute(query)
            rows = result.scalars().all()
        return [self._row_to_record(r) for r in rows]

    def _row_to_record(self, row: OrchApproval) -> ApprovalRecord:
        return ApprovalRecord(
            approval_id=row.approval_id,
            tenant_id=row.tenant_id,
            run_id=row.run_id,
            plan_digest=row.plan_digest,
            evidence_digest=row.evidence_digest or "",
            target_scope_summary=row.target_scope_summary,
            requested_by=row.requested_by,
            requested_at=row.requested_at,
            approver_email=row.approver_email,
            approver_id=row.approver_id,
            decided_at=row.decided_at,
            decision_reason=row.decision_reason,
            status=ApprovalStatus(row.status),
            expires_at=row.expires_at,
            consumed_at=row.consumed_at,
            revoked_at=row.revoked_at,
            revoked_by=row.revoked_by,
        )


approval_service = ApprovalService()
