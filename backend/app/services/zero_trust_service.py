"""AEGIS ONE — DOM-K Zero Trust Architecture Engine Service.

Evaluates zero-trust posture based on locally provided identity,
device, and network context. Does not enforce access decisions
autonomously—returns policy evaluation results for human review.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.db.models.zero_trust_orm import (
    ZeroTrustEvaluationORM,
    ZeroTrustFindingORM,
)
from backend.app.db.session import set_rls_tenant
from backend.app.services.data_security_service import _normalize_severity


class TrustSignal(str, Enum):
    IDENTITY_VERIFIED = "identity_verified"
    MFA_COMPLETED = "mfa_completed"
    DEVICE_COMPLIANT = "device_compliant"
    NETWORK_TRUSTED = "network_trusted"
    SESSION_FRESH = "session_fresh"
    BEHAVIOR_NORMAL = "behavior_normal"
    GEOLOCATION_CONSISTENT = "geolocation_consistent"


class ZtaFinding(BaseModel):
    """Zero-trust posture evaluation finding."""

    signal: TrustSignal
    satisfied: bool
    weight: float = Field(ge=0.0, le=1.0)
    severity: Literal["critical", "high", "medium", "low", "info"]
    evidence: str
    recommendation: str


class ZtaPolicyResult(BaseModel):
    """Zero-trust policy evaluation result."""

    tenant_id: str
    subject_id: str
    trust_score: float = Field(ge=0.0, le=1.0)
    access_recommendation: Literal["allow", "step_up_auth", "deny", "review"]
    signals_evaluated: int
    signals_satisfied: int
    findings: list[ZtaFinding]


_SIGNAL_WEIGHTS: dict[TrustSignal, float] = {
    TrustSignal.IDENTITY_VERIFIED: 0.25,
    TrustSignal.MFA_COMPLETED: 0.20,
    TrustSignal.DEVICE_COMPLIANT: 0.15,
    TrustSignal.NETWORK_TRUSTED: 0.10,
    TrustSignal.SESSION_FRESH: 0.10,
    TrustSignal.BEHAVIOR_NORMAL: 0.10,
    TrustSignal.GEOLOCATION_CONSISTENT: 0.10,
}


def evaluate_zero_trust(
    context: dict[str, Any],
    tenant_id: str,
    subject_id: str,
) -> ZtaPolicyResult:
    """Evaluate zero-trust posture for a given context. Read-only."""
    findings: list[ZtaFinding] = []
    total_weight = 0.0
    satisfied_weight = 0.0
    satisfied_count = 0

    for signal, weight in _SIGNAL_WEIGHTS.items():
        key = signal.value
        is_satisfied = bool(context.get(key, False))
        total_weight += weight
        if is_satisfied:
            satisfied_weight += weight
            satisfied_count += 1

        severity: Literal["critical", "high", "medium", "low", "info"]
        if is_satisfied:
            severity = "info"
            evidence = f"Signal '{key}' is satisfied."
            recommendation = "No action needed."
        elif weight >= 0.20:
            severity = "critical"
            evidence = f"Critical trust signal '{key}' is NOT satisfied."
            recommendation = f"Require {key} before granting access."
        elif weight >= 0.10:
            severity = "high"
            evidence = f"Important trust signal '{key}' is NOT satisfied."
            recommendation = f"Consider step-up authentication for {key}."
        else:
            severity = "medium"
            evidence = f"Trust signal '{key}' is NOT satisfied."
            recommendation = f"Investigate {key} status."

        findings.append(
            ZtaFinding(
                signal=signal,
                satisfied=is_satisfied,
                weight=weight,
                severity=severity,
                evidence=evidence,
                recommendation=recommendation,
            )
        )

    trust_score = satisfied_weight / total_weight if total_weight > 0 else 0.0

    access_rec: Literal["allow", "step_up_auth", "deny", "review"]
    if trust_score >= 0.85:
        access_rec = "allow"
    elif trust_score >= 0.60:
        access_rec = "step_up_auth"
    elif trust_score >= 0.40:
        access_rec = "review"
    else:
        access_rec = "deny"

    return ZtaPolicyResult(
        tenant_id=tenant_id,
        subject_id=subject_id,
        trust_score=round(trust_score, 4),
        access_recommendation=access_rec,
        signals_evaluated=len(_SIGNAL_WEIGHTS),
        signals_satisfied=satisfied_count,
        findings=findings,
    )


Severity = Literal["critical", "high", "medium", "low", "info"]


class PersistedZtaFinding(BaseModel):
    """Persisted DOM-K zero-trust signal finding."""

    finding_id: str
    tenant_id: str
    evaluation_id: str
    signal: TrustSignal
    satisfied: bool
    weight: float = Field(ge=0.0, le=1.0)
    severity: Severity
    evidence: str
    recommendation: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ZeroTrustEvaluationRequest(BaseModel):
    """Input payload for advisory DOM-K zero-trust posture evaluation."""

    subject_id: str = Field(min_length=1, max_length=128)
    context: dict[str, Any] = Field(default_factory=dict)


class ZeroTrustEvaluationReport(BaseModel):
    """Persisted DOM-K advisory zero-trust evaluation report."""

    evaluation_id: str
    tenant_id: str
    subject_id: str
    evaluated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    trust_score: float = Field(ge=0.0, le=1.0)
    access_recommendation: Literal["allow", "step_up_auth", "deny", "review"]
    signals_evaluated: int
    signals_satisfied: int
    findings: list[PersistedZtaFinding]


class ZeroTrustService:
    """Tenant-scoped, advisory DOM-K Zero Trust Architecture service."""

    async def evaluate_db(
        self,
        db: AsyncSession,
        *,
        tenant_id: str,
        request_data: ZeroTrustEvaluationRequest,
    ) -> ZeroTrustEvaluationReport:
        """Evaluate zero-trust signals and persist advisory findings."""
        await set_rls_tenant(db, tenant_id)
        if not tenant_id or not tenant_id.strip():
            raise ValueError("tenant_id is required")

        evaluation_id = f"zta-{uuid.uuid4().hex[:12]}"
        evaluated_at = datetime.now(timezone.utc)
        result = evaluate_zero_trust(
            context=request_data.context,
            tenant_id=tenant_id,
            subject_id=request_data.subject_id,
        )

        db.add(
            ZeroTrustEvaluationORM(
                evaluation_id=evaluation_id,
                tenant_id=tenant_id,
                subject_id=result.subject_id,
                evaluated_at=evaluated_at,
                trust_score=result.trust_score,
                access_recommendation=result.access_recommendation,
                signals_evaluated=result.signals_evaluated,
                signals_satisfied=result.signals_satisfied,
            )
        )

        persisted_findings: list[PersistedZtaFinding] = []
        for zf in result.findings:
            finding_id = f"domk-{uuid.uuid4().hex[:12]}"
            db.add(
                ZeroTrustFindingORM(
                    finding_id=finding_id,
                    tenant_id=tenant_id,
                    evaluation_id=evaluation_id,
                    signal=zf.signal.value,
                    satisfied=zf.satisfied,
                    weight=zf.weight,
                    severity=zf.severity,
                    evidence=zf.evidence,
                    recommendation=zf.recommendation,
                    created_at=evaluated_at,
                )
            )
            persisted_findings.append(
                PersistedZtaFinding(
                    finding_id=finding_id,
                    tenant_id=tenant_id,
                    evaluation_id=evaluation_id,
                    signal=zf.signal,
                    satisfied=zf.satisfied,
                    weight=zf.weight,
                    severity=zf.severity,
                    evidence=zf.evidence,
                    recommendation=zf.recommendation,
                    created_at=evaluated_at,
                )
            )

        await db.flush()
        return ZeroTrustEvaluationReport(
            evaluation_id=evaluation_id,
            tenant_id=tenant_id,
            subject_id=result.subject_id,
            evaluated_at=evaluated_at,
            trust_score=result.trust_score,
            access_recommendation=result.access_recommendation,
            signals_evaluated=result.signals_evaluated,
            signals_satisfied=result.signals_satisfied,
            findings=persisted_findings,
        )

    async def list_findings_db(
        self,
        db: AsyncSession,
        tenant_id: str,
        *,
        severity: Severity | None = None,
    ) -> list[PersistedZtaFinding]:
        """List persisted DOM-K findings for a specific tenant."""
        await set_rls_tenant(db, tenant_id)
        stmt = select(ZeroTrustFindingORM).where(ZeroTrustFindingORM.tenant_id == tenant_id)
        if severity is not None:
            stmt = stmt.where(ZeroTrustFindingORM.severity == severity)
        rows = (await db.execute(stmt)).scalars().all()
        return [
            PersistedZtaFinding(
                finding_id=r.finding_id,
                tenant_id=r.tenant_id,
                evaluation_id=r.evaluation_id,
                signal=(
                    TrustSignal((r.signal or "").lower())
                    if (r.signal or "").lower() in {m.value for m in TrustSignal}
                    else TrustSignal.DEVICE_COMPLIANT
                ),
                satisfied=r.satisfied,
                weight=(float(r.weight) / 100.0 if float(r.weight) > 1.0 else float(r.weight)),
                severity=_normalize_severity(r.severity),
                evidence=r.evidence,
                recommendation=r.recommendation,
                created_at=r.created_at,
            )
            for r in rows
        ]

    async def get_finding_db(
        self,
        db: AsyncSession,
        tenant_id: str,
        finding_id: str,
    ) -> PersistedZtaFinding | None:
        """Retrieve a single persisted DOM-K finding if owned by tenant_id."""
        await set_rls_tenant(db, tenant_id)
        stmt = select(ZeroTrustFindingORM).where(
            ZeroTrustFindingORM.tenant_id == tenant_id,
            ZeroTrustFindingORM.finding_id == finding_id,
        )
        r = (await db.execute(stmt)).scalar_one_or_none()
        if r is None:
            return None
        return PersistedZtaFinding(
            finding_id=r.finding_id,
            tenant_id=r.tenant_id,
            evaluation_id=r.evaluation_id,
            signal=TrustSignal(r.signal),
            satisfied=r.satisfied,
            weight=r.weight,
            severity=_normalize_severity(r.severity),
            evidence=r.evidence,
            recommendation=r.recommendation,
            created_at=r.created_at,
        )


zero_trust_service = ZeroTrustService()
