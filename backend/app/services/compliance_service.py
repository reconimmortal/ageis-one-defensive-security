"""AEGIS ONE — DOM-M Compliance, Audit & Continuous Governance Service.

Evaluates organizational compliance posture against standard frameworks.
Operates on locally provided policy/control metadata. Does not access
external compliance databases or modify organizational policies.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.db.models.compliance_orm import (
    ComplianceAssessmentORM,
    ComplianceControlORM,
)
from backend.app.db.session import set_rls_tenant
from backend.app.services.app_security_service import redact_secrets
from backend.app.services.data_security_service import _normalize_severity


class ComplianceFramework(str, Enum):
    NIST_CSF = "nist_csf"
    ISO_27001 = "iso_27001"
    SOC2 = "soc2"
    PCI_DSS = "pci_dss"
    HIPAA = "hipaa"
    GDPR = "gdpr"
    CUSTOM = "custom"


class ControlStatus(str, Enum):
    IMPLEMENTED = "implemented"
    PARTIALLY_IMPLEMENTED = "partially_implemented"
    NOT_IMPLEMENTED = "not_implemented"
    NOT_APPLICABLE = "not_applicable"


class ComplianceControl(BaseModel):
    """A compliance control evaluation."""

    control_id: str
    framework: ComplianceFramework
    title: str
    status: ControlStatus
    evidence: str
    gap_description: str = ""
    remediation: str = ""
    severity: Literal["critical", "high", "medium", "low", "info"] = "info"


class ComplianceReport(BaseModel):
    """Compliance posture report for a framework."""

    tenant_id: str
    framework: ComplianceFramework
    total_controls: int
    implemented: int
    partially_implemented: int
    not_implemented: int
    not_applicable: int
    compliance_percentage: float = Field(ge=0.0, le=100.0)
    controls: list[ComplianceControl]
    gaps: list[ComplianceControl]


# Minimal NIST CSF core functions and categories
_NIST_CSF_CONTROLS: list[dict[str, str]] = [
    {"id": "ID.AM-1", "title": "Asset Inventory", "category": "Identify"},
    {"id": "ID.RA-1", "title": "Risk Assessment", "category": "Identify"},
    {"id": "PR.AC-1", "title": "Identity & Access Control", "category": "Protect"},
    {"id": "PR.DS-1", "title": "Data Security at Rest", "category": "Protect"},
    {"id": "PR.DS-2", "title": "Data Security in Transit", "category": "Protect"},
    {"id": "PR.IP-1", "title": "Security Configuration Baseline", "category": "Protect"},
    {"id": "PR.AT-1", "title": "Security Awareness Training", "category": "Protect"},
    {"id": "DE.CM-1", "title": "Network Monitoring", "category": "Detect"},
    {"id": "DE.CM-4", "title": "Malicious Code Detection", "category": "Detect"},
    {"id": "DE.AE-1", "title": "Anomaly & Event Detection Baseline", "category": "Detect"},
    {"id": "RS.RP-1", "title": "Incident Response Plan", "category": "Respond"},
    {"id": "RS.CO-1", "title": "Incident Communication", "category": "Respond"},
    {"id": "RC.RP-1", "title": "Recovery Plan", "category": "Recover"},
    {"id": "RC.CO-1", "title": "Recovery Communication", "category": "Recover"},
]


def evaluate_compliance(
    implemented_controls: dict[str, str],
    tenant_id: str,
    framework: ComplianceFramework = ComplianceFramework.NIST_CSF,
) -> ComplianceReport:
    """Evaluate compliance posture against a framework.

    Args:
        implemented_controls: Mapping of control_id -> evidence description.
            If a control is present with evidence, it's 'implemented'.
            If present with empty string, it's 'partially_implemented'.
            If absent, it's 'not_implemented'.
        tenant_id: Tenant identifier.
        framework: Compliance framework to evaluate against.
    """
    if framework != ComplianceFramework.NIST_CSF:
        # Only NIST CSF has built-in control definitions for now
        return ComplianceReport(
            tenant_id=tenant_id,
            framework=framework,
            total_controls=0,
            implemented=0,
            partially_implemented=0,
            not_implemented=0,
            not_applicable=0,
            compliance_percentage=0.0,
            controls=[],
            gaps=[],
        )

    controls: list[ComplianceControl] = []
    gaps: list[ComplianceControl] = []
    impl_count = 0
    partial_count = 0
    not_impl_count = 0

    for ctrl_def in _NIST_CSF_CONTROLS:
        ctrl_id = ctrl_def["id"]
        evidence = implemented_controls.get(ctrl_id)

        severity: Literal["critical", "high", "medium", "low", "info"]
        if evidence is None:
            status = ControlStatus.NOT_IMPLEMENTED
            not_impl_count += 1
            severity = "high"
            gap_desc = f"Control {ctrl_id} ({ctrl_def['title']}) is not implemented."
            remediation = f"Implement {ctrl_def['title']} controls per NIST CSF {ctrl_def['category']} function."
        elif evidence == "":
            status = ControlStatus.PARTIALLY_IMPLEMENTED
            partial_count += 1
            severity = "medium"
            gap_desc = f"Control {ctrl_id} ({ctrl_def['title']}) is partially implemented."
            remediation = f"Complete implementation of {ctrl_def['title']} and document evidence."
        else:
            status = ControlStatus.IMPLEMENTED
            impl_count += 1
            severity = "info"
            gap_desc = ""
            remediation = ""

        control = ComplianceControl(
            control_id=ctrl_id,
            framework=framework,
            title=ctrl_def["title"],
            status=status,
            evidence=evidence or "",
            gap_description=gap_desc,
            remediation=remediation,
            severity=severity,
        )
        controls.append(control)
        if status in (ControlStatus.NOT_IMPLEMENTED, ControlStatus.PARTIALLY_IMPLEMENTED):
            gaps.append(control)

    total = len(_NIST_CSF_CONTROLS)
    compliance_pct = (impl_count / total * 100) if total > 0 else 0.0

    return ComplianceReport(
        tenant_id=tenant_id,
        framework=framework,
        total_controls=total,
        implemented=impl_count,
        partially_implemented=partial_count,
        not_implemented=not_impl_count,
        not_applicable=0,
        compliance_percentage=round(compliance_pct, 1),
        controls=controls,
        gaps=gaps,
    )


Severity = Literal["critical", "high", "medium", "low", "info"]


class PersistedComplianceControl(BaseModel):
    """Persisted DOM-M compliance control mapping record."""

    finding_id: str
    tenant_id: str
    assessment_id: str
    control_id: str
    framework: ComplianceFramework
    title: str
    status: ControlStatus
    severity: Severity
    evidence: str
    gap_description: str
    remediation: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ComplianceAssessmentRequest(BaseModel):
    """Input payload for passive DOM-M control-mapping assessment."""

    framework: ComplianceFramework = ComplianceFramework.NIST_CSF
    implemented_controls: dict[str, str] = Field(default_factory=dict)


class ComplianceAssessmentReport(BaseModel):
    """Persisted DOM-M compliance control-mapping report (not legal attestation)."""

    assessment_id: str
    tenant_id: str
    assessed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    framework: ComplianceFramework
    total_controls: int
    implemented: int
    partially_implemented: int
    not_implemented: int
    compliance_percentage: float = Field(ge=0.0, le=100.0)
    controls: list[PersistedComplianceControl]


class ComplianceService:
    """Tenant-scoped, passive DOM-M Compliance & Governance service."""

    async def run_assessment_db(
        self,
        db: AsyncSession,
        *,
        tenant_id: str,
        request_data: ComplianceAssessmentRequest,
    ) -> ComplianceAssessmentReport:
        """Evaluate caller-supplied control evidence and persist redacted records."""
        await set_rls_tenant(db, tenant_id)
        if not tenant_id or not tenant_id.strip():
            raise ValueError("tenant_id is required")

        assessment_id = f"cmp-{uuid.uuid4().hex[:12]}"
        assessed_at = datetime.now(timezone.utc)
        report = evaluate_compliance(
            implemented_controls=request_data.implemented_controls,
            tenant_id=tenant_id,
            framework=request_data.framework,
        )

        db.add(
            ComplianceAssessmentORM(
                assessment_id=assessment_id,
                tenant_id=tenant_id,
                assessed_at=assessed_at,
                framework=report.framework.value,
                total_controls=report.total_controls,
                implemented=report.implemented,
                partially_implemented=report.partially_implemented,
                not_implemented=report.not_implemented,
                compliance_percentage=report.compliance_percentage,
            )
        )

        persisted_controls: list[PersistedComplianceControl] = []
        for c in report.controls:
            finding_id = f"domm-{uuid.uuid4().hex[:12]}"
            safe_evidence = redact_secrets(c.evidence)
            db.add(
                ComplianceControlORM(
                    finding_id=finding_id,
                    tenant_id=tenant_id,
                    assessment_id=assessment_id,
                    control_id=c.control_id,
                    framework=c.framework.value,
                    title=c.title,
                    status=c.status.value,
                    severity=c.severity,
                    evidence=safe_evidence,
                    gap_description=c.gap_description,
                    remediation=c.remediation,
                    created_at=assessed_at,
                )
            )
            persisted_controls.append(
                PersistedComplianceControl(
                    finding_id=finding_id,
                    tenant_id=tenant_id,
                    assessment_id=assessment_id,
                    control_id=c.control_id,
                    framework=c.framework,
                    title=c.title,
                    status=c.status,
                    severity=c.severity,
                    evidence=safe_evidence,
                    gap_description=c.gap_description,
                    remediation=c.remediation,
                    created_at=assessed_at,
                )
            )

        await db.flush()
        return ComplianceAssessmentReport(
            assessment_id=assessment_id,
            tenant_id=tenant_id,
            assessed_at=assessed_at,
            framework=report.framework,
            total_controls=report.total_controls,
            implemented=report.implemented,
            partially_implemented=report.partially_implemented,
            not_implemented=report.not_implemented,
            compliance_percentage=report.compliance_percentage,
            controls=persisted_controls,
        )

    async def list_controls_db(
        self,
        db: AsyncSession,
        tenant_id: str,
        *,
        severity: Severity | None = None,
    ) -> list[PersistedComplianceControl]:
        """List persisted DOM-M control evaluations for a specific tenant."""
        await set_rls_tenant(db, tenant_id)
        stmt = select(ComplianceControlORM).where(ComplianceControlORM.tenant_id == tenant_id)
        if severity is not None:
            stmt = stmt.where(ComplianceControlORM.severity == severity)
        rows = (await db.execute(stmt)).scalars().all()
        return [
            PersistedComplianceControl(
                finding_id=r.finding_id,
                tenant_id=r.tenant_id,
                assessment_id=r.assessment_id,
                control_id=r.control_id,
                framework=(
                    ComplianceFramework((r.framework or "").lower())
                    if (r.framework or "").lower() in {m.value for m in ComplianceFramework}
                    else ComplianceFramework.NIST_CSF
                ),
                title=r.title,
                status=(
                    ControlStatus((r.status or "").lower())
                    if (r.status or "").lower() in {m.value for m in ControlStatus}
                    else ControlStatus.PARTIALLY_IMPLEMENTED
                ),
                severity=_normalize_severity(r.severity),
                evidence=r.evidence,
                gap_description=r.gap_description,
                remediation=r.remediation,
                created_at=r.created_at,
            )
            for r in rows
        ]

    async def get_control_db(
        self,
        db: AsyncSession,
        tenant_id: str,
        finding_id: str,
    ) -> PersistedComplianceControl | None:
        """Retrieve a single persisted DOM-M control record if owned by tenant_id."""
        await set_rls_tenant(db, tenant_id)
        stmt = select(ComplianceControlORM).where(
            ComplianceControlORM.tenant_id == tenant_id,
            ComplianceControlORM.finding_id == finding_id,
        )
        r = (await db.execute(stmt)).scalar_one_or_none()
        if r is None:
            return None
        return PersistedComplianceControl(
            finding_id=r.finding_id,
            tenant_id=r.tenant_id,
            assessment_id=r.assessment_id,
            control_id=r.control_id,
            framework=ComplianceFramework(r.framework),
            title=r.title,
            status=ControlStatus(r.status),
            severity=_normalize_severity(r.severity),
            evidence=r.evidence,
            gap_description=r.gap_description,
            remediation=r.remediation,
            created_at=r.created_at,
        )


compliance_service = ComplianceService()
