"""AEGIS ONE — DOM-E Cloud & Infrastructure Security Service.

Defensive CSPM (Cloud Security Posture Management) analysis of locally
provided cloud configuration snapshots. Does not connect to live cloud
accounts, modify infrastructure, or make API calls to cloud providers.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.db.models.cloud_security_orm import (
    CloudSecurityAssessmentORM,
    CloudSecurityFindingORM,
)
from backend.app.db.session import set_rls_tenant
from backend.app.services.data_security_service import _normalize_severity


class CloudProvider(str, Enum):
    AWS = "aws"
    AZURE = "azure"
    GCP = "gcp"
    KUBERNETES = "kubernetes"
    GENERIC = "generic"


class CspmFinding(BaseModel):
    """CSPM finding for a cloud resource configuration."""

    rule_id: str
    resource_type: str
    resource_id: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    provider: CloudProvider
    finding: str
    evidence: str
    recommendation: str


class CspmReport(BaseModel):
    """CSPM analysis report."""

    tenant_id: str
    provider: CloudProvider
    resources_inspected: int
    findings_count: int
    findings_by_severity: dict[str, int]
    findings: list[CspmFinding]
    posture_score: int = Field(ge=0, le=100)


# CSPM rules applied to configuration snapshots
_CSPM_RULES: list[dict[str, Any]] = [
    {
        "rule_id": "CSPM-001",
        "description": "Public access enabled on storage resource",
        "check_field": "public_access",
        "bad_values": [True, "enabled", "public"],
        "severity": "critical",
        "recommendation": "Disable public access and enforce private endpoints.",
    },
    {
        "rule_id": "CSPM-002",
        "description": "Encryption at rest not enabled",
        "check_field": "encryption_enabled",
        "bad_values": [False, "disabled", None],
        "severity": "high",
        "recommendation": "Enable encryption at rest using platform-managed or customer-managed keys.",
    },
    {
        "rule_id": "CSPM-003",
        "description": "Logging or audit trail disabled",
        "check_field": "logging_enabled",
        "bad_values": [False, "disabled", None],
        "severity": "high",
        "recommendation": "Enable access logging and audit trails for compliance and forensics.",
    },
    {
        "rule_id": "CSPM-004",
        "description": "MFA not enforced for administrative access",
        "check_field": "mfa_enforced",
        "bad_values": [False, "disabled", None],
        "severity": "high",
        "recommendation": "Enforce MFA for all administrative and privileged access.",
    },
    {
        "rule_id": "CSPM-005",
        "description": "Network access not restricted (open CIDR 0.0.0.0/0)",
        "check_field": "allowed_cidrs",
        "bad_values": ["0.0.0.0/0", "::/0"],
        "severity": "medium",
        "recommendation": "Restrict network access to specific trusted CIDR ranges.",
    },
]


def analyze_cloud_posture(
    resources: list[dict[str, Any]],
    tenant_id: str,
    provider: CloudProvider = CloudProvider.GENERIC,
) -> CspmReport:
    """Analyze cloud resource configurations for security misconfigurations."""
    findings: list[CspmFinding] = []
    severity_counts: dict[str, int] = {}

    for resource in resources:
        resource_type = resource.get("resource_type", "unknown")
        resource_id = resource.get("resource_id", "unknown")

        for rule in _CSPM_RULES:
            field = rule["check_field"]
            value = resource.get(field)

            if field == "allowed_cidrs" and isinstance(value, list):
                for cidr in value:
                    if cidr in rule["bad_values"]:
                        findings.append(
                            CspmFinding(
                                rule_id=rule["rule_id"],
                                resource_type=resource_type,
                                resource_id=resource_id,
                                severity=rule["severity"],
                                provider=provider,
                                finding=rule["description"],
                                evidence=f"Field '{field}' contains open CIDR '{cidr}'.",
                                recommendation=rule["recommendation"],
                            )
                        )
                        sev = rule["severity"]
                        severity_counts[sev] = severity_counts.get(sev, 0) + 1
                        break
            elif value in rule["bad_values"]:
                findings.append(
                    CspmFinding(
                        rule_id=rule["rule_id"],
                        resource_type=resource_type,
                        resource_id=resource_id,
                        severity=rule["severity"],
                        provider=provider,
                        finding=rule["description"],
                        evidence=f"Field '{field}' has insecure value: {value!r}.",
                        recommendation=rule["recommendation"],
                    )
                )
                sev = rule["severity"]
                severity_counts[sev] = severity_counts.get(sev, 0) + 1

    penalty = (
        severity_counts.get("critical", 0) * 20
        + severity_counts.get("high", 0) * 12
        + severity_counts.get("medium", 0) * 5
        + severity_counts.get("low", 0) * 2
    )
    posture_score = max(0, 100 - penalty)

    return CspmReport(
        tenant_id=tenant_id,
        provider=provider,
        resources_inspected=len(resources),
        findings_count=len(findings),
        findings_by_severity=severity_counts,
        findings=findings,
        posture_score=posture_score,
    )


Severity = Literal["critical", "high", "medium", "low", "info"]


class PersistedCloudFinding(BaseModel):
    """Persisted DOM-E CSPM finding."""

    finding_id: str
    tenant_id: str
    assessment_id: str
    rule_id: str
    resource_type: str
    resource_id: str
    severity: Severity
    provider: CloudProvider
    finding: str
    evidence: str
    recommendation: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class CloudSecurityAssessmentRequest(BaseModel):
    """Input payload for passive DOM-E cloud configuration snapshot assessment."""

    provider: CloudProvider = CloudProvider.GENERIC
    resources: list[dict[str, Any]] = Field(default_factory=list)


class CloudSecurityAssessmentReport(BaseModel):
    """Persisted DOM-E CSPM assessment report."""

    assessment_id: str
    tenant_id: str
    assessed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    provider: CloudProvider
    resources_inspected: int
    findings_count: int
    posture_score: int = Field(ge=0, le=100)
    findings: list[PersistedCloudFinding]


class CloudSecurityService:
    """Tenant-scoped, passive DOM-E Cloud & Infrastructure Security service."""

    async def run_assessment_db(
        self,
        db: AsyncSession,
        *,
        tenant_id: str,
        request_data: CloudSecurityAssessmentRequest,
    ) -> CloudSecurityAssessmentReport:
        """Analyze caller-supplied cloud resource snapshots and persist findings."""
        await set_rls_tenant(db, tenant_id)
        if not tenant_id or not tenant_id.strip():
            raise ValueError("tenant_id is required")

        assessment_id = f"cspm-{uuid.uuid4().hex[:12]}"
        assessed_at = datetime.now(timezone.utc)
        report = analyze_cloud_posture(
            resources=request_data.resources,
            tenant_id=tenant_id,
            provider=request_data.provider,
        )

        db.add(
            CloudSecurityAssessmentORM(
                assessment_id=assessment_id,
                tenant_id=tenant_id,
                assessed_at=assessed_at,
                provider=report.provider.value,
                resources_inspected=report.resources_inspected,
                findings_count=report.findings_count,
                posture_score=report.posture_score,
            )
        )

        persisted_findings: list[PersistedCloudFinding] = []
        for cf in report.findings:
            finding_id = f"dome-{uuid.uuid4().hex[:12]}"
            db.add(
                CloudSecurityFindingORM(
                    finding_id=finding_id,
                    tenant_id=tenant_id,
                    assessment_id=assessment_id,
                    rule_id=cf.rule_id,
                    resource_type=cf.resource_type,
                    resource_id=cf.resource_id,
                    severity=cf.severity,
                    provider=cf.provider.value,
                    finding=cf.finding,
                    evidence=cf.evidence,
                    recommendation=cf.recommendation,
                    created_at=assessed_at,
                )
            )
            persisted_findings.append(
                PersistedCloudFinding(
                    finding_id=finding_id,
                    tenant_id=tenant_id,
                    assessment_id=assessment_id,
                    rule_id=cf.rule_id,
                    resource_type=cf.resource_type,
                    resource_id=cf.resource_id,
                    severity=cf.severity,
                    provider=cf.provider,
                    finding=cf.finding,
                    evidence=cf.evidence,
                    recommendation=cf.recommendation,
                    created_at=assessed_at,
                )
            )

        await db.flush()
        return CloudSecurityAssessmentReport(
            assessment_id=assessment_id,
            tenant_id=tenant_id,
            assessed_at=assessed_at,
            provider=report.provider,
            resources_inspected=report.resources_inspected,
            findings_count=report.findings_count,
            posture_score=report.posture_score,
            findings=persisted_findings,
        )

    async def list_findings_db(
        self,
        db: AsyncSession,
        tenant_id: str,
        *,
        severity: Severity | None = None,
    ) -> list[PersistedCloudFinding]:
        """List persisted DOM-E findings for a specific tenant."""
        await set_rls_tenant(db, tenant_id)
        stmt = select(CloudSecurityFindingORM).where(CloudSecurityFindingORM.tenant_id == tenant_id)
        if severity is not None:
            stmt = stmt.where(CloudSecurityFindingORM.severity == severity)
        rows = (await db.execute(stmt)).scalars().all()
        return [
            PersistedCloudFinding(
                finding_id=r.finding_id,
                tenant_id=r.tenant_id,
                assessment_id=r.assessment_id,
                rule_id=r.rule_id,
                resource_type=r.resource_type,
                resource_id=r.resource_id,
                severity=_normalize_severity(r.severity),
                provider=CloudProvider((r.provider or "").lower()),
                finding=r.finding,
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
    ) -> PersistedCloudFinding | None:
        """Retrieve a single persisted DOM-E finding if owned by tenant_id."""
        await set_rls_tenant(db, tenant_id)
        stmt = select(CloudSecurityFindingORM).where(
            CloudSecurityFindingORM.tenant_id == tenant_id,
            CloudSecurityFindingORM.finding_id == finding_id,
        )
        r = (await db.execute(stmt)).scalar_one_or_none()
        if r is None:
            return None
        return PersistedCloudFinding(
            finding_id=r.finding_id,
            tenant_id=r.tenant_id,
            assessment_id=r.assessment_id,
            rule_id=r.rule_id,
            resource_type=r.resource_type,
            resource_id=r.resource_id,
            severity=_normalize_severity(r.severity),
            provider=CloudProvider(r.provider),
            finding=r.finding,
            evidence=r.evidence,
            recommendation=r.recommendation,
            created_at=r.created_at,
        )


cloud_security_service = CloudSecurityService()
