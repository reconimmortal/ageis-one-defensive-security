"""AEGIS ONE — DOM-L Mobile Security Service.

Defensive analysis of mobile device posture and application metadata.
Does not access live mobile devices, install MDM agents, or modify
device configurations.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.db.models.mobile_security_orm import (
    MobileSecurityAssessmentORM,
    MobileSecurityFindingORM,
)
from backend.app.db.session import set_rls_tenant
from backend.app.services.app_security_service import redact_secrets
from backend.app.services.data_security_service import _normalize_severity


class MobilePlatform(str, Enum):
    ANDROID = "android"
    IOS = "ios"
    UNKNOWN = "unknown"


class MobileRiskCategory(str, Enum):
    ROOTED_JAILBROKEN = "rooted_jailbroken"
    OUTDATED_OS = "outdated_os"
    NO_ENCRYPTION = "no_encryption"
    SIDELOADED_APPS = "sideloaded_apps"
    NO_SCREEN_LOCK = "no_screen_lock"
    DEBUG_MODE = "debug_mode"
    UNKNOWN_SOURCES = "unknown_sources"


class MobileFinding(BaseModel):
    """Mobile device security finding."""

    category: MobileRiskCategory
    severity: Literal["critical", "high", "medium", "low", "info"]
    device_id: str
    evidence: str
    recommendation: str


class MobilePostureReport(BaseModel):
    """Mobile fleet security posture report."""

    tenant_id: str
    devices_inspected: int
    compliant_devices: int
    non_compliant_devices: int
    findings_count: int
    findings: list[MobileFinding]
    fleet_risk_score: int = Field(ge=0, le=100)


_POSTURE_CHECKS: list[dict[str, Any]] = [
    {
        "field": "rooted",
        "bad_values": [True],
        "category": MobileRiskCategory.ROOTED_JAILBROKEN,
        "severity": "critical",
        "recommendation": "Revoke access from rooted/jailbroken devices. Require device compliance.",
    },
    {
        "field": "encryption_enabled",
        "bad_values": [False, None],
        "category": MobileRiskCategory.NO_ENCRYPTION,
        "severity": "high",
        "recommendation": "Require full-disk encryption on all mobile devices.",
    },
    {
        "field": "screen_lock_enabled",
        "bad_values": [False, None],
        "category": MobileRiskCategory.NO_SCREEN_LOCK,
        "severity": "high",
        "recommendation": "Enforce screen lock with PIN/biometric authentication.",
    },
    {
        "field": "os_up_to_date",
        "bad_values": [False],
        "category": MobileRiskCategory.OUTDATED_OS,
        "severity": "medium",
        "recommendation": "Require devices to run supported OS versions with security patches.",
    },
    {
        "field": "sideloaded_apps",
        "bad_values": [True],
        "category": MobileRiskCategory.SIDELOADED_APPS,
        "severity": "medium",
        "recommendation": "Restrict sideloading and enforce app store-only installations.",
    },
    {
        "field": "debug_mode",
        "bad_values": [True],
        "category": MobileRiskCategory.DEBUG_MODE,
        "severity": "medium",
        "recommendation": "Disable USB debugging and developer mode on corporate devices.",
    },
]


def analyze_mobile_posture(
    devices: list[dict[str, Any]],
    tenant_id: str,
) -> MobilePostureReport:
    """Analyze mobile device posture from configuration snapshots."""
    findings: list[MobileFinding] = []
    compliant = 0
    non_compliant = 0

    for device in devices:
        device_id = device.get("device_id", "unknown")
        device_findings: list[MobileFinding] = []

        for check in _POSTURE_CHECKS:
            value = device.get(check["field"])
            if value in check["bad_values"]:
                device_findings.append(
                    MobileFinding(
                        category=check["category"],
                        severity=check["severity"],
                        device_id=device_id,
                        evidence=f"Device '{device_id}': {check['field']}={value!r}.",
                        recommendation=check["recommendation"],
                    )
                )

        if device_findings:
            non_compliant += 1
            findings.extend(device_findings)
        else:
            compliant += 1

    total = len(devices)
    compliance_ratio = compliant / total if total > 0 else 1.0
    fleet_risk_score = int(compliance_ratio * 100)

    return MobilePostureReport(
        tenant_id=tenant_id,
        devices_inspected=total,
        compliant_devices=compliant,
        non_compliant_devices=non_compliant,
        findings_count=len(findings),
        findings=findings,
        fleet_risk_score=fleet_risk_score,
    )


Severity = Literal["critical", "high", "medium", "low", "info"]


class PersistedMobileFinding(BaseModel):
    """Persisted DOM-L mobile security finding."""

    finding_id: str
    tenant_id: str
    assessment_id: str
    category: MobileRiskCategory
    severity: Severity
    device_id: str
    evidence: str
    recommendation: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class MobileSecurityAssessmentRequest(BaseModel):
    """Input payload for passive DOM-L mobile device snapshot assessment."""

    devices: list[dict[str, Any]] = Field(default_factory=list)


class MobileSecurityAssessmentReport(BaseModel):
    """Persisted DOM-L mobile posture assessment report."""

    assessment_id: str
    tenant_id: str
    assessed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    devices_inspected: int
    compliant_devices: int
    non_compliant_devices: int
    findings_count: int
    fleet_risk_score: int = Field(ge=0, le=100)
    findings: list[PersistedMobileFinding]


class MobileSecurityService:
    """Tenant-scoped, passive DOM-L Mobile Security service."""

    async def run_assessment_db(
        self,
        db: AsyncSession,
        *,
        tenant_id: str,
        request_data: MobileSecurityAssessmentRequest,
    ) -> MobileSecurityAssessmentReport:
        """Analyze caller-supplied mobile device snapshots and persist redacted findings."""
        await set_rls_tenant(db, tenant_id)
        if not tenant_id or not tenant_id.strip():
            raise ValueError("tenant_id is required")

        assessment_id = f"mob-{uuid.uuid4().hex[:12]}"
        assessed_at = datetime.now(timezone.utc)
        report = analyze_mobile_posture(devices=request_data.devices, tenant_id=tenant_id)

        db.add(
            MobileSecurityAssessmentORM(
                assessment_id=assessment_id,
                tenant_id=tenant_id,
                assessed_at=assessed_at,
                devices_inspected=report.devices_inspected,
                compliant_devices=report.compliant_devices,
                non_compliant_devices=report.non_compliant_devices,
                findings_count=report.findings_count,
                fleet_risk_score=report.fleet_risk_score,
            )
        )

        persisted_findings: list[PersistedMobileFinding] = []
        for mf in report.findings:
            finding_id = f"doml-{uuid.uuid4().hex[:12]}"
            safe_evidence = redact_secrets(mf.evidence)
            db.add(
                MobileSecurityFindingORM(
                    finding_id=finding_id,
                    tenant_id=tenant_id,
                    assessment_id=assessment_id,
                    category=mf.category.value,
                    severity=mf.severity,
                    device_id=mf.device_id,
                    evidence=safe_evidence,
                    recommendation=mf.recommendation,
                    created_at=assessed_at,
                )
            )
            persisted_findings.append(
                PersistedMobileFinding(
                    finding_id=finding_id,
                    tenant_id=tenant_id,
                    assessment_id=assessment_id,
                    category=mf.category,
                    severity=mf.severity,
                    device_id=mf.device_id,
                    evidence=safe_evidence,
                    recommendation=mf.recommendation,
                    created_at=assessed_at,
                )
            )

        await db.flush()
        return MobileSecurityAssessmentReport(
            assessment_id=assessment_id,
            tenant_id=tenant_id,
            assessed_at=assessed_at,
            devices_inspected=report.devices_inspected,
            compliant_devices=report.compliant_devices,
            non_compliant_devices=report.non_compliant_devices,
            findings_count=report.findings_count,
            fleet_risk_score=report.fleet_risk_score,
            findings=persisted_findings,
        )

    async def list_findings_db(
        self,
        db: AsyncSession,
        tenant_id: str,
        *,
        severity: Severity | None = None,
    ) -> list[PersistedMobileFinding]:
        """List persisted DOM-L findings for a specific tenant."""
        await set_rls_tenant(db, tenant_id)
        stmt = select(MobileSecurityFindingORM).where(MobileSecurityFindingORM.tenant_id == tenant_id)
        if severity is not None:
            stmt = stmt.where(MobileSecurityFindingORM.severity == severity)
        rows = (await db.execute(stmt)).scalars().all()
        return [
            PersistedMobileFinding(
                finding_id=r.finding_id,
                tenant_id=r.tenant_id,
                assessment_id=r.assessment_id,
                category=(
                    MobileRiskCategory((r.category or "").lower())
                    if (r.category or "").lower() in {m.value for m in MobileRiskCategory}
                    else MobileRiskCategory.OUTDATED_OS
                ),
                severity=_normalize_severity(r.severity),
                device_id=r.device_id,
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
    ) -> PersistedMobileFinding | None:
        """Retrieve a single persisted DOM-L finding if owned by tenant_id."""
        await set_rls_tenant(db, tenant_id)
        stmt = select(MobileSecurityFindingORM).where(
            MobileSecurityFindingORM.tenant_id == tenant_id,
            MobileSecurityFindingORM.finding_id == finding_id,
        )
        r = (await db.execute(stmt)).scalar_one_or_none()
        if r is None:
            return None
        return PersistedMobileFinding(
            finding_id=r.finding_id,
            tenant_id=r.tenant_id,
            assessment_id=r.assessment_id,
            category=MobileRiskCategory(r.category),
            severity=_normalize_severity(r.severity),
            device_id=r.device_id,
            evidence=r.evidence,
            recommendation=r.recommendation,
            created_at=r.created_at,
        )


mobile_security_service = MobileSecurityService()
