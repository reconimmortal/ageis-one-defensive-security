"""AEGIS ONE — DOM-J IoT / OT / ICS Security Service.

Defensive analysis of IoT/OT/ICS device metadata and protocol patterns.
Does not connect to live industrial control systems, SCADA networks, or
PLCs. Does not send commands or modify device configurations.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.db.models.iot_security_orm import (
    IotSecurityAssessmentORM,
    IotSecurityFindingORM,
)
from backend.app.db.session import set_rls_tenant
from backend.app.services.app_security_service import redact_secrets
from backend.app.services.data_security_service import _normalize_severity


class IcsProtocol(str, Enum):
    MODBUS = "modbus"
    DNPV3 = "dnpv3"
    OPC_UA = "opc_ua"
    BACNET = "bacnet"
    MQTT = "mqtt"
    COAP = "coap"
    UNKNOWN = "unknown"


class IotRiskCategory(str, Enum):
    DEFAULT_CREDENTIALS = "default_credentials"
    UNENCRYPTED_PROTOCOL = "unencrypted_protocol"
    FIRMWARE_OUTDATED = "firmware_outdated"
    NO_AUTHENTICATION = "no_authentication"
    EXPOSED_MANAGEMENT = "exposed_management"
    KNOWN_VULNERABILITY = "known_vulnerability"


class IotFinding(BaseModel):
    """IoT/OT/ICS security finding."""

    category: IotRiskCategory
    severity: Literal["critical", "high", "medium", "low", "info"]
    device_id: str
    protocol: IcsProtocol
    evidence: str
    recommendation: str


class IotSecurityReport(BaseModel):
    """IoT/OT/ICS security posture report."""

    tenant_id: str
    devices_inspected: int
    findings_count: int
    critical_count: int
    findings: list[IotFinding]
    risk_score: int = Field(ge=0, le=100)


_UNENCRYPTED_PROTOCOLS = {
    IcsProtocol.MODBUS,
    IcsProtocol.DNPV3,
    IcsProtocol.BACNET,
    IcsProtocol.MQTT,
}

_DEVICE_CHECKS: list[dict[str, Any]] = [
    {
        "field": "default_credentials",
        "bad_values": [True],
        "category": IotRiskCategory.DEFAULT_CREDENTIALS,
        "severity": "critical",
        "recommendation": "Change default credentials immediately. Enforce unique per-device credentials.",
    },
    {
        "field": "authentication_enabled",
        "bad_values": [False, None],
        "category": IotRiskCategory.NO_AUTHENTICATION,
        "severity": "critical",
        "recommendation": "Enable device authentication. Disable anonymous access.",
    },
    {
        "field": "firmware_current",
        "bad_values": [False],
        "category": IotRiskCategory.FIRMWARE_OUTDATED,
        "severity": "high",
        "recommendation": "Update firmware to the latest vendor-supported version.",
    },
    {
        "field": "management_exposed",
        "bad_values": [True],
        "category": IotRiskCategory.EXPOSED_MANAGEMENT,
        "severity": "high",
        "recommendation": "Restrict management interface access to dedicated VLAN/jump-host.",
    },
]


def analyze_iot_posture(
    devices: list[dict[str, Any]],
    tenant_id: str,
) -> IotSecurityReport:
    """Analyze IoT/OT/ICS device configurations for security risks."""
    findings: list[IotFinding] = []
    critical_count = 0

    for device in devices:
        device_id = device.get("device_id", "unknown")
        protocol_str = device.get("protocol", "unknown")
        try:
            protocol = IcsProtocol(protocol_str)
        except ValueError:
            protocol = IcsProtocol.UNKNOWN

        # Protocol encryption check
        if protocol in _UNENCRYPTED_PROTOCOLS:
            findings.append(
                IotFinding(
                    category=IotRiskCategory.UNENCRYPTED_PROTOCOL,
                    severity="high",
                    device_id=device_id,
                    protocol=protocol,
                    evidence=f"Device uses unencrypted protocol '{protocol.value}'.",
                    recommendation="Wrap protocol in TLS/VPN tunnel or migrate to encrypted variant.",
                )
            )

        # Standard checks
        for check in _DEVICE_CHECKS:
            value = device.get(check["field"])
            if value in check["bad_values"]:
                severity = check["severity"]
                if severity == "critical":
                    critical_count += 1
                findings.append(
                    IotFinding(
                        category=check["category"],
                        severity=severity,
                        device_id=device_id,
                        protocol=protocol,
                        evidence=f"Device '{device_id}': {check['field']}={value!r}.",
                        recommendation=check["recommendation"],
                    )
                )

    penalty = sum({"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}[f.severity] for f in findings)

    return IotSecurityReport(
        tenant_id=tenant_id,
        devices_inspected=len(devices),
        findings_count=len(findings),
        critical_count=critical_count,
        findings=findings,
        risk_score=max(0, 100 - penalty),
    )


Severity = Literal["critical", "high", "medium", "low", "info"]


class PersistedIotFinding(BaseModel):
    """Persisted DOM-J IoT/OT/ICS security finding."""

    finding_id: str
    tenant_id: str
    assessment_id: str
    category: IotRiskCategory
    severity: Severity
    device_id: str
    protocol: IcsProtocol
    evidence: str
    recommendation: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class IotSecurityAssessmentRequest(BaseModel):
    """Input payload for passive DOM-J IoT/OT/ICS inventory snapshot assessment."""

    devices: list[dict[str, Any]] = Field(default_factory=list)


class IotSecurityAssessmentReport(BaseModel):
    """Persisted DOM-J IoT/OT/ICS security assessment report."""

    assessment_id: str
    tenant_id: str
    assessed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    devices_inspected: int
    findings_count: int
    critical_count: int
    risk_score: int = Field(ge=0, le=100)
    findings: list[PersistedIotFinding]


class IotSecurityService:
    """Tenant-scoped, passive DOM-J IoT / OT / ICS Security service."""

    async def run_assessment_db(
        self,
        db: AsyncSession,
        *,
        tenant_id: str,
        request_data: IotSecurityAssessmentRequest,
    ) -> IotSecurityAssessmentReport:
        """Analyze caller-supplied IoT/OT/ICS inventory snapshots and persist redacted findings."""
        await set_rls_tenant(db, tenant_id)
        if not tenant_id or not tenant_id.strip():
            raise ValueError("tenant_id is required")

        assessment_id = f"iot-{uuid.uuid4().hex[:12]}"
        assessed_at = datetime.now(timezone.utc)
        report = analyze_iot_posture(devices=request_data.devices, tenant_id=tenant_id)

        db.add(
            IotSecurityAssessmentORM(
                assessment_id=assessment_id,
                tenant_id=tenant_id,
                assessed_at=assessed_at,
                devices_inspected=report.devices_inspected,
                findings_count=report.findings_count,
                critical_count=report.critical_count,
                risk_score=report.risk_score,
            )
        )

        persisted_findings: list[PersistedIotFinding] = []
        for f in report.findings:
            finding_id = f"domj-{uuid.uuid4().hex[:12]}"
            safe_evidence = redact_secrets(f.evidence)
            db.add(
                IotSecurityFindingORM(
                    finding_id=finding_id,
                    tenant_id=tenant_id,
                    assessment_id=assessment_id,
                    category=f.category.value,
                    severity=f.severity,
                    device_id=f.device_id,
                    protocol=f.protocol.value,
                    evidence=safe_evidence,
                    recommendation=f.recommendation,
                    created_at=assessed_at,
                )
            )
            persisted_findings.append(
                PersistedIotFinding(
                    finding_id=finding_id,
                    tenant_id=tenant_id,
                    assessment_id=assessment_id,
                    category=f.category,
                    severity=f.severity,
                    device_id=f.device_id,
                    protocol=f.protocol,
                    evidence=safe_evidence,
                    recommendation=f.recommendation,
                    created_at=assessed_at,
                )
            )

        await db.flush()
        return IotSecurityAssessmentReport(
            assessment_id=assessment_id,
            tenant_id=tenant_id,
            assessed_at=assessed_at,
            devices_inspected=report.devices_inspected,
            findings_count=report.findings_count,
            critical_count=report.critical_count,
            risk_score=report.risk_score,
            findings=persisted_findings,
        )

    async def list_findings_db(
        self,
        db: AsyncSession,
        tenant_id: str,
        *,
        severity: Severity | None = None,
    ) -> list[PersistedIotFinding]:
        """List persisted DOM-J findings for a specific tenant."""
        await set_rls_tenant(db, tenant_id)
        stmt = select(IotSecurityFindingORM).where(IotSecurityFindingORM.tenant_id == tenant_id)
        if severity is not None:
            stmt = stmt.where(IotSecurityFindingORM.severity == severity)
        rows = (await db.execute(stmt)).scalars().all()
        return [
            PersistedIotFinding(
                finding_id=r.finding_id,
                tenant_id=r.tenant_id,
                assessment_id=r.assessment_id,
                category=(
                    IotRiskCategory((r.category or "").lower())
                    if (r.category or "").lower() in {m.value for m in IotRiskCategory}
                    else IotRiskCategory.UNENCRYPTED_PROTOCOL
                ),
                severity=_normalize_severity(r.severity),
                device_id=r.device_id,
                protocol=(
                    IcsProtocol((r.protocol or "unknown").lower())
                    if (r.protocol or "unknown").lower() in {m.value for m in IcsProtocol}
                    else IcsProtocol.UNKNOWN
                ),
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
    ) -> PersistedIotFinding | None:
        """Retrieve a single persisted DOM-J finding if owned by tenant_id."""
        await set_rls_tenant(db, tenant_id)
        stmt = select(IotSecurityFindingORM).where(
            IotSecurityFindingORM.tenant_id == tenant_id,
            IotSecurityFindingORM.finding_id == finding_id,
        )
        r = (await db.execute(stmt)).scalar_one_or_none()
        if r is None:
            return None
        return PersistedIotFinding(
            finding_id=r.finding_id,
            tenant_id=r.tenant_id,
            assessment_id=r.assessment_id,
            category=IotRiskCategory(r.category),
            severity=_normalize_severity(r.severity),
            device_id=r.device_id,
            protocol=IcsProtocol(r.protocol),
            evidence=r.evidence,
            recommendation=r.recommendation,
            created_at=r.created_at,
        )


iot_security_service = IotSecurityService()
