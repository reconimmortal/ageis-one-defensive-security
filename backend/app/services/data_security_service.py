"""AEGIS ONE — DOM-F Data Security & Privacy Service.

Defensive data classification, PII detection, and DLP policy evaluation.
Operates on locally provided data samples. Does not access external
databases, cloud storage, or production data stores.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.db.models.data_security_orm import (
    DataSecurityAssessmentORM,
    DataSecurityFindingORM,
)
from backend.app.db.session import set_rls_tenant

Severity = Literal["critical", "high", "medium", "low", "info"]

_SEVERITY_MAP: dict[str, Severity] = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
}

def _normalize_severity(value: str) -> Severity:
    """Validate and normalize a severity string.

    Returns a ``Severity`` literal if ``value`` is one of the allowed levels.
    Raises ``ValueError`` for any other input.
    """
    norm = (value or "").strip().lower()
    if norm in _SEVERITY_MAP:
        return _SEVERITY_MAP[norm]
    raise ValueError(f"Invalid severity: {value}")






class DataClassification(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


class PiiType(str, Enum):
    EMAIL = "email"
    PHONE = "phone"
    SSN = "ssn"
    CREDIT_CARD = "credit_card"
    IP_ADDRESS = "ip_address"
    API_KEY = "api_key"


_PII_PATTERNS: dict[PiiType, re.Pattern[str]] = {
    PiiType.EMAIL: re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"),
    PiiType.PHONE: re.compile(r"\b\d{3}[-.]?\d{3}[-.]?\d{4}\b"),
    PiiType.SSN: re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    PiiType.CREDIT_CARD: re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b"),
    PiiType.IP_ADDRESS: re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    PiiType.API_KEY: re.compile(
        r"(?:api[_-]?key|token|secret|password)\s*[:=]\s*['\"]?[\w\-]{16,}",
        re.IGNORECASE,
    ),
}


class PiiFinding(BaseModel):
    """PII detection finding."""

    pii_type: PiiType
    field_or_location: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    evidence: str
    recommendation: str


class DlpPolicyResult(BaseModel):
    """DLP policy evaluation result for a data sample."""

    classification: DataClassification
    pii_findings: list[PiiFinding]
    total_pii_detections: int
    risk_score: int = Field(ge=0, le=100)
    tenant_id: str


_PII_SEVERITY: dict[PiiType, str] = {
    PiiType.SSN: "critical",
    PiiType.CREDIT_CARD: "critical",
    PiiType.API_KEY: "high",
    PiiType.EMAIL: "medium",
    PiiType.PHONE: "medium",
    PiiType.IP_ADDRESS: "low",
}


def scan_text_for_pii(
    text: str,
    field_name: str = "unknown",
) -> list[PiiFinding]:
    """Scan text for PII patterns. Read-only, no data modification."""
    findings: list[PiiFinding] = []
    for pii_type, pattern in _PII_PATTERNS.items():
        matches = pattern.findall(text)
        if matches:
            severity = _PII_SEVERITY.get(pii_type, "low")
            findings.append(
                PiiFinding(
                    pii_type=pii_type,
                    field_or_location=field_name,
                    severity=_normalize_severity(severity),
                    evidence=f"Detected {len(matches)} {pii_type.value} pattern(s) in '{field_name}'.",
                    recommendation=f"Review and redact {pii_type.value} data. "
                    f"Apply encryption or masking per data classification policy.",
                )
            )
    return findings


def evaluate_dlp_policy(
    data_fields: dict[str, str],
    tenant_id: str,
) -> DlpPolicyResult:
    """Evaluate data fields against DLP policy. Non-destructive."""
    all_findings: list[PiiFinding] = []

    for field_name, value in data_fields.items():
        all_findings.extend(scan_text_for_pii(value, field_name))

    # Classification based on PII severity
    max_severity = "info"
    severity_order = ["info", "low", "medium", "high", "critical"]
    for f in all_findings:
        if severity_order.index(f.severity) > severity_order.index(max_severity):
            max_severity = f.severity

    classification_map = {
        "critical": DataClassification.RESTRICTED,
        "high": DataClassification.CONFIDENTIAL,
        "medium": DataClassification.INTERNAL,
        "low": DataClassification.INTERNAL,
        "info": DataClassification.PUBLIC,
    }
    classification = classification_map[max_severity]

    penalty = sum({"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}[f.severity] for f in all_findings)
    risk_score = max(0, 100 - penalty)

    return DlpPolicyResult(
        classification=classification,
        pii_findings=all_findings,
        total_pii_detections=len(all_findings),
        risk_score=risk_score,
        tenant_id=tenant_id,
    )


class PersistedDataFinding(BaseModel):
    """Persisted DOM-F finding (never contains raw PII/secrets)."""

    finding_id: str
    tenant_id: str
    assessment_id: str
    pii_type: PiiType
    field_or_location: str
    severity: Severity
    evidence: str
    recommendation: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class DataSecurityAssessmentRequest(BaseModel):
    """Input payload for passive DOM-F DLP assessment."""

    data_fields: dict[str, str] = Field(default_factory=dict)


class DataSecurityAssessmentReport(BaseModel):
    """Persisted DOM-F DLP assessment report."""

    assessment_id: str
    tenant_id: str
    assessed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    classification: DataClassification
    total_pii_detections: int
    risk_score: int = Field(ge=0, le=100)
    findings: list[PersistedDataFinding]


class DataSecurityService:
    """Tenant-scoped, passive DOM-F Data Security & Privacy service."""

    async def run_assessment_db(
        self,
        db: AsyncSession,
        *,
        tenant_id: str,
        request_data: DataSecurityAssessmentRequest,
    ) -> DataSecurityAssessmentReport:
        """Evaluate data fields for PII/DLP and persist redacted findings."""
        await set_rls_tenant(db, tenant_id)
        if not tenant_id or not tenant_id.strip():
            raise ValueError("tenant_id is required")

        assessment_id = f"dlp-{uuid.uuid4().hex[:12]}"
        assessed_at = datetime.now(timezone.utc)
        result = evaluate_dlp_policy(data_fields=request_data.data_fields, tenant_id=tenant_id)

        db.add(
            DataSecurityAssessmentORM(
                assessment_id=assessment_id,
                tenant_id=tenant_id,
                assessed_at=assessed_at,
                classification=result.classification.value,
                total_pii_detections=result.total_pii_detections,
                risk_score=result.risk_score,
            )
        )

        persisted_findings: list[PersistedDataFinding] = []
        for pf in result.pii_findings:
            finding_id = f"domf-{uuid.uuid4().hex[:12]}"
            row = DataSecurityFindingORM(
                finding_id=finding_id,
                tenant_id=tenant_id,
                assessment_id=assessment_id,
                pii_type=pf.pii_type.value,
                field_or_location=pf.field_or_location,
                severity=pf.severity,
                evidence=pf.evidence,
                recommendation=pf.recommendation,
                created_at=assessed_at,
            )
            db.add(row)
            persisted_findings.append(
                PersistedDataFinding(
                    finding_id=finding_id,
                    tenant_id=tenant_id,
                    assessment_id=assessment_id,
                    pii_type=pf.pii_type,
                    field_or_location=pf.field_or_location,
                    severity=pf.severity,
                    evidence=pf.evidence,
                    recommendation=pf.recommendation,
                    created_at=assessed_at,
                )
            )

        await db.flush()
        return DataSecurityAssessmentReport(
            assessment_id=assessment_id,
            tenant_id=tenant_id,
            assessed_at=assessed_at,
            classification=result.classification,
            total_pii_detections=result.total_pii_detections,
            risk_score=result.risk_score,
            findings=persisted_findings,
        )

    async def list_findings_db(
        self,
        db: AsyncSession,
        tenant_id: str,
        *,
        severity: Severity | None = None,
    ) -> list[PersistedDataFinding]:
        """List persisted DOM-F findings for a specific tenant."""
        await set_rls_tenant(db, tenant_id)
        stmt = select(DataSecurityFindingORM).where(DataSecurityFindingORM.tenant_id == tenant_id)
        if severity is not None:
            stmt = stmt.where(DataSecurityFindingORM.severity == severity)
        rows = (await db.execute(stmt)).scalars().all()
        return [
            PersistedDataFinding(
                finding_id=r.finding_id,
                tenant_id=r.tenant_id,
                assessment_id=r.assessment_id,
                pii_type=(
                    PiiType((r.pii_type or "").lower())
                    if (r.pii_type or "").lower() in {m.value for m in PiiType}
                    else PiiType.API_KEY
                ),
                field_or_location=r.field_or_location,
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
    ) -> PersistedDataFinding | None:
        """Retrieve a single persisted DOM-F finding if owned by tenant_id."""
        await set_rls_tenant(db, tenant_id)
        stmt = select(DataSecurityFindingORM).where(
            DataSecurityFindingORM.tenant_id == tenant_id,
            DataSecurityFindingORM.finding_id == finding_id,
        )
        r = (await db.execute(stmt)).scalar_one_or_none()
        if r is None:
            return None
        return PersistedDataFinding(
            finding_id=r.finding_id,
            tenant_id=r.tenant_id,
            assessment_id=r.assessment_id,
            pii_type=PiiType(r.pii_type),
            field_or_location=r.field_or_location,
            severity=_normalize_severity(r.severity),
            evidence=r.evidence,
            recommendation=r.recommendation,
            created_at=r.created_at,
        )


data_security_service = DataSecurityService()
