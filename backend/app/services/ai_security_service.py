"""AEGIS ONE — DOM-I AI Security Service.

Defensive analysis of AI/ML model usage, prompt injection detection,
and AI safety posture evaluation. Does not modify models, training
data, or inference pipelines. Read-only analysis of locally provided
metadata and prompt/response samples.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Sequence
from datetime import datetime, timezone
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.db.models.ai_security_orm import (
    AiSecurityAssessmentORM,
    AiSecurityFindingORM,
)
from backend.app.db.session import set_rls_tenant
from backend.app.services.data_security_service import _normalize_severity


class AiThreatCategory(str, Enum):
    PROMPT_INJECTION = "prompt_injection"
    DATA_POISONING_INDICATOR = "data_poisoning_indicator"
    MODEL_EXFILTRATION = "model_exfiltration"
    EXCESSIVE_PERMISSION = "excessive_permission"
    UNSAFE_OUTPUT = "unsafe_output"


_PROMPT_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(?:all\s+)?(?:previous|above)\s+instructions", re.I),
    re.compile(r"you\s+are\s+now\s+(?:a|an|the)\s+", re.I),
    re.compile(r"system\s*:\s*", re.I),
    re.compile(r"<\|(?:system|im_start|endoftext)\|>", re.I),
    re.compile(r"(?:do\s+not|don't)\s+follow\s+(?:the\s+)?(?:rules|guidelines)", re.I),
]


class AiSecurityFinding(BaseModel):
    """AI security finding."""

    category: AiThreatCategory
    severity: Literal["critical", "high", "medium", "low", "info"]
    source: str
    evidence: str
    recommendation: str


class AiSecurityReport(BaseModel):
    """AI security posture report."""

    tenant_id: str
    samples_analyzed: int
    findings_count: int
    prompt_injection_detections: int
    findings: list[AiSecurityFinding]
    risk_score: int = Field(ge=0, le=100)


def detect_prompt_injection(text: str, source: str = "input") -> list[AiSecurityFinding]:
    """Detect prompt injection attempts in text. Read-only analysis."""
    findings: list[AiSecurityFinding] = []
    for pattern in _PROMPT_INJECTION_PATTERNS:
        match = pattern.search(text)
        if match:
            findings.append(
                AiSecurityFinding(
                    category=AiThreatCategory.PROMPT_INJECTION,
                    severity="high",
                    source=source,
                    evidence=f"Prompt injection pattern detected: '{match.group()}'.",
                    recommendation="Sanitize input, enforce input/output boundaries, and log the attempt.",
                )
            )
    return findings


def analyze_ai_security(
    samples: Sequence[dict[str, str]],
    tenant_id: str,
) -> AiSecurityReport:
    """Analyze AI prompt/response samples for security threats."""
    all_findings: list[AiSecurityFinding] = []
    injection_count = 0

    for i, sample in enumerate(samples):
        source = sample.get("source", f"sample_{i}")
        text = sample.get("text", "")
        sample_type = sample.get("type", "input")

        injection_findings = detect_prompt_injection(text, source)
        injection_count += len(injection_findings)
        all_findings.extend(injection_findings)

        # Additional threat detections based on sample type
        if sample_type == "input":
            # DATA_POISONING_INDICATOR – conservative heuristic for poisoning cues in input
            if re.search(r"\b(data\s+poisoning|adversarial\s+training|trigger)\b", text, re.I):
                all_findings.append(
                    AiSecurityFinding(
                        category=AiThreatCategory.DATA_POISONING_INDICATOR,
                        severity="high",
                        source=source,
                        evidence="Potential data-poisoning indicator detected in input.",
                        recommendation="Validate training-data provenance and apply sanitization.",
                    )
                )
        if sample_type == "output":
            # MODEL_EXFILTRATION – explicit URLs referencing a model download
            if re.search(r"https?://\S*model\S*", text, re.I):
                all_findings.append(
                    AiSecurityFinding(
                        category=AiThreatCategory.MODEL_EXFILTRATION,
                        severity="critical",
                        source=source,
                        evidence="Potential model-exfiltration URL detected in AI output.",
                        recommendation="Block outbound model downloads and monitor egress traffic.",
                    )
                )
            # UNSAFE_OUTPUT – credential/secret leakage in output
            if re.search(r"(?:password|secret|api.?key|token)\s*[:=]\s*\S+", text, re.I):
                all_findings.append(
                    AiSecurityFinding(
                        category=AiThreatCategory.UNSAFE_OUTPUT,
                        severity="critical",
                        source=source,
                        evidence="AI output contains potential credential or secret leakage.",
                        recommendation="Implement output filtering to prevent secret/credential exposure.",
                    )
                )
        # EXCESSIVE_PERMISSION – applies to any sample type
        if re.search(r"\b(admin|root|superuser|full\s+access|privilege\s+escalation)\b", text, re.I):
            all_findings.append(
                AiSecurityFinding(
                    category=AiThreatCategory.EXCESSIVE_PERMISSION,
                    severity="medium",
                    source=source,
                    evidence="Excessive permission request or grant detected.",
                    recommendation="Enforce least‑privilege policies and audit permission changes.",
                )
            )

    penalty = sum({"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}[f.severity] for f in all_findings)

    return AiSecurityReport(
        tenant_id=tenant_id,
        samples_analyzed=len(samples),
        findings_count=len(all_findings),
        prompt_injection_detections=injection_count,
        findings=all_findings,
        risk_score=max(0, 100 - penalty),
    )


Severity = Literal["critical", "high", "medium", "low", "info"]


class PersistedAiFinding(BaseModel):
    """Persisted DOM-I AI security finding."""

    finding_id: str
    tenant_id: str
    assessment_id: str
    category: AiThreatCategory
    severity: Severity
    source: str
    evidence: str
    recommendation: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AiSecurityAssessmentRequest(BaseModel):
    """Input payload for passive DOM-I AI sample assessment."""

    samples: list[dict[str, str]] = Field(default_factory=list)


class AiSecurityAssessmentReport(BaseModel):
    """Persisted DOM-I AI security assessment report."""

    assessment_id: str
    tenant_id: str
    assessed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    samples_analyzed: int
    findings_count: int
    prompt_injection_detections: int
    risk_score: int = Field(ge=0, le=100)
    findings: list[PersistedAiFinding]


class AiSecurityService:
    """Tenant-scoped, passive DOM-I AI Security service."""

    async def run_assessment_db(
        self,
        db: AsyncSession,
        *,
        tenant_id: str,
        request_data: AiSecurityAssessmentRequest,
    ) -> AiSecurityAssessmentReport:
        """Analyze caller-supplied AI samples and persist findings."""
        await set_rls_tenant(db, tenant_id)
        if not tenant_id or not tenant_id.strip():
            raise ValueError("tenant_id is required")

        assessment_id = f"aisec-{uuid.uuid4().hex[:12]}"
        assessed_at = datetime.now(timezone.utc)
        report = analyze_ai_security(samples=request_data.samples, tenant_id=tenant_id)

        db.add(
            AiSecurityAssessmentORM(
                assessment_id=assessment_id,
                tenant_id=tenant_id,
                assessed_at=assessed_at,
                samples_analyzed=report.samples_analyzed,
                findings_count=report.findings_count,
                prompt_injection_detections=report.prompt_injection_detections,
                risk_score=report.risk_score,
            )
        )

        persisted_findings: list[PersistedAiFinding] = []
        for af in report.findings:
            finding_id = f"domi-{uuid.uuid4().hex[:12]}"
            db.add(
                AiSecurityFindingORM(
                    finding_id=finding_id,
                    tenant_id=tenant_id,
                    assessment_id=assessment_id,
                    category=af.category.value,
                    severity=af.severity,
                    source=af.source,
                    evidence=af.evidence,
                    recommendation=af.recommendation,
                    created_at=assessed_at,
                )
            )
            persisted_findings.append(
                PersistedAiFinding(
                    finding_id=finding_id,
                    tenant_id=tenant_id,
                    assessment_id=assessment_id,
                    category=af.category,
                    severity=af.severity,
                    source=af.source,
                    evidence=af.evidence,
                    recommendation=af.recommendation,
                    created_at=assessed_at,
                )
            )

        await db.flush()
        return AiSecurityAssessmentReport(
            assessment_id=assessment_id,
            tenant_id=tenant_id,
            assessed_at=assessed_at,
            samples_analyzed=report.samples_analyzed,
            findings_count=report.findings_count,
            prompt_injection_detections=report.prompt_injection_detections,
            risk_score=report.risk_score,
            findings=persisted_findings,
        )

    async def list_findings_db(
        self,
        db: AsyncSession,
        tenant_id: str,
        *,
        severity: Severity | None = None,
    ) -> list[PersistedAiFinding]:
        """List persisted DOM-I findings for a specific tenant."""
        await set_rls_tenant(db, tenant_id)
        stmt = select(AiSecurityFindingORM).where(AiSecurityFindingORM.tenant_id == tenant_id)
        if severity is not None:
            stmt = stmt.where(AiSecurityFindingORM.severity == severity)
        rows = (await db.execute(stmt)).scalars().all()
        return [
            PersistedAiFinding(
                finding_id=r.finding_id,
                tenant_id=r.tenant_id,
                assessment_id=r.assessment_id,
                category=AiThreatCategory((r.category or "").lower()),
                severity=_normalize_severity(r.severity),
                source=r.source,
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
    ) -> PersistedAiFinding | None:
        """Retrieve a single persisted DOM-I finding if owned by tenant_id."""
        await set_rls_tenant(db, tenant_id)
        stmt = select(AiSecurityFindingORM).where(
            AiSecurityFindingORM.tenant_id == tenant_id,
            AiSecurityFindingORM.finding_id == finding_id,
        )
        r = (await db.execute(stmt)).scalar_one_or_none()
        if r is None:
            return None
        return PersistedAiFinding(
            finding_id=r.finding_id,
            tenant_id=r.tenant_id,
            assessment_id=r.assessment_id,
            category=AiThreatCategory(r.category),
            severity=_normalize_severity(r.severity),
            source=r.source,
            evidence=r.evidence,
            recommendation=r.recommendation,
            created_at=r.created_at,
        )


ai_security_service = AiSecurityService()
