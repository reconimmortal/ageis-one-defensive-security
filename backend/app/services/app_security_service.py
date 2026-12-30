"""AEGIS ONE — DOM-D Application & Web Security Service.

Passive, deterministic application and API security assessment service.
Reuses `api_security_posture_service` and `waf_analysis_service` without
duplicating their core logic. Performs no network scanning, shell execution,
automatic blocking, or autonomous remediation.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Sequence
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.routing import BaseRoute

from backend.app.db.models.app_security_orm import (
    AppSecurityAssessmentORM,
    AppSecurityFindingORM,
)
from backend.app.db.session import set_rls_tenant
from backend.app.services.api_security_posture_service import (
    APIPostureFinding,
    analyze_api_posture,
)
from backend.app.services.data_security_service import _normalize_severity
from backend.app.services.waf_analysis_service import (
    WafEvent,
    analyze_waf_events,
)

Severity = Literal["critical", "high", "medium", "low", "info"]
Confidence = Literal["confirmed", "potential"]

_CONFIDENCE_MAP: dict[str, Confidence] = {
    "confirmed": "confirmed",
    "potential": "potential",
    "high": "confirmed",
    "medium": "potential",
    "low": "potential",
}


def _normalize_confidence(value: str) -> Confidence:
    norm = (value or "").strip().lower()
    if norm in _CONFIDENCE_MAP:
        return _CONFIDENCE_MAP[norm]
    raise ValueError(f"Invalid confidence: {value}")

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    re.compile(r"((?:password|passwd|secret|api_key|apikey|token|access_token)\s*[=:]\s*)[^\s,;\"']+", re.IGNORECASE),
    re.compile(r"((?:Cookie|Set-Cookie)\s*:\s*)[^\r\n]+", re.IGNORECASE),
)


def redact_secrets(text: str) -> str:
    """Redact credentials, bearer tokens, cookies, and secrets from text."""
    redacted = text
    for pattern in _SECRET_PATTERNS:
        redacted = pattern.sub(r"\1[REDACTED]", redacted)
    return redacted


class AppSecurityFinding(BaseModel):
    """Structured DOM-D application security finding."""

    finding_id: str
    tenant_id: str
    assessment_id: str
    rule_id: str
    severity: Severity
    confidence: Confidence
    resource: str
    evidence: str
    rationale: str
    remediation: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class RemediationGuidance(BaseModel):
    """Remediation recommendation for a finding."""

    finding_id: str
    rule_id: str
    severity: Severity
    resource: str
    remediation: str


class AppSecurityAssessmentRequest(BaseModel):
    """Input parameters for a passive DOM-D assessment."""

    path_prefix: str | None = Field(default=None, max_length=128)
    response_headers: dict[str, str] | None = None
    app_config: dict[str, Any] | None = None
    waf_events: list[WafEvent] | None = None


class AppSecurityAssessmentReport(BaseModel):
    """Aggregated DOM-D application security assessment report."""

    assessment_id: str
    tenant_id: str
    assessed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    total_findings: int
    findings_by_severity: dict[str, int]
    findings_by_confidence: dict[str, int]
    risk_score: int = Field(ge=0, le=100)
    findings: list[AppSecurityFinding]


_POSTURE_REMEDIATIONS: dict[str, str] = {
    "API-POSTURE-001": "Add Depends(get_current_user) or Depends(require_permission(...)) to the route.",
    "API-POSTURE-002": "Declare an explicit Pydantic response_model on the route decorator.",
    "API-POSTURE-003": "Restrict route methods to only the required HTTP verbs; disable TRACE/CONNECT.",
}

_REQUIRED_HEADERS: tuple[tuple[str, str, Severity, str, str], ...] = (
    (
        "APP-HDR-001",
        "content-security-policy",
        "medium",
        "Content-Security-Policy header is missing.",
        "Configure a strict Content-Security-Policy header to mitigate XSS and data injection.",
    ),
    (
        "APP-HDR-002",
        "strict-transport-security",
        "medium",
        "Strict-Transport-Security (HSTS) header is missing.",
        "Enable Strict-Transport-Security (e.g., max-age=31536000; includeSubDomains) over HTTPS.",
    ),
    (
        "APP-HDR-003",
        "x-content-type-options",
        "low",
        "X-Content-Type-Options header is missing or not set to 'nosniff'.",
        "Set X-Content-Type-Options: nosniff to prevent MIME-type sniffing.",
    ),
    (
        "APP-HDR-004",
        "referrer-policy",
        "low",
        "Referrer-Policy header is missing.",
        "Set Referrer-Policy: strict-origin-when-cross-origin or no-referrer.",
    ),
    (
        "APP-HDR-005",
        "permissions-policy",
        "low",
        "Permissions-Policy header is missing.",
        "Set a restrictive Permissions-Policy header to limit browser feature access.",
    ),
)


def _evaluate_headers(
    headers: dict[str, str],
    tenant_id: str,
    assessment_id: str,
) -> list[AppSecurityFinding]:
    normalized = {k.lower(): v.strip() for k, v in headers.items()}
    findings: list[AppSecurityFinding] = []
    for rule_id, header_name, severity, rationale, remediation in _REQUIRED_HEADERS:
        val = normalized.get(header_name)
        is_missing = val is None or val == ""
        if header_name == "x-content-type-options" and val is not None and val.lower() != "nosniff":
            is_missing = True
        if is_missing:
            findings.append(
                AppSecurityFinding(
                    finding_id=f"domd-{uuid.uuid4().hex[:12]}",
                    tenant_id=tenant_id,
                    assessment_id=assessment_id,
                    rule_id=rule_id,
                    severity=severity,
                    confidence="confirmed",
                    resource=f"http_header:{header_name}",
                    evidence=redact_secrets(
                        f"Header '{header_name}' is absent or misconfigured (value={val!r})."
                    ),
                    rationale=rationale,
                    remediation=remediation,
                )
            )
    return findings


def _evaluate_config(
    app_config: dict[str, Any],
    tenant_id: str,
    assessment_id: str,
) -> list[AppSecurityFinding]:
    findings: list[AppSecurityFinding] = []
    if app_config.get("debug") is True:
        findings.append(
            AppSecurityFinding(
                finding_id=f"domd-{uuid.uuid4().hex[:12]}",
                tenant_id=tenant_id,
                assessment_id=assessment_id,
                rule_id="APP-CFG-001",
                severity="high",
                confidence="confirmed",
                resource="app_config:debug",
                evidence="Application debug mode is explicitly enabled (debug=True).",
                rationale="Debug mode can expose stack traces, internal state, and sensitive metadata.",
                remediation="Set debug=False in production environments.",
            )
        )

    cors_origins = app_config.get("cors_allow_origins")
    if isinstance(cors_origins, (list, tuple, set)) and "*" in cors_origins:
        findings.append(
            AppSecurityFinding(
                finding_id=f"domd-{uuid.uuid4().hex[:12]}",
                tenant_id=tenant_id,
                assessment_id=assessment_id,
                rule_id="APP-CFG-002",
                severity="medium",
                confidence="confirmed",
                resource="app_config:cors_allow_origins",
                evidence="Wildcard '*' is present in cors_allow_origins.",
                rationale="Wildcard CORS allows any external origin to issue cross-origin requests.",
                remediation="Restrict cors_allow_origins to explicit trusted origins.",
            )
        )

    if app_config.get("cookie_secure") is False or app_config.get("cookie_httponly") is False:
        findings.append(
            AppSecurityFinding(
                finding_id=f"domd-{uuid.uuid4().hex[:12]}",
                tenant_id=tenant_id,
                assessment_id=assessment_id,
                rule_id="APP-CFG-003",
                severity="medium",
                confidence="confirmed",
                resource="app_config:cookies",
                evidence=(
                    f"Insecure cookie flags configured: "
                    f"cookie_secure={app_config.get('cookie_secure')}, "
                    f"cookie_httponly={app_config.get('cookie_httponly')}."
                ),
                rationale="Session cookies without Secure and HttpOnly flags are vulnerable to interception or XSS theft.",
                remediation="Set cookie_secure=True and cookie_httponly=True.",
            )
        )
    return findings


def _map_posture_finding(
    finding: APIPostureFinding,
    tenant_id: str,
    assessment_id: str,
) -> AppSecurityFinding:
    return AppSecurityFinding(
        finding_id=f"domd-{uuid.uuid4().hex[:12]}",
        tenant_id=tenant_id,
        assessment_id=assessment_id,
        rule_id=finding.rule_id,
        severity=finding.severity,
        confidence="confirmed",
        resource=f"route:{finding.path}",
        evidence=redact_secrets(finding.evidence),
        rationale=finding.rationale,
        remediation=_POSTURE_REMEDIATIONS.get(
            finding.rule_id,
            "Review route configuration and apply least-privilege controls.",
        ),
    )


class AppSecurityService:
    """Tenant-scoped, passive DOM-D Application & Web Security service."""

    def __init__(self) -> None:
        # Tenant-isolated in-memory store: {tenant_id: {finding_id: AppSecurityFinding}}
        self._findings_by_tenant: dict[str, dict[str, AppSecurityFinding]] = {}

    def clear_store(self) -> None:
        """Clear in-memory findings (for isolated tests)."""
        self._findings_by_tenant.clear()

    def run_assessment(
        self,
        *,
        tenant_id: str,
        routes: Sequence[BaseRoute],
        request_data: AppSecurityAssessmentRequest,
    ) -> AppSecurityAssessmentReport:
        """Run a passive DOM-D assessment and store findings under tenant_id."""
        if not tenant_id or not tenant_id.strip():
            raise ValueError("tenant_id is required")

        assessment_id = f"asm-{uuid.uuid4().hex[:12]}"
        findings: list[AppSecurityFinding] = []

        # 1. Reuse API security posture analysis
        posture_report = analyze_api_posture(
            routes=routes,
            tenant_id=tenant_id,
            path_prefix=request_data.path_prefix,
        )
        for pf in posture_report.findings:
            findings.append(_map_posture_finding(pf, tenant_id, assessment_id))

        # 2. Evaluate explicit response headers if provided
        if request_data.response_headers is not None:
            findings.extend(_evaluate_headers(request_data.response_headers, tenant_id, assessment_id))

        # 3. Evaluate explicit application config if provided
        if request_data.app_config is not None:
            findings.extend(_evaluate_config(request_data.app_config, tenant_id, assessment_id))

        # 4. Reuse WAF event analysis if provided (marked as potential)
        if request_data.waf_events:
            waf_report = analyze_waf_events(events=request_data.waf_events, tenant_id=tenant_id)
            for wf in waf_report.findings:
                findings.append(
                    AppSecurityFinding(
                        finding_id=f"domd-{uuid.uuid4().hex[:12]}",
                        tenant_id=tenant_id,
                        assessment_id=assessment_id,
                        rule_id=f"WAF-{wf.attack_category.value.upper()}",
                        severity=wf.severity.value,
                        confidence="potential",
                        resource=f"waf_path:{wf.request_path}",
                        evidence=redact_secrets(wf.evidence),
                        rationale=f"WAF event matched {wf.attack_category.value} pattern from {wf.source_ip}.",
                        remediation=wf.recommendation,
                    )
                )

        tenant_store = self._findings_by_tenant.setdefault(tenant_id, {})
        for f in findings:
            tenant_store[f.finding_id] = f

        sev_counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        conf_counts: dict[str, int] = {"confirmed": 0, "potential": 0}
        for f in findings:
            sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
            conf_counts[f.confidence] = conf_counts.get(f.confidence, 0) + 1

        penalty = (
            sev_counts["critical"] * 20
            + sev_counts["high"] * 15
            + sev_counts["medium"] * 8
            + sev_counts["low"] * 2
        )
        risk_score = max(0, 100 - penalty)

        return AppSecurityAssessmentReport(
            assessment_id=assessment_id,
            tenant_id=tenant_id,
            total_findings=len(findings),
            findings_by_severity=sev_counts,
            findings_by_confidence=conf_counts,
            risk_score=risk_score,
            findings=findings,
        )

    def list_findings(
        self,
        tenant_id: str,
        *,
        severity: Severity | None = None,
    ) -> list[AppSecurityFinding]:
        """List stored findings for a specific tenant."""
        tenant_store = self._findings_by_tenant.get(tenant_id, {})
        results = list(tenant_store.values())
        if severity is not None:
            results = [f for f in results if f.severity == severity]
        return results

    def get_finding(self, tenant_id: str, finding_id: str) -> AppSecurityFinding | None:
        """Retrieve a single finding if owned by tenant_id."""
        return self._findings_by_tenant.get(tenant_id, {}).get(finding_id)

    def get_remediations(self, tenant_id: str) -> list[RemediationGuidance]:
        """Return remediation recommendations for a tenant's findings."""
        return [
            RemediationGuidance(
                finding_id=f.finding_id,
                rule_id=f.rule_id,
                severity=f.severity,
                resource=f.resource,
                remediation=f.remediation,
            )
            for f in self.list_findings(tenant_id)
        ]

    async def run_assessment_db(
        self,
        db: AsyncSession,
        *,
        tenant_id: str,
        routes: Sequence[BaseRoute],
        request_data: AppSecurityAssessmentRequest,
    ) -> AppSecurityAssessmentReport:
        """Run a passive DOM-D assessment and persist results to the database."""
        await set_rls_tenant(db, tenant_id)
        report = self.run_assessment(
            tenant_id=tenant_id,
            routes=routes,
            request_data=request_data,
        )
        assessment_row = AppSecurityAssessmentORM(
            assessment_id=report.assessment_id,
            tenant_id=report.tenant_id,
            assessed_at=report.assessed_at,
            total_findings=report.total_findings,
            risk_score=report.risk_score,
        )
        db.add(assessment_row)
        for f in report.findings:
            db.add(
                AppSecurityFindingORM(
                    finding_id=f.finding_id,
                    tenant_id=f.tenant_id,
                    assessment_id=f.assessment_id,
                    rule_id=f.rule_id,
                    severity=f.severity,
                    confidence=f.confidence,
                    resource=f.resource,
                    evidence=f.evidence,
                    rationale=f.rationale,
                    remediation=f.remediation,
                    created_at=f.created_at,
                )
            )
        await db.flush()
        return report

    async def list_findings_db(
        self,
        db: AsyncSession,
        tenant_id: str,
        *,
        severity: Severity | None = None,
    ) -> list[AppSecurityFinding]:
        """List persisted findings for a specific tenant."""
        await set_rls_tenant(db, tenant_id)
        stmt = select(AppSecurityFindingORM).where(
            AppSecurityFindingORM.tenant_id == tenant_id
        )
        if severity is not None:
            stmt = stmt.where(AppSecurityFindingORM.severity == severity)
        rows = (await db.execute(stmt)).scalars().all()
        return [
            AppSecurityFinding(
                finding_id=r.finding_id,
                tenant_id=r.tenant_id,
                assessment_id=r.assessment_id,
                rule_id=r.rule_id,
                severity=_normalize_severity(r.severity),
                confidence=_normalize_confidence(r.confidence),
                resource=r.resource,
                evidence=r.evidence,
                rationale=r.rationale,
                remediation=r.remediation,
                created_at=r.created_at,
            )
            for r in rows
        ]

    async def get_finding_db(
        self,
        db: AsyncSession,
        tenant_id: str,
        finding_id: str,
    ) -> AppSecurityFinding | None:
        """Retrieve a single persisted finding if owned by tenant_id."""
        await set_rls_tenant(db, tenant_id)
        stmt = select(AppSecurityFindingORM).where(
            AppSecurityFindingORM.tenant_id == tenant_id,
            AppSecurityFindingORM.finding_id == finding_id,
        )
        r = (await db.execute(stmt)).scalar_one_or_none()
        if r is None:
            return None
        return AppSecurityFinding(
            finding_id=r.finding_id,
            tenant_id=r.tenant_id,
            assessment_id=r.assessment_id,
            rule_id=r.rule_id,
            severity=_normalize_severity(r.severity),
            confidence=_normalize_confidence(r.confidence),
            resource=r.resource,
            evidence=r.evidence,
            rationale=r.rationale,
            remediation=r.remediation,
            created_at=r.created_at,
        )

    async def get_remediations_db(
        self,
        db: AsyncSession,
        tenant_id: str,
    ) -> list[RemediationGuidance]:
        """Return remediation recommendations for a tenant's persisted findings."""
        await set_rls_tenant(db, tenant_id)
        findings = await self.list_findings_db(db, tenant_id)
        return [
            RemediationGuidance(
                finding_id=f.finding_id,
                rule_id=f.rule_id,
                severity=f.severity,
                resource=f.resource,
                remediation=f.remediation,
            )
            for f in findings
        ]


app_security_service = AppSecurityService()
