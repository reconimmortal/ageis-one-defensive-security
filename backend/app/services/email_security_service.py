"""AEGIS ONE — DOM-G Email, Browser & Human Security Service.

Defensive analysis of email metadata and phishing indicators.
Operates on locally provided event data only. Does not intercept,
block, or modify email traffic. Does not access live mailboxes.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Sequence
from datetime import datetime, timezone
from enum import Enum
from typing import Literal
from urllib.parse import parse_qs, urlparse

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.db.models.email_security_orm import (
    EmailSecurityAssessmentORM,
    EmailSecurityFindingORM,
)
from backend.app.db.session import set_rls_tenant
from backend.app.services.app_security_service import redact_secrets
from backend.app.services.data_security_service import _normalize_severity


# Helper to extract normalized hostname
def _hostname(url: str) -> str | None:
    try:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        if host.lower().startswith("www."):
            host = host[4:]
        return host.lower()
    except Exception:
        return None

# Simple registered‑domain extraction (last two labels)
def _registered_domain(host: str) -> str:
    parts = host.split('.')
    return '.'.join(parts[-2:]) if len(parts) >= 2 else host





class PhishingIndicator(str, Enum):
    SUSPICIOUS_SENDER = "suspicious_sender"
    URL_MISMATCH = "url_mismatch"
    URGENCY_LANGUAGE = "urgency_language"
    ATTACHMENT_RISK = "attachment_risk"
    SPOOFED_DOMAIN = "spoofed_domain"
    HOMOGLYPH = "homoglyph"


_URGENCY_PATTERNS = re.compile(
    r"\b(urgent|immediate|verify\s+your|suspend|click\s+now|act\s+fast|expire|locked)\b",
    re.IGNORECASE,
)

_RISKY_EXTENSIONS = {
    ".exe",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".js",
    ".jar",
    ".scr",
    ".com",
    ".pif",
    ".msi",
    ".hta",
    ".wsf",
}

_HOMOGLYPHS: dict[str, str] = {
    "а": "a",
    "е": "e",
    "о": "o",
    "р": "p",
    "с": "c",
    "і": "i",
    "ј": "j",
    "ɡ": "g",
    "ʏ": "y",
}


class EmailLink(BaseModel):
    """Represent a hyperlink inside an email.
    `display` is the visible anchor text (or rendered URL).
    `target` is the actual href destination.
    Both may be empty strings; the analysis code tolerates missing values.
    """
    display: str = ""
    target: str = ""

class EmailEvent(BaseModel):
    """Email metadata for phishing analysis."""

    message_id: str = ""
    sender: str
    display_name: str = ""
    subject: str = ""
    body_preview: str = ""
    urls: list[EmailLink | str] = Field(default_factory=list)
    attachment_names: list[str] = Field(default_factory=list)
    tenant_id: str = ""


class PhishingFinding(BaseModel):
    """Phishing detection finding."""

    indicator: PhishingIndicator
    severity: Literal["critical", "high", "medium", "low", "info"]
    evidence: str
    recommendation: str


class PhishingAnalysisReport(BaseModel):
    """Phishing analysis report."""

    tenant_id: str
    emails_analyzed: int
    findings_count: int
    high_risk_count: int
    findings: list[PhishingFinding]
    risk_score: int = Field(ge=0, le=100)


def _check_homoglyphs(domain: str) -> bool:
    """Check if domain contains homoglyph characters."""
    return any(ch in _HOMOGLYPHS for ch in domain)


def analyze_email_for_phishing(email: EmailEvent) -> list[PhishingFinding]:
    """Analyze a single email event for phishing indicators."""
    findings: list[PhishingFinding] = []

    # Check display name vs sender mismatch
    if email.display_name and email.sender:
        sender_local = email.sender.split("@")[0].lower()
        display_lower = email.display_name.lower()
        if sender_local not in display_lower and display_lower not in sender_local:
            findings.append(
                PhishingFinding(
                    indicator=PhishingIndicator.SUSPICIOUS_SENDER,
                    severity="medium",
                    evidence=f"Display name '{email.display_name}' does not match sender '{email.sender}'.",
                    recommendation="Verify sender identity before interacting with this email.",
                )
            )

    # Check for homoglyph domains
    if "@" in email.sender:
        domain = email.sender.split("@")[1]
        if _check_homoglyphs(domain):
            findings.append(
                PhishingFinding(
                    indicator=PhishingIndicator.HOMOGLYPH,
                    severity="critical",
                    evidence=f"Sender domain '{domain}' contains homoglyph characters.",
                    recommendation="This is likely a spoofed domain. Quarantine and investigate.",
                )
            )

    # Check urgency language
    combined_text = f"{email.subject} {email.body_preview}"
    urgency_matches = _URGENCY_PATTERNS.findall(combined_text)
    if len(urgency_matches) >= 2:
        findings.append(
            PhishingFinding(
                indicator=PhishingIndicator.URGENCY_LANGUAGE,
                severity="medium",
                evidence=f"Multiple urgency indicators found: {', '.join(urgency_matches[:5])}.",
                recommendation="Emails with excessive urgency language are common phishing vectors.",
            )
        )

    # Check URL_MISMATCH – display vs target host differences
    for link in email.urls:
        # Normalise entry: plain string or EmailLink
        if isinstance(link, str):
            display = link
            target = link
        else:
            display = getattr(link, "display", "") or ""
            target = getattr(link, "target", "") or ""
        d_host = _hostname(display)
        t_host = _hostname(target)
        if d_host and t_host and d_host != t_host:
            findings.append(
                PhishingFinding(
                    indicator=PhishingIndicator.URL_MISMATCH,
                    severity="medium",
                    evidence=f"Display host '{d_host}' differs from target host '{t_host}'.",
                    recommendation="Verify the real link destination before clicking.",
                )
            )
    # Check SPOOFED_DOMAIN – external link or redirect to different host
    if "@" in email.sender:
        sender_domain = email.sender.split("@", 1)[1].lower()
        sender_reg = _registered_domain(sender_domain)
        for link in email.urls:
            target = link.target if not isinstance(link, str) else link
            t_host = _hostname(target)
            if not t_host:
                continue
            t_reg = _registered_domain(t_host)
            # Different registered domain = possible spoof
            if t_reg != sender_reg:
                # Look for explicit redirect parameters pointing elsewhere
                parsed = urlparse(target)
                qs = parse_qs(parsed.query)
                external = False
                for key in ("url", "redirect", "next"):
                    for val in qs.get(key, []):
                        r_host = _hostname(val)
                        if r_host and r_host != t_host:
                            external = True
                if external:
                    evidence = f"Link '{target}' contains redirect to external host(s)."
                else:
                    evidence = f"Target domain '{t_host}' does not match sender domain '{sender_domain}'."
                findings.append(
                    PhishingFinding(
                        indicator=PhishingIndicator.SPOOFED_DOMAIN,
                        severity="high",
                        evidence=evidence,
                        recommendation="Treat as spoofed; block or flag for investigation.",
                    )
                )

    for att in email.attachment_names:
        ext = "." + att.rsplit(".", 1)[-1].lower() if "." in att else ""
        if ext in _RISKY_EXTENSIONS:
            findings.append(
                PhishingFinding(
                    indicator=PhishingIndicator.ATTACHMENT_RISK,
                    severity="high",
                    evidence=f"Attachment '{att}' has risky extension '{ext}'.",
                    recommendation="Do not open executable attachments from untrusted senders.",
                )
            )

    return findings


def analyze_email_batch(
    emails: Sequence[EmailEvent],
    tenant_id: str,
) -> PhishingAnalysisReport:
    """Analyze a batch of email events for phishing indicators."""
    all_findings: list[PhishingFinding] = []
    for email in emails:
        all_findings.extend(analyze_email_for_phishing(email))

    high_risk = sum(1 for f in all_findings if f.severity in ("critical", "high"))
    penalty = sum({"critical": 20, "high": 12, "medium": 5, "low": 2, "info": 0}[f.severity] for f in all_findings)

    return PhishingAnalysisReport(
        tenant_id=tenant_id,
        emails_analyzed=len(emails),
        findings_count=len(all_findings),
        high_risk_count=high_risk,
        findings=all_findings,
        risk_score=max(0, 100 - penalty),
    )


Severity = Literal["critical", "high", "medium", "low", "info"]


class PersistedEmailFinding(BaseModel):
    """Persisted DOM-G phishing/email security finding."""

    finding_id: str
    tenant_id: str
    assessment_id: str
    indicator: PhishingIndicator
    severity: Severity
    evidence: str
    recommendation: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class EmailSecurityAssessmentRequest(BaseModel):
    """Input payload for passive DOM-G email/phishing assessment."""

    emails: list[EmailEvent] = Field(default_factory=list)


class EmailSecurityAssessmentReport(BaseModel):
    """Persisted DOM-G phishing/email assessment report."""

    assessment_id: str
    tenant_id: str
    assessed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    emails_analyzed: int
    findings_count: int
    high_risk_count: int
    findings: list[PersistedEmailFinding]


class EmailSecurityService:
    """Tenant-scoped, passive DOM-G Email, Browser & Human Security service."""

    async def run_assessment_db(
        self,
        db: AsyncSession,
        *,
        tenant_id: str,
        request_data: EmailSecurityAssessmentRequest,
    ) -> EmailSecurityAssessmentReport:
        """Analyze caller-supplied email metadata and persist redacted findings."""
        await set_rls_tenant(db, tenant_id)
        if not tenant_id or not tenant_id.strip():
            raise ValueError("tenant_id is required")

        assessment_id = f"eml-{uuid.uuid4().hex[:12]}"
        assessed_at = datetime.now(timezone.utc)
        report = analyze_email_batch(emails=request_data.emails, tenant_id=tenant_id)

        db.add(
            EmailSecurityAssessmentORM(
                assessment_id=assessment_id,
                tenant_id=tenant_id,
                assessed_at=assessed_at,
                emails_analyzed=report.emails_analyzed,
                findings_count=report.findings_count,
                high_risk_count=report.high_risk_count,
            )
        )

        persisted_findings: list[PersistedEmailFinding] = []
        for pf in report.findings:
            finding_id = f"domg-{uuid.uuid4().hex[:12]}"
            safe_evidence = redact_secrets(pf.evidence)
            db.add(
                EmailSecurityFindingORM(
                    finding_id=finding_id,
                    tenant_id=tenant_id,
                    assessment_id=assessment_id,
                    indicator=pf.indicator.value,
                    severity=pf.severity,
                    evidence=safe_evidence,
                    recommendation=pf.recommendation,
                    created_at=assessed_at,
                )
            )
            persisted_findings.append(
                PersistedEmailFinding(
                    finding_id=finding_id,
                    tenant_id=tenant_id,
                    assessment_id=assessment_id,
                    indicator=pf.indicator,
                    severity=pf.severity,
                    evidence=safe_evidence,
                    recommendation=pf.recommendation,
                    created_at=assessed_at,
                )
            )

        await db.flush()
        return EmailSecurityAssessmentReport(
            assessment_id=assessment_id,
            tenant_id=tenant_id,
            assessed_at=assessed_at,
            emails_analyzed=report.emails_analyzed,
            findings_count=report.findings_count,
            high_risk_count=report.high_risk_count,
            findings=persisted_findings,
        )

    async def list_findings_db(
        self,
        db: AsyncSession,
        tenant_id: str,
        *,
        severity: Severity | None = None,
    ) -> list[PersistedEmailFinding]:
        """List persisted DOM-G findings for a specific tenant."""
        await set_rls_tenant(db, tenant_id)
        stmt = select(EmailSecurityFindingORM).where(EmailSecurityFindingORM.tenant_id == tenant_id)
        if severity is not None:
            stmt = stmt.where(EmailSecurityFindingORM.severity == severity)
        rows = (await db.execute(stmt)).scalars().all()
        return [
            PersistedEmailFinding(
                finding_id=r.finding_id,
                tenant_id=r.tenant_id,
                assessment_id=r.assessment_id,
                indicator=(
                    PhishingIndicator((r.indicator or "").lower())
                    if (r.indicator or "").lower() in {m.value for m in PhishingIndicator}
                    else PhishingIndicator.SUSPICIOUS_SENDER
                ),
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
    ) -> PersistedEmailFinding | None:
        """Retrieve a single persisted DOM-G finding if owned by tenant_id."""
        await set_rls_tenant(db, tenant_id)
        stmt = select(EmailSecurityFindingORM).where(
            EmailSecurityFindingORM.tenant_id == tenant_id,
            EmailSecurityFindingORM.finding_id == finding_id,
        )
        r = (await db.execute(stmt)).scalar_one_or_none()
        if r is None:
            return None
        return PersistedEmailFinding(
            finding_id=r.finding_id,
            tenant_id=r.tenant_id,
            assessment_id=r.assessment_id,
            indicator=PhishingIndicator(r.indicator),
            severity=_normalize_severity(r.severity),
            evidence=r.evidence,
            recommendation=r.recommendation,
            created_at=r.created_at,
        )


email_security_service = EmailSecurityService()
