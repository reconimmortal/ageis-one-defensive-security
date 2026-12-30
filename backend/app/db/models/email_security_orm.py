"""AEGIS ONE — DOM-G Email, Browser & Human Security ORM Models."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.db.base import Base


class EmailSecurityAssessmentORM(Base):
    """Persistent DOM-G passive phishing/email analysis summary record."""

    __tablename__ = "email_security_assessments"

    assessment_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    assessed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    emails_analyzed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    findings_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    high_risk_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class EmailSecurityFindingORM(Base):
    """Persistent DOM-G phishing/email security finding record."""

    __tablename__ = "email_security_findings"

    finding_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    assessment_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("email_security_assessments.assessment_id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    indicator: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, nullable=False)

    __table_args__ = (
        Index("ix_email_sec_findings_tenant_sev", "tenant_id", "severity"),
    )
