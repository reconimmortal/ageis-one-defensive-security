"""AEGIS ONE — DOM-E Cloud & Infrastructure Security ORM Models."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.db.base import Base


class CloudSecurityAssessmentORM(Base):
    """Persistent DOM-E CSPM assessment summary record."""

    __tablename__ = "cloud_security_assessments"

    assessment_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    assessed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    resources_inspected: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    findings_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    posture_score: Mapped[int] = mapped_column(Integer, nullable=False, default=100)


class CloudSecurityFindingORM(Base):
    """Persistent DOM-E CSPM finding record."""

    __tablename__ = "cloud_security_findings"

    finding_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    assessment_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("cloud_security_assessments.assessment_id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    rule_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    resource_type: Mapped[str] = mapped_column(String(128), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(256), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    finding: Mapped[str] = mapped_column(Text, nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, nullable=False)

    __table_args__ = (
        Index("ix_cloud_sec_findings_tenant_sev", "tenant_id", "severity"),
    )
