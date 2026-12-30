"""AEGIS ONE — DOM-M Compliance, Audit & Continuous Governance ORM Models."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.db.base import Base


class ComplianceAssessmentORM(Base):
    """Persistent DOM-M compliance control-mapping assessment summary."""

    __tablename__ = "compliance_assessments"

    assessment_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    assessed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    framework: Mapped[str] = mapped_column(String(32), nullable=False)
    total_controls: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    implemented: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    partially_implemented: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    not_implemented: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    compliance_percentage: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)


class ComplianceControlORM(Base):
    """Persistent DOM-M compliance control evaluation record."""

    __tablename__ = "compliance_controls"

    finding_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    assessment_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("compliance_assessments.assessment_id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    control_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    framework: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    status: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False)
    gap_description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    remediation: Mapped[str] = mapped_column(Text, nullable=False, default="")

    __table_args__ = (
        Index("ix_compliance_controls_tenant_sev", "tenant_id", "severity"),
    )
