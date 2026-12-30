"""AEGIS ONE — DOM-L Mobile Security ORM Models."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.db.base import Base


class MobileSecurityAssessmentORM(Base):
    """Persistent DOM-L mobile posture assessment summary record."""

    __tablename__ = "mobile_security_assessments"

    assessment_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    assessed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    devices_inspected: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    compliant_devices: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    non_compliant_devices: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    findings_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    fleet_risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=100)


class MobileSecurityFindingORM(Base):
    """Persistent DOM-L mobile security finding record."""

    __tablename__ = "mobile_security_findings"

    finding_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    assessment_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("mobile_security_assessments.assessment_id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    category: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    device_id: Mapped[str] = mapped_column(String(256), nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, nullable=False)

    __table_args__ = (
        Index("ix_mobile_sec_findings_tenant_sev", "tenant_id", "severity"),
    )
