"""AEGIS ONE — DOM-F Data Security & Privacy ORM Models."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.db.base import Base


class DataSecurityAssessmentORM(Base):
    """Persistent DOM-F DLP assessment summary record."""

    __tablename__ = "data_security_assessments"

    assessment_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    assessed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    classification: Mapped[str] = mapped_column(String(32), nullable=False)
    total_pii_detections: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=100)


class DataSecurityFindingORM(Base):
    """Persistent DOM-F PII/DLP finding record (never stores raw PII)."""

    __tablename__ = "data_security_findings"

    finding_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    assessment_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("data_security_assessments.assessment_id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    pii_type: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    field_or_location: Mapped[str] = mapped_column(String(256), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, nullable=False)

    __table_args__ = (
        Index("ix_data_sec_findings_tenant_sev", "tenant_id", "severity"),
    )
