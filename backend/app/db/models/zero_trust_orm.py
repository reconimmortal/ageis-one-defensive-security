"""AEGIS ONE — DOM-K Zero Trust Architecture ORM Models."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.db.base import Base


class ZeroTrustEvaluationORM(Base):
    """Persistent DOM-K advisory zero-trust evaluation record."""

    __tablename__ = "zero_trust_evaluations"

    evaluation_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    subject_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    evaluated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    trust_score: Mapped[float] = mapped_column(Float, nullable=False)
    access_recommendation: Mapped[str] = mapped_column(String(32), nullable=False)
    signals_evaluated: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    signals_satisfied: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class ZeroTrustFindingORM(Base):
    """Persistent DOM-K zero-trust signal finding record."""

    __tablename__ = "zero_trust_findings"

    finding_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    evaluation_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("zero_trust_evaluations.evaluation_id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    signal: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    satisfied: Mapped[bool] = mapped_column(Boolean, nullable=False)
    weight: Mapped[float] = mapped_column(Float, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, nullable=False)

    __table_args__ = (
        Index("ix_zt_findings_tenant_sev", "tenant_id", "severity"),
    )
