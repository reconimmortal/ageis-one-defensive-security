"""AEGIS ONE — DOM-N Enterprise & Fleet Management ORM Models."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import DateTime, Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.db.base import Base


class FleetNodeORM(Base):
    """Persistent DOM-N tenant-scoped fleet node inventory record (advisory only)."""

    __tablename__ = "fleet_nodes"

    node_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    hostname: Mapped[str] = mapped_column(String(256), nullable=False)
    platform: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    agent_version: Mapped[str] = mapped_column(String(64), nullable=False, default="unknown")
    posture_status: Mapped[str] = mapped_column(String(32), index=True, nullable=False, default="healthy")
    approval_gate: Mapped[str] = mapped_column(String(32), nullable=False, default="human_approval_required")
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    __table_args__ = (
        Index("ix_fleet_nodes_tenant_plat", "tenant_id", "platform"),
    )
