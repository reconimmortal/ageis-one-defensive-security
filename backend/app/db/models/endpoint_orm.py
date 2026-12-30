"""SQLAlchemy ORM models for persistent Endpoint Inventory & FIM Events (Migration 0025)."""

from datetime import datetime, timezone

from sqlalchemy import JSON, BigInteger, DateTime, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.db.base import Base


class EndpointORM(Base):
    __tablename__ = "endpoints"
    __table_args__ = (UniqueConstraint("tenant_id", "device_id", name="uq_endpoints_tenant_device"),)

    # Migration 0025 does not define Base mixin created_at / updated_at columns.
    created_at = None  # type: ignore[assignment]
    updated_at = None  # type: ignore[assignment]

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    device_id: Mapped[str] = mapped_column(String(128), nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    platform_name: Mapped[str] = mapped_column(String(64), nullable=False)
    platform_version: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    sensor_version: Mapped[str] = mapped_column(String(64), nullable=False, default="unknown")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="ACTIVE")
    registered_by: Mapped[str] = mapped_column(String(255), nullable=False, default="sensor")
    registered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )


class FIMEventORM(Base):
    __tablename__ = "fim_events"

    # Migration 0025 defines created_at on fim_events, not updated_at.
    updated_at = None  # type: ignore[assignment]

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    event_id: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    device_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, default="INFO")
    path: Mapped[str | None] = mapped_column(Text, nullable=True)
    old_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    sha256_before: Mapped[str | None] = mapped_column(String(64), nullable=True)
    sha256_after: Mapped[str | None] = mapped_column(String(64), nullable=True)
    sha256_baseline: Mapped[str | None] = mapped_column(String(64), nullable=True)
    file_size_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    file_mtime: Mapped[str | None] = mapped_column(String(64), nullable=True)
    details_json: Mapped[dict] = mapped_column(
        JSON().with_variant(JSONB(), "postgresql"), nullable=False, default=dict
    )
    event_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
