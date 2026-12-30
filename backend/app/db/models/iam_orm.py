"""
AEGIS ONE — Phase 10.1B Tenant Session Lifecycle ORM Models
SQLAlchemy 2.0 async ORM definitions for persistent tenant registry, IAM users,
sessions, revoked access tokens, and registration invitations.

Maps 1:1 to migration 0010_phase10b_session_lifecycle (PostgreSQL 16 & SQLite).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    """Declarative base for Phase 10.1B IAM and session lifecycle tables."""

    pass


class IamTenant(Base):
    """Authoritative tenant registry for server-side tenant validation."""

    __tablename__ = "iam_tenants"

    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    display_name: Mapped[str] = mapped_column(String(256), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="ACTIVE", nullable=False)
    plan_tier: Mapped[str] = mapped_column(String(32), default="standard", nullable=False)
    max_sessions_per_user: Mapped[Optional[int]] = mapped_column(Integer, default=None, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    created_by: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)

    users: Mapped[List["IamUser"]] = relationship(back_populates="tenant")
    sessions: Mapped[List["IamSession"]] = relationship(back_populates="tenant")
    invitations: Mapped[List["IamInvitation"]] = relationship(back_populates="tenant")

    __table_args__ = (Index("ix_iam_tenants_status", "status"),)


class IamUser(Base):
    """Persistent IAM user account bound to an authoritative tenant."""

    __tablename__ = "iam_users"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), ForeignKey("iam_tenants.id"), nullable=False)
    email: Mapped[str] = mapped_column(String(256), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    roles: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    mfa_secret_enc: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    tenant: Mapped["IamTenant"] = relationship(back_populates="users")
    sessions: Mapped[List["IamSession"]] = relationship(back_populates="user")

    __table_args__ = (
        Index("ix_iam_users_tenant", "tenant_id"),
        Index("ix_iam_users_email", "email"),
    )


class IamSession(Base):
    """Persistent session and refresh-token family record."""

    __tablename__ = "iam_sessions"

    session_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(String(64), ForeignKey("iam_users.id"), nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), ForeignKey("iam_tenants.id"), nullable=False)
    refresh_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    family_id: Mapped[str] = mapped_column(String(64), nullable=False)
    client_type: Mapped[str] = mapped_column(String(32), default="browser", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    last_rotated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    is_revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_reason: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    user: Mapped["IamUser"] = relationship(back_populates="sessions")
    tenant: Mapped["IamTenant"] = relationship(back_populates="sessions")

    __table_args__ = (
        Index("ix_iam_sessions_user", "user_id", "is_revoked"),
        Index("ix_iam_sessions_family", "family_id"),
        Index("ix_iam_sessions_expire", "expires_at"),
        Index("ix_iam_sessions_tenant", "tenant_id"),
    )


class IamRevokedToken(Base):
    """Persistent revoked access token blacklist with TTL expiration."""

    __tablename__ = "iam_revoked_tokens"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(String(64), nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    revoked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_by: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)

    __table_args__ = (Index("ix_iam_revoked_expires", "expires_at"),)


class IamSessionRecoveryChallenge(Base):
    """Single-use, purpose-bound, short-lived session recovery challenge."""

    __tablename__ = "iam_session_recovery_challenges"

    challenge_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    user_id: Mapped[str] = mapped_column(String(64), ForeignKey("iam_users.id", ondelete="CASCADE"), nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), ForeignKey("iam_tenants.id", ondelete="CASCADE"), nullable=False)
    purpose: Mapped[str] = mapped_column(String(32), default="session_recovery", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consumed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    consumed_by_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)

    __table_args__ = (
        Index("idx_recovery_challenge_user_tenant", "user_id", "tenant_id"),
        Index("idx_recovery_challenge_expires", "expires_at"),
    )


class IamInvitation(Base):
    """Single-use tenant-scoped registration invitation."""

    __tablename__ = "iam_invitations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), ForeignKey("iam_tenants.id"), nullable=False)
    email: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)
    roles: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    is_used: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    tenant: Mapped["IamTenant"] = relationship(back_populates="invitations")

    __table_args__ = (
        Index("ix_iam_invitations_tenant", "tenant_id"),
        Index("ix_iam_invitations_expires", "expires_at"),
    )
