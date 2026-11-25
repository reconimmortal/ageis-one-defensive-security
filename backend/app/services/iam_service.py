"""AEGIS ONE — Identity & Access Management (IAM) Core Service (Phase 10.1B).

Implements persistent database-backed tenant validation, user accounts,
session lifecycle, refresh-token rotation with family reuse detection,
access-token revocation, atomic concurrent session caps, opportunistic GC,
and tamper-evident audit trail recording.
"""
from __future__ import annotations

import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Callable, Dict, List, Optional, Tuple

from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.audit.service import audit_service
from backend.app.core.config import settings
from backend.app.core.password_policy import validate_password_complexity
from backend.app.core.rbac import RoleName
from backend.app.core.security import (
    compute_csrf_token,
    create_access_token,
    decode_access_token,
    hash_password,
    hash_token,
    verify_password,
)
from backend.app.db.models.iam_orm import (
    IamInvitation,
    IamRevokedToken,
    IamSession,
    IamTenant,
    IamUser,
)
from backend.app.db.session import AsyncSessionLocal


def _ensure_utc(dt: datetime) -> datetime:
    """Normalize naive datetimes (e.g. from SQLite) to UTC-aware."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


class PasswordResetRecord:
    """Stores cryptographically hashed single-use password reset tokens."""

    def __init__(self, token_hash: str, user_id: str, tenant_id: str, email: str, expires_at: datetime):
        self.token_hash = token_hash
        self.user_id = user_id
        self.tenant_id = tenant_id
        self.email = email
        self.expires_at = expires_at
        self.is_used: bool = False


class IAMService:
    """Persistent, tenant-isolated Identity & Access Management orchestrator."""

    MAX_FAILED_ATTEMPTS = 5
    LOCKOUT_DURATION_MINUTES = 15
    RESET_TOKEN_EXPIRE_MINUTES = 15
    ALLOWED_CLIENT_TYPES = {"browser", "api", "cli", "sensor"}
    SYSTEM_TENANT_ID = "org-00000000-0000-0000-0000-000000000001"

    def __init__(self, session_factory: Optional[Callable[[], AsyncSession]] = None):
        self._session_factory = session_factory or AsyncSessionLocal
        self._reset_tokens: Dict[str, PasswordResetRecord] = {}

    def _is_postgresql(self, db: AsyncSession) -> bool:
        bind = db.get_bind()
        if bind is None:
            return False
        return "postgresql" in bind.dialect.name.lower()

    async def _opportunistic_gc(
        self,
        db: AsyncSession,
        user_id: Optional[str] = None,
        now: Optional[datetime] = None,
        session_limit: int = 50,
        revoked_limit: int = 100,
    ) -> Tuple[int, int]:
        """Bounded opportunistic cleanup of expired sessions and expired revoked tokens (D-06).

        Only deletes expired sessions (expires_at < now) so revoked-by-rotation
        sessions remain detectable for refresh-token reuse attacks during their TTL.
        """
        cutoff = now or datetime.now(timezone.utc)

        sess_q = select(IamSession.session_id).where(IamSession.expires_at < cutoff)
        if user_id is not None:
            sess_q = sess_q.where(IamSession.user_id == user_id)
        sess_ids = list((await db.execute(sess_q.limit(session_limit))).scalars().all())
        deleted_sessions = 0
        if sess_ids:
            res = await db.execute(delete(IamSession).where(IamSession.session_id.in_(sess_ids)))
            deleted_sessions = res.rowcount or 0

        rev_hashes = list(
            (
                await db.execute(
                    select(IamRevokedToken.token_hash)
                    .where(IamRevokedToken.expires_at < cutoff)
                    .limit(revoked_limit)
                )
            )
            .scalars()
            .all()
        )
        deleted_revoked = 0
        if rev_hashes:
            res = await db.execute(
                delete(IamRevokedToken).where(IamRevokedToken.token_hash.in_(rev_hashes))
            )
            deleted_revoked = res.rowcount or 0

        return deleted_sessions, deleted_revoked

    async def gc_expired_records(self, batch_limit: int = 1000) -> Tuple[int, int]:
        """Explicit bounded cleanup entrypoint for CLI maintenance (D-06)."""
        async with self._session_factory() as db:
            deleted_sessions, deleted_revoked = await self._opportunistic_gc(
                db,
                user_id=None,
                session_limit=batch_limit,
                revoked_limit=batch_limit,
            )
            await db.commit()
            return deleted_sessions, deleted_revoked

    async def create_tenant(
        self,
        tenant_id: str,
        display_name: str,
        plan_tier: str = "standard",
        max_sessions_per_user: Optional[int] = None,
        created_by: str = "system",
    ) -> Tuple[bool, str, Optional[IamTenant]]:
        """Create a new active tenant in the authoritative registry."""
        async with self._session_factory() as db:
            existing = await db.get(IamTenant, tenant_id)
            if existing is not None:
                return False, f"Tenant '{tenant_id}' already exists.", None

            tenant = IamTenant(
                id=tenant_id,
                display_name=display_name,
                status="ACTIVE",
                plan_tier=plan_tier,
                max_sessions_per_user=max_sessions_per_user,
                created_by=created_by,
            )
            db.add(tenant)
            await db.commit()
            await db.refresh(tenant)

            audit_service.record_event(
                organization_id=tenant_id,
                actor_email=created_by,
                action="TENANT_CREATED",
                entity_type="TENANT",
                entity_id=tenant_id,
                outcome="SUCCESS",
            )
            return True, "Tenant created successfully.", tenant

    async def update_tenant_status(
        self,
        tenant_id: str,
        new_status: str,
        actor_email: str = "system",
    ) -> Tuple[bool, str, Optional[IamTenant]]:
        """Update tenant lifecycle status (ACTIVE | SUSPENDED | DELETED)."""
        allowed = {"ACTIVE", "SUSPENDED", "DELETED"}
        normalized = new_status.upper().strip()
        if normalized not in allowed:
            return False, f"Invalid tenant status '{new_status}'.", None

        async with self._session_factory() as db:
            tenant = await db.get(IamTenant, tenant_id)
            if tenant is None:
                return False, f"Tenant '{tenant_id}' not found.", None

            tenant.status = normalized
            await db.commit()
            await db.refresh(tenant)

            audit_service.record_event(
                organization_id=tenant_id,
                actor_email=actor_email,
                action="TENANT_STATUS_UPDATED",
                entity_type="TENANT",
                entity_id=tenant_id,
                outcome="SUCCESS",
                context={"status": normalized},
            )
            return True, f"Tenant status updated to {normalized}.", tenant

    async def bootstrap_admin(
        self,
        email: str,
        password: str,
        tenant_id: str = SYSTEM_TENANT_ID,
    ) -> Tuple[bool, str, Optional[IamUser]]:
        """One-time CLI bootstrap for initial Platform Owner (D-07, D-08)."""
        valid, msg = validate_password_complexity(password)
        if not valid:
            return False, msg, None

        async with self._session_factory() as db:
            # Ensure no Platform Owner already exists
            existing_users = (await db.execute(select(IamUser))).scalars().all()
            for u in existing_users:
                try:
                    u_roles = json.loads(u.roles or "[]")
                except Exception:
                    u_roles = []
                if RoleName.PLATFORM_OWNER in u_roles:
                    return False, "Bootstrap denied: a Platform Owner account already exists.", None

            tenant = await db.get(IamTenant, tenant_id)
            if tenant is None:
                tenant = IamTenant(
                    id=tenant_id,
                    display_name="AEGIS ONE System Tenant",
                    status="ACTIVE",
                    plan_tier="enterprise",
                    created_by="cli:bootstrap_admin",
                )
                db.add(tenant)
                await db.flush()

            admin_user = IamUser(
                id=f"usr-{uuid.uuid4()}",
                tenant_id=tenant_id,
                email=email.lower().strip(),
                password_hash=hash_password(password),
                roles=json.dumps([RoleName.PLATFORM_OWNER, RoleName.SECURITY_ADMIN]),
                is_active=True,
                must_change_password=True,
                mfa_enabled=False,
            )
            db.add(admin_user)
            await db.commit()
            await db.refresh(admin_user)

            audit_service.record_event(
                organization_id=tenant_id,
                actor_email="cli:bootstrap_admin",
                action="BOOTSTRAP_ADMIN_CREATED",
                entity_type="USER",
                entity_id=admin_user.id,
                outcome="SUCCESS",
                context={"email": admin_user.email},
            )
            return True, "Platform Owner bootstrapped successfully.", admin_user

    async def register_user(
        self,
        email: str,
        password: str,
        organization_id: str,
        roles: Optional[List[str]] = None,
        actor_email: str = "system",
        invite_token: Optional[str] = None,
    ) -> Tuple[bool, str, Optional[IamUser]]:
        """Register a user into a validated active tenant (admin- or invite-controlled)."""
        normalized_email = email.lower().strip()
        valid, msg = validate_password_complexity(password)
        if not valid:
            return False, msg, None

        now = datetime.now(timezone.utc)
        async with self._session_factory() as db:
            target_tenant_id = organization_id
            assigned_roles = roles if roles is not None else [RoleName.READ_ONLY_VIEWER]

            if invite_token is not None:
                inv_hash = hash_token(invite_token)
                inv = (
                    await db.execute(
                        select(IamInvitation).where(IamInvitation.token_hash == inv_hash)
                    )
                ).scalar_one_or_none()
                if inv is None or inv.is_used or _ensure_utc(inv.expires_at) <= now:
                    return False, "Invalid or expired invitation token.", None
                if inv.email and inv.email.lower().strip() != normalized_email:
                    return False, "Invitation token does not match email.", None
                target_tenant_id = inv.tenant_id
                try:
                    assigned_roles = json.loads(inv.roles or "[]") or [RoleName.READ_ONLY_VIEWER]
                except Exception:
                    assigned_roles = [RoleName.READ_ONLY_VIEWER]
                inv.is_used = True
                inv.used_at = now

            tenant = await db.get(IamTenant, target_tenant_id)
            if tenant is None or tenant.status != "ACTIVE":
                return False, "Target tenant does not exist or is not active.", None

            existing = (
                await db.execute(select(IamUser).where(IamUser.email == normalized_email))
            ).scalar_one_or_none()
            if existing is not None:
                return False, "An account with this email already exists.", None

            user = IamUser(
                id=str(uuid.uuid4()),
                tenant_id=target_tenant_id,
                email=normalized_email,
                password_hash=hash_password(password),
                roles=json.dumps(assigned_roles),
                is_active=True,
                mfa_enabled=False,
            )
            db.add(user)
            await db.commit()
            await db.refresh(user)

            audit_service.record_event(
                organization_id=target_tenant_id,
                actor_email=actor_email,
                action="USER_REGISTERED",
                entity_type="USER",
                entity_id=user.id,
                outcome="SUCCESS",
                context={"roles": assigned_roles, "target_email": user.email},
            )
            return True, "User registered successfully.", user

    async def authenticate_user(
        self,
        email: str,
        password: str,
        ip_address: str = "127.0.0.1",
        user_agent: Optional[str] = None,
        client_type: str = "browser",
    ) -> Tuple[bool, str, Optional[Dict[str, str]]]:
        """Authenticate credentials, validate active tenant, enforce atomic session cap, and issue tokens."""
        normalized_email = email.lower().strip()
        normalized_client = client_type if client_type in self.ALLOWED_CLIENT_TYPES else "browser"
        now = datetime.now(timezone.utc)

        async with self._session_factory() as db:
            user = (
                await db.execute(select(IamUser).where(IamUser.email == normalized_email))
            ).scalar_one_or_none()

            if user is None:
                return False, "Invalid email or password.", None

            tenant = await db.get(IamTenant, user.tenant_id)
            if tenant is None or tenant.status != "ACTIVE":
                audit_service.record_event(
                    organization_id=user.tenant_id,
                    actor_email=normalized_email,
                    action="LOGIN_BLOCKED_TENANT",
                    entity_type="USER",
                    entity_id=user.id,
                    outcome="DENIED",
                    ip_address=ip_address,
                )
                return False, "Tenant is suspended or inactive.", None

            if user.locked_until and _ensure_utc(user.locked_until) > now:
                remaining = int((_ensure_utc(user.locked_until) - now).total_seconds() / 60) + 1
                audit_service.record_event(
                    organization_id=user.tenant_id,
                    actor_email=normalized_email,
                    action="LOGIN_BLOCKED_LOCKOUT",
                    entity_type="USER",
                    entity_id=user.id,
                    outcome="DENIED",
                    ip_address=ip_address,
                )
                return False, f"Account is temporarily locked. Try again in {remaining} minute(s).", None

            if not user.is_active:
                return False, "Account is disabled. Contact your administrator.", None

            if not verify_password(password, user.password_hash):
                user.failed_logins += 1
                if user.failed_logins >= self.MAX_FAILED_ATTEMPTS:
                    user.locked_until = now + timedelta(minutes=self.LOCKOUT_DURATION_MINUTES)
                    await db.commit()
                    audit_service.record_event(
                        organization_id=user.tenant_id,
                        actor_email=normalized_email,
                        action="ACCOUNT_LOCKED",
                        entity_type="USER",
                        entity_id=user.id,
                        outcome="SUCCESS",
                        ip_address=ip_address,
                        context={"consecutive_failures": user.failed_logins},
                    )
                    return False, f"Account locked due to {self.MAX_FAILED_ATTEMPTS} failed attempts.", None

                await db.commit()
                audit_service.record_event(
                    organization_id=user.tenant_id,
                    actor_email=normalized_email,
                    action="LOGIN_FAILED",
                    entity_type="USER",
                    entity_id=user.id,
                    outcome="FAILURE",
                    ip_address=ip_address,
                    context={"attempt": user.failed_logins},
                )
                return False, "Invalid email or password.", None

            # Reset failure counters
            user.failed_logins = 0
            user.locked_until = None
            user.last_login_at = now

            # Atomic concurrent session cap check (D-05)
            max_sessions = (
                tenant.max_sessions_per_user
                if tenant.max_sessions_per_user is not None
                else settings.AEGIS_MAX_SESSIONS_PER_USER
            )
            active_q = select(IamSession.session_id).where(
                IamSession.user_id == user.id,
                IamSession.is_revoked.is_(False),
                IamSession.expires_at > now,
            )
            if self._is_postgresql(db):
                active_q = active_q.with_for_update()
            active_sessions = list((await db.execute(active_q)).scalars().all())
            if len(active_sessions) >= max_sessions:
                await db.commit()
                audit_service.record_event(
                    organization_id=user.tenant_id,
                    actor_email=normalized_email,
                    action="SESSION_LIMIT_REACHED",
                    entity_type="SESSION",
                    entity_id=user.id,
                    outcome="DENIED",
                    ip_address=ip_address,
                    context={"active_sessions": len(active_sessions), "max_sessions": max_sessions},
                )
                return (
                    False,
                    f"Maximum active sessions ({max_sessions}) reached. Log out from another device first.",
                    {
                        "error_code": "SESSION_LIMIT_REACHED",
                        "active_session_count": str(len(active_sessions)),
                        "max_sessions": str(max_sessions),
                    },
                )

            session_id = str(uuid.uuid4())
            family_id = str(uuid.uuid4())
            raw_refresh = secrets.token_urlsafe(48)
            refresh_expires = now + timedelta(days=settings.AEGIS_REFRESH_TOKEN_EXPIRE_DAYS)

            db_session = IamSession(
                session_id=session_id,
                user_id=user.id,
                tenant_id=user.tenant_id,
                refresh_hash=hash_token(raw_refresh),
                family_id=family_id,
                client_type=normalized_client,
                created_at=now,
                last_rotated_at=now,
                expires_at=refresh_expires,
                is_revoked=False,
                ip_address=ip_address,
                user_agent=user_agent,
            )
            db.add(db_session)

            # Opportunistic bounded GC (D-06)
            await self._opportunistic_gc(db, user_id=user.id, now=now)
            await db.commit()

            try:
                user_roles = json.loads(user.roles or "[]")
            except Exception:
                user_roles = []

            access_token = create_access_token(
                subject=user.id,
                tenant_id=user.tenant_id,
                email=user.email,
                roles=user_roles,
                session_id=session_id,
            )
            csrf_token = compute_csrf_token(session_id, user.id)

            audit_service.record_event(
                organization_id=user.tenant_id,
                actor_email=user.email,
                action="LOGIN_SUCCESS",
                entity_type="SESSION",
                entity_id=session_id,
                outcome="SUCCESS",
                ip_address=ip_address,
                context={"client_type": normalized_client},
            )

            return True, "Login successful.", {
                "access_token": access_token,
                "refresh_token": raw_refresh,
                "session_id": session_id,
                "csrf_token": csrf_token,
                "user_id": user.id,
                "tenant_id": user.tenant_id,
                "client_type": normalized_client,
            }

    async def rotate_refresh_token(
        self,
        old_refresh_token: str,
        ip_address: str = "127.0.0.1",
        user_agent: Optional[str] = None,
    ) -> Tuple[bool, str, Optional[Dict[str, str]]]:
        """Rotate refresh token in DB. Detects reuse attacks and revokes entire family."""
        now = datetime.now(timezone.utc)
        old_hash = hash_token(old_refresh_token)

        async with self._session_factory() as db:
            record = (
                await db.execute(select(IamSession).where(IamSession.refresh_hash == old_hash))
            ).scalar_one_or_none()

            if record is None:
                return False, "Invalid or expired refresh token.", None

            if record.is_revoked:
                await db.execute(
                    update(IamSession)
                    .where(IamSession.family_id == record.family_id)
                    .values(
                        is_revoked=True,
                        revoked_at=now,
                        revoked_reason="REUSE_DETECTED",
                    )
                )
                await db.commit()
                audit_service.record_event(
                    organization_id=record.tenant_id,
                    actor_email="unknown",
                    action="REFRESH_TOKEN_REUSE_DETECTED",
                    entity_type="SESSION",
                    entity_id=record.session_id,
                    outcome="DENIED",
                    ip_address=ip_address,
                    context={"family_id": record.family_id},
                )
                return False, "Security violation: Refresh token reuse detected. Family revoked.", None

            if _ensure_utc(record.expires_at) <= now:
                return False, "Refresh token has expired.", None

            tenant = await db.get(IamTenant, record.tenant_id)
            if tenant is None or tenant.status != "ACTIVE":
                return False, "Tenant is suspended or inactive.", None

            user = await db.get(IamUser, record.user_id)
            if user is None or not user.is_active:
                return False, "User account is unavailable.", None

            # Mark rotated record revoked (retained for reuse detection until TTL)
            record.is_revoked = True
            record.revoked_at = now
            record.revoked_reason = "ROTATED"

            new_session_id = str(uuid.uuid4())
            new_raw_refresh = secrets.token_urlsafe(48)
            new_expires = now + timedelta(days=settings.AEGIS_REFRESH_TOKEN_EXPIRE_DAYS)

            new_session = IamSession(
                session_id=new_session_id,
                user_id=user.id,
                tenant_id=user.tenant_id,
                refresh_hash=hash_token(new_raw_refresh),
                family_id=record.family_id,
                client_type=record.client_type,
                created_at=record.created_at,
                last_rotated_at=now,
                expires_at=new_expires,
                is_revoked=False,
                ip_address=ip_address,
                user_agent=user_agent or record.user_agent,
            )
            db.add(new_session)

            await self._opportunistic_gc(db, user_id=user.id, now=now)
            await db.commit()

            try:
                user_roles = json.loads(user.roles or "[]")
            except Exception:
                user_roles = []

            new_access_token = create_access_token(
                subject=user.id,
                tenant_id=user.tenant_id,
                email=user.email,
                roles=user_roles,
                session_id=new_session_id,
            )
            csrf_token = compute_csrf_token(new_session_id, user.id)

            audit_service.record_event(
                organization_id=user.tenant_id,
                actor_email=user.email,
                action="TOKEN_ROTATED",
                entity_type="SESSION",
                entity_id=new_session_id,
                outcome="SUCCESS",
                ip_address=ip_address,
                context={"family_id": record.family_id},
            )

            return True, "Token rotated successfully.", {
                "access_token": new_access_token,
                "refresh_token": new_raw_refresh,
                "session_id": new_session_id,
                "csrf_token": csrf_token,
                "client_type": record.client_type,
            }

    async def revoke_token(
        self,
        token_str: str,
        actor_email: str = "operator",
        session_id: Optional[str] = None,
    ) -> None:
        """Persistently revoke an access token and its associated session family on logout."""
        now = datetime.now(timezone.utc)
        payload = decode_access_token(token_str)
        token_hash = hash_token(token_str)
        user_id = payload.sub if payload else "unknown"
        tenant_id = payload.tenant_id if payload else "unknown"
        expires_at = (
            datetime.fromtimestamp(payload.exp, tz=timezone.utc)
            if payload
            else now + timedelta(minutes=settings.AEGIS_ACCESS_TOKEN_EXPIRE_MINUTES)
        )
        effective_session_id = session_id or (payload.session_id if payload else None)

        async with self._session_factory() as db:
            existing = await db.get(IamRevokedToken, token_hash)
            if existing is None:
                db.add(
                    IamRevokedToken(
                        token_hash=token_hash,
                        user_id=user_id,
                        tenant_id=tenant_id,
                        revoked_at=now,
                        expires_at=expires_at,
                        revoked_by=actor_email,
                    )
                )

            if effective_session_id:
                sess = await db.get(IamSession, effective_session_id)
                if sess is not None:
                    await db.execute(
                        update(IamSession)
                        .where(IamSession.family_id == sess.family_id, IamSession.is_revoked.is_(False))
                        .values(is_revoked=True, revoked_at=now, revoked_reason="LOGOUT")
                    )

            await db.commit()

        audit_service.record_event(
            organization_id=tenant_id,
            actor_email=actor_email,
            action="TOKEN_REVOKED",
            entity_type="TOKEN",
            entity_id=effective_session_id,
            outcome="SUCCESS",
        )

    async def is_token_revoked(self, token_str: str) -> bool:
        """Check whether an access token hash is present in persistent revocation storage."""
        token_hash = hash_token(token_str)
        async with self._session_factory() as db:
            record = await db.get(IamRevokedToken, token_hash)
            return record is not None

    async def revoke_all_user_sessions(
        self,
        user_id: str,
        tenant_id: str,
        reason: str = "PASSWORD_RESET",
        actor_email: str = "system",
    ) -> int:
        """Revoke all active sessions for a user (used on password reset)."""
        now = datetime.now(timezone.utc)
        async with self._session_factory() as db:
            res = await db.execute(
                update(IamSession)
                .where(IamSession.user_id == user_id, IamSession.is_revoked.is_(False))
                .values(is_revoked=True, revoked_at=now, revoked_reason=reason)
            )
            await db.commit()
            count = res.rowcount or 0

        audit_service.record_event(
            organization_id=tenant_id,
            actor_email=actor_email,
            action="ALL_SESSIONS_REVOKED",
            entity_type="USER",
            entity_id=user_id,
            outcome="SUCCESS",
            context={"reason": reason, "revoked_count": count},
        )
        return count

    async def request_password_reset(self, email: str, ip_address: str = "127.0.0.1") -> str:
        """Generate a single-use password reset token with 15-minute expiration."""
        now = datetime.now(timezone.utc)
        normalized_email = email.lower().strip()
        async with self._session_factory() as db:
            user = (
                await db.execute(select(IamUser).where(IamUser.email == normalized_email))
            ).scalar_one_or_none()

        if user is None or not user.is_active:
            return ""

        raw_token = secrets.token_urlsafe(32)
        token_hash = hash_token(raw_token)
        expires_at = now + timedelta(minutes=self.RESET_TOKEN_EXPIRE_MINUTES)
        self._reset_tokens[token_hash] = PasswordResetRecord(
            token_hash=token_hash,
            user_id=user.id,
            tenant_id=user.tenant_id,
            email=user.email,
            expires_at=expires_at,
        )

        audit_service.record_event(
            organization_id=user.tenant_id,
            actor_email=user.email,
            action="PASSWORD_RESET_REQUESTED",
            entity_type="USER",
            entity_id=user.id,
            outcome="SUCCESS",
            ip_address=ip_address,
        )
        return raw_token

    async def confirm_password_reset(
        self,
        token: str,
        new_password: str,
        ip_address: str = "127.0.0.1",
    ) -> Tuple[bool, str]:
        """Consume single-use reset token, update password, and revoke all user sessions."""
        now = datetime.now(timezone.utc)
        token_hash = hash_token(token)
        record = self._reset_tokens.get(token_hash)

        if not record:
            return False, "Invalid or expired password reset token."
        if record.is_used:
            return False, "Reset token has already been used."
        if record.expires_at < now:
            return False, "Reset token has expired."

        valid, msg = validate_password_complexity(new_password)
        if not valid:
            return False, msg

        async with self._session_factory() as db:
            user = await db.get(IamUser, record.user_id)
            if user is None:
                return False, "Associated user account not found."

            record.is_used = True
            user.password_hash = hash_password(new_password)
            user.failed_logins = 0
            user.locked_until = None
            user.must_change_password = False

            await db.execute(
                update(IamSession)
                .where(IamSession.user_id == user.id, IamSession.is_revoked.is_(False))
                .values(is_revoked=True, revoked_at=now, revoked_reason="PASSWORD_RESET")
            )
            await db.commit()

        audit_service.record_event(
            organization_id=record.tenant_id,
            actor_email=record.email,
            action="PASSWORD_RESET_COMPLETED",
            entity_type="USER",
            entity_id=record.user_id,
            outcome="SUCCESS",
            ip_address=ip_address,
        )
        return True, "Password reset successfully. You may now log in with your new password."

    async def list_user_sessions(self, user_id: str, tenant_id: str) -> List[IamSession]:
        """Return active sessions strictly scoped to caller's user_id and tenant_id."""
        now = datetime.now(timezone.utc)
        async with self._session_factory() as db:
            await self._opportunistic_gc(db, user_id=user_id, now=now)
            await db.commit()
            rows = (
                await db.execute(
                    select(IamSession)
                    .where(
                        IamSession.user_id == user_id,
                        IamSession.tenant_id == tenant_id,
                        IamSession.is_revoked.is_(False),
                        IamSession.expires_at > now,
                    )
                    .order_by(IamSession.created_at.desc())
                )
            ).scalars().all()
            return list(rows)

    async def revoke_session(
        self,
        session_id: str,
        actor_user_id: str,
        actor_tenant_id: str,
        is_admin: bool = False,
        actor_email: str = "operator",
    ) -> Tuple[bool, int, str]:
        """Revoke a specific session if owned by actor or tenant admin."""
        now = datetime.now(timezone.utc)
        async with self._session_factory() as db:
            sess = await db.get(IamSession, session_id)
            if sess is None:
                return False, 404, "Session not found."
            if sess.tenant_id != actor_tenant_id:
                return False, 403, "Forbidden: Cross-tenant session revocation denied."
            if sess.user_id != actor_user_id and not is_admin:
                return False, 403, "Forbidden: Cannot revoke another user's session."

            reason = "ADMIN" if (is_admin and sess.user_id != actor_user_id) else "SELF"
            sess.is_revoked = True
            sess.revoked_at = now
            sess.revoked_reason = reason
            await db.commit()

        audit_service.record_event(
            organization_id=actor_tenant_id,
            actor_email=actor_email,
            action="SESSION_REVOKED",
            entity_type="SESSION",
            entity_id=session_id,
            outcome="SUCCESS",
            context={"reason": reason},
        )
        return True, 200, "Session revoked successfully."

    async def get_user_by_id(self, user_id: str) -> Optional[IamUser]:
        """Look up persistent user account by primary identifier."""
        async with self._session_factory() as db:
            return await db.get(IamUser, user_id)


# Global singleton IAM service instance
iam_service = IAMService()
