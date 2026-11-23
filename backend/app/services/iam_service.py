"""AEGIS ONE — Identity & Access Management (IAM) Core Service.

Implements secure login, lockout counters, refresh token rotation, token revocation,
password reset token lifecycle, and audit trail recording.
"""

import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Set, Tuple

from backend.app.audit.service import audit_service
from backend.app.core.config import settings
from backend.app.core.password_policy import validate_password_complexity
from backend.app.core.rbac import RoleName
from backend.app.core.security import (
    create_access_token,
    hash_password,
    verify_password,
)


class UserAccount:
    """Internal user account data model for IAM service."""

    def __init__(
        self,
        id: str,
        organization_id: str,
        email: str,
        password_hash: str,
        roles: List[str],
        is_active: bool = True,
    ):
        self.id = id
        self.organization_id = organization_id
        self.email = email
        self.password_hash = password_hash
        self.roles = roles
        self.is_active = is_active
        self.failed_logins: int = 0
        self.locked_until: Optional[datetime] = None
        self.created_at: datetime = datetime.now(timezone.utc)


class RefreshTokenRecord:
    """Stores active and rotated refresh tokens for family reuse detection."""

    def __init__(
        self,
        token_hash: str,
        user_id: str,
        family_id: str,
        expires_at: datetime,
        is_revoked: bool = False,
    ):
        self.token_hash = token_hash
        self.user_id = user_id
        self.family_id = family_id
        self.expires_at = expires_at
        self.is_revoked = is_revoked


class PasswordResetRecord:
    """Stores cryptographically hashed single-use password reset tokens."""

    def __init__(self, token_hash: str, user_id: str, expires_at: datetime):
        self.token_hash = token_hash
        self.user_id = user_id
        self.expires_at = expires_at
        self.is_used: bool = False


class IAMService:
    """Comprehensive Identity & Access Management orchestrator."""

    MAX_FAILED_ATTEMPTS = 5
    LOCKOUT_DURATION_MINUTES = 15
    RESET_TOKEN_EXPIRE_MINUTES = 15

    def __init__(self):
        self._users: Dict[str, UserAccount] = {}
        self._refresh_tokens: Dict[str, RefreshTokenRecord] = {}
        self._reset_tokens: Dict[str, PasswordResetRecord] = {}
        self._revoked_access_tokens: Set[str] = set()

        # Seed initial Platform Owner
        self._seed_default_owner()

    def _seed_default_owner(self):
        """Seed initial Platform Owner with secure hashed password."""
        initial_hash = hash_password("AegisSecureAdmin2026!")
        admin_user = UserAccount(
            id="usr-00000000-0000-0000-0000-000000000001",
            organization_id="org-00000000-0000-0000-0000-000000000001",
            email="admin@aegis-one.com",
            password_hash=initial_hash,
            roles=[RoleName.PLATFORM_OWNER, RoleName.SECURITY_ADMIN],
            is_active=True,
        )
        self._users[admin_user.email] = admin_user

    def _hash_token(self, token: str) -> str:
        """Hash token using SHA-256 to prevent plain-text token storage."""
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def register_user(
        self,
        email: str,
        password: str,
        organization_id: str,
        roles: Optional[List[str]] = None,
        actor_email: str = "system",
    ) -> Tuple[bool, str, Optional[UserAccount]]:
        """Register a new user account subject to password policy validation."""
        if email.lower() in self._users:
            return False, "An account with this email already exists.", None

        # 1. Enforce password complexity
        valid, msg = validate_password_complexity(password)
        if not valid:
            return False, msg, None

        assigned_roles = roles if roles is not None else [RoleName.READ_ONLY_VIEWER]
        new_id = str(uuid.uuid4())
        hashed = hash_password(password)

        user = UserAccount(
            id=new_id,
            organization_id=organization_id,
            email=email.lower(),
            password_hash=hashed,
            roles=assigned_roles,
            is_active=True,
        )
        self._users[user.email] = user

        # Audit recording
        audit_service.record_event(
            organization_id=organization_id,
            actor_email=actor_email,
            action="USER_REGISTERED",
            entity_type="USER",
            entity_id=user.id,
            outcome="SUCCESS",
            context={"roles": assigned_roles, "target_email": user.email},
        )

        return True, "User registered successfully.", user

    def authenticate_user(
        self, email: str, password: str, ip_address: str = "127.0.0.1"
    ) -> Tuple[bool, str, Optional[Dict[str, str]]]:
        """Authenticate user credentials, enforce account lockout, and issue tokens."""
        now = datetime.now(timezone.utc)
        user = self._users.get(email.lower())

        if not user:
            # Generic error resisting account enumeration
            return False, "Invalid email or password.", None

        # 1. Check account lockout
        if user.locked_until and user.locked_until > now:
            remaining = int((user.locked_until - now).total_seconds() / 60) + 1
            audit_service.record_event(
                organization_id=user.organization_id,
                actor_email=email,
                action="LOGIN_BLOCKED_LOCKOUT",
                entity_type="USER",
                entity_id=user.id,
                outcome="DENIED",
                ip_address=ip_address,
            )
            return False, f"Account is temporarily locked. Try again in {remaining} minute(s).", None

        # 2. Check account active status
        if not user.is_active:
            return False, "Account is disabled. Contact your administrator.", None

        # 3. Verify password
        if not verify_password(password, user.password_hash):
            user.failed_logins += 1
            if user.failed_logins >= self.MAX_FAILED_ATTEMPTS:
                user.locked_until = now + timedelta(minutes=self.LOCKOUT_DURATION_MINUTES)
                audit_service.record_event(
                    organization_id=user.organization_id,
                    actor_email=email,
                    action="ACCOUNT_LOCKED",
                    entity_type="USER",
                    entity_id=user.id,
                    outcome="SUCCESS",
                    ip_address=ip_address,
                    context={"consecutive_failures": user.failed_logins},
                )
                return False, f"Account locked due to {self.MAX_FAILED_ATTEMPTS} failed attempts.", None

            audit_service.record_event(
                organization_id=user.organization_id,
                actor_email=email,
                action="LOGIN_FAILED",
                entity_type="USER",
                entity_id=user.id,
                outcome="FAILURE",
                ip_address=ip_address,
                context={"attempt": user.failed_logins},
            )
            return False, "Invalid email or password.", None

        # 4. Success: Reset failure counters
        user.failed_logins = 0
        user.locked_until = None

        # 5. Issue Access Token
        access_token = create_access_token(
            subject=user.id,
            tenant_id=user.organization_id,
            email=user.email,
            roles=user.roles,
        )

        # 6. Issue Rotating Refresh Token
        raw_refresh_token = secrets.token_urlsafe(48)
        refresh_hash = self._hash_token(raw_refresh_token)
        family_id = str(uuid.uuid4())
        refresh_expires = now + timedelta(days=settings.AEGIS_REFRESH_TOKEN_EXPIRE_DAYS)

        self._refresh_tokens[refresh_hash] = RefreshTokenRecord(
            token_hash=refresh_hash,
            user_id=user.id,
            family_id=family_id,
            expires_at=refresh_expires,
        )

        audit_service.record_event(
            organization_id=user.organization_id,
            actor_email=email,
            action="LOGIN_SUCCESS",
            entity_type="USER",
            entity_id=user.id,
            outcome="SUCCESS",
            ip_address=ip_address,
        )

        return True, "Login successful.", {
            "access_token": access_token,
            "refresh_token": raw_refresh_token,
            "user_id": user.id,
        }

    def rotate_refresh_token(
        self, old_refresh_token: str, ip_address: str = "127.0.0.1"
    ) -> Tuple[bool, str, Optional[Dict[str, str]]]:
        """Rotate refresh token. Detects token reuse and revokes compromised token family."""
        now = datetime.now(timezone.utc)
        old_hash = self._hash_token(old_refresh_token)
        record = self._refresh_tokens.get(old_hash)

        if not record:
            return False, "Invalid or expired refresh token.", None

        # Compromise detection: If an already-revoked token is used, revoke entire family
        if record.is_revoked:
            for rec in self._refresh_tokens.values():
                if rec.family_id == record.family_id:
                    rec.is_revoked = True
            audit_service.record_event(
                organization_id="system",
                actor_email="unknown",
                action="REFRESH_TOKEN_REUSE_DETECTED",
                entity_type="SESSION",
                outcome="DENIED",
                ip_address=ip_address,
                context={"family_id": record.family_id},
            )
            return False, "Security violation: Refresh token reuse detected. Family revoked.", None

        if record.expires_at < now:
            return False, "Refresh token has expired.", None

        # Revoke old token
        record.is_revoked = True

        # Find user
        user = next((u for u in self._users.values() if u.id == record.user_id), None)
        if not user or not user.is_active:
            return False, "User account is unavailable.", None

        # Issue new tokens in same family
        new_access_token = create_access_token(
            subject=user.id,
            tenant_id=user.organization_id,
            email=user.email,
            roles=user.roles,
        )

        new_raw_refresh = secrets.token_urlsafe(48)
        new_hash = self._hash_token(new_raw_refresh)
        new_expires = now + timedelta(days=settings.AEGIS_REFRESH_TOKEN_EXPIRE_DAYS)

        self._refresh_tokens[new_hash] = RefreshTokenRecord(
            token_hash=new_hash,
            user_id=user.id,
            family_id=record.family_id,
            expires_at=new_expires,
        )

        return True, "Token rotated successfully.", {
            "access_token": new_access_token,
            "refresh_token": new_raw_refresh,
        }

    def revoke_token(self, token_str: str, actor_email: str = "operator") -> None:
        """Revoke an active access token, blacklisting it from further use."""
        self._revoked_access_tokens.add(token_str)
        audit_service.record_event(
            organization_id="system",
            actor_email=actor_email,
            action="TOKEN_REVOKED",
            entity_type="TOKEN",
            outcome="SUCCESS",
        )

    def is_token_revoked(self, token_str: str) -> bool:
        """Check if an access token has been revoked."""
        return token_str in self._revoked_access_tokens

    def request_password_reset(self, email: str, ip_address: str = "127.0.0.1") -> str:
        """Generate a single-use password reset token with 15-minute expiration.

        Resists user enumeration: returns constant confirmation message.
        """
        now = datetime.now(timezone.utc)
        user = self._users.get(email.lower())
        token_out = ""

        if user and user.is_active:
            raw_token = secrets.token_urlsafe(32)
            token_hash = self._hash_token(raw_token)
            expires_at = now + timedelta(minutes=self.RESET_TOKEN_EXPIRE_MINUTES)

            self._reset_tokens[token_hash] = PasswordResetRecord(
                token_hash=token_hash, user_id=user.id, expires_at=expires_at
            )
            token_out = raw_token

            audit_service.record_event(
                organization_id=user.organization_id,
                actor_email=email,
                action="PASSWORD_RESET_REQUESTED",
                entity_type="USER",
                entity_id=user.id,
                outcome="SUCCESS",
                ip_address=ip_address,
            )

        return token_out

    def confirm_password_reset(
        self, token: str, new_password: str, ip_address: str = "127.0.0.1"
    ) -> Tuple[bool, str]:
        """Consume password reset token and update account password."""
        now = datetime.now(timezone.utc)
        token_hash = self._hash_token(token)
        record = self._reset_tokens.get(token_hash)

        if not record:
            return False, "Invalid or expired password reset token."

        if record.is_used:
            return False, "Reset token has already been used."

        if record.expires_at < now:
            return False, "Reset token has expired."

        # Validate new password complexity
        valid, msg = validate_password_complexity(new_password)
        if not valid:
            return False, msg

        user = next((u for u in self._users.values() if u.id == record.user_id), None)
        if not user:
            return False, "Associated user account not found."

        # Mark token used
        record.is_used = True

        # Update password
        user.password_hash = hash_password(new_password)
        user.failed_logins = 0
        user.locked_until = None

        audit_service.record_event(
            organization_id=user.organization_id,
            actor_email=user.email,
            action="PASSWORD_RESET_COMPLETED",
            entity_type="USER",
            entity_id=user.id,
            outcome="SUCCESS",
            ip_address=ip_address,
        )

        return True, "Password reset successfully. You may now log in with your new password."

    def get_user_by_id(self, user_id: str) -> Optional[UserAccount]:
        """Look up user account by primary identifier."""
        return next((u for u in self._users.values() if u.id == user_id), None)


# Global singleton IAM service instance
iam_service = IAMService()
