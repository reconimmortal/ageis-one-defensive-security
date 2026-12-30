"""AEGIS ONE — Phase 10.1B Tenant & Session Context Middleware.

Validates JWT claims against persistent revocation, session, and tenant registry
state on authenticated requests and injects validated TenantContext into request.state.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Callable, Optional

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.middleware.base import BaseHTTPMiddleware

from backend.app.core.security import TokenPayload, decode_access_token, hash_token
from backend.app.db.models.iam_orm import IamRevokedToken, IamSession, IamTenant
from backend.app.db.session import AsyncSessionLocal


class TenantContext(BaseModel):
    """Server-validated tenant context injected into request.state.tenant."""

    tenant_id: str
    status: str
    plan_tier: str
    max_sessions_per_user: Optional[int] = None


class TenantValidationError(Exception):
    """Raised when token revocation, session, or tenant validation fails."""

    def __init__(self, status_code: int, error_code: str, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.error_code = error_code
        self.detail = detail


def _ensure_utc(dt: datetime) -> datetime:
    """Normalize naive datetimes (e.g. from SQLite) to UTC-aware."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


async def resolve_active_tenant_and_session(
    db: AsyncSession,
    raw_token: str,
    payload: TokenPayload,
) -> TenantContext:
    """Validate token revocation, optional session state, and active tenant registry."""
    token_hash = hash_token(raw_token)
    revoked = await db.get(IamRevokedToken, token_hash)
    if revoked is not None:
        raise TenantValidationError(
            status_code=401,
            error_code="TOKEN_REVOKED",
            detail="Authentication token has been revoked. Please re-authenticate.",
        )

    if payload.session_id is not None:
        session = await db.get(IamSession, payload.session_id)
        now = datetime.now(timezone.utc)
        if (
            session is None
            or session.is_revoked
            or session.user_id != payload.sub
            or session.tenant_id != payload.tenant_id
        ):
            raise TenantValidationError(
                status_code=401,
                error_code="SESSION_REVOKED",
                detail="Session is invalid or has been revoked.",
            )
        if _ensure_utc(session.expires_at) <= now:
            raise TenantValidationError(
                status_code=401,
                error_code="SESSION_EXPIRED",
                detail="Session has expired. Please re-authenticate.",
            )

    tenant = await db.get(IamTenant, payload.tenant_id)
    if tenant is None:
        raise TenantValidationError(
            status_code=401,
            error_code="UNKNOWN_TENANT",
            detail="Tenant does not exist.",
        )
    if tenant.status != "ACTIVE":
        raise TenantValidationError(
            status_code=403,
            error_code="TENANT_SUSPENDED",
            detail="Tenant is suspended or inactive.",
        )

    return TenantContext(
        tenant_id=tenant.id,
        status=tenant.status,
        plan_tier=tenant.plan_tier,
        max_sessions_per_user=tenant.max_sessions_per_user,
    )


class TenantContextMiddleware(BaseHTTPMiddleware):
    """Validates Bearer tokens against persistent IAM tables and injects request.state.tenant."""

    def __init__(self, app, session_factory: Optional[Callable[[], AsyncSession]] = None):
        super().__init__(app)
        self._session_factory = session_factory or AsyncSessionLocal

    async def dispatch(self, request: Request, call_next) -> Response:
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return await call_next(request)

        raw_token = auth_header[7:].strip()
        if not raw_token:
            return JSONResponse(
                status_code=401,
                content={
                    "status": 401,
                    "error_code": "UNAUTHORIZED",
                    "detail": "Missing Bearer authentication token.",
                },
            )

        payload = decode_access_token(raw_token)
        if payload is None:
            return JSONResponse(
                status_code=401,
                content={
                    "status": 401,
                    "error_code": "UNAUTHORIZED",
                    "detail": "Invalid, expired, or malformed authentication token.",
                },
            )

        try:
            async with self._session_factory() as db:
                tenant_ctx = await resolve_active_tenant_and_session(db, raw_token, payload)
        except TenantValidationError as exc:
            return JSONResponse(
                status_code=exc.status_code,
                content={
                    "status": exc.status_code,
                    "error_code": exc.error_code,
                    "detail": exc.detail,
                },
            )

        request.state.tenant = tenant_ctx
        request.state.token_payload = payload
        return await call_next(request)
