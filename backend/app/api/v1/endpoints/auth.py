"""AEGIS ONE — Authentication & Identity Endpoints (Phase 10.1B).

Implements persistent tenant-validated login, admin/invite-controlled registration,
logout with session/token revocation, HttpOnly cookie + CSRF refresh rotation,
password reset with full session revocation, and user session management.
"""

from __future__ import annotations

import hmac
import json
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, EmailStr, Field

from backend.app.core.config import settings
from backend.app.core.errors import create_problem_details
from backend.app.core.rate_limit import rate_limit_auth_login, rate_limit_auth_sensitive
from backend.app.core.rbac import PermissionCode, RoleName, get_permissions_for_roles
from backend.app.core.security import TokenPayload, decode_access_token
from backend.app.services.iam_service import iam_service

router = APIRouter()
security_bearer = HTTPBearer(auto_error=False)

REFRESH_COOKIE_NAME = "aegis_refresh_token"
CSRF_COOKIE_NAME = "aegis_csrf"
REFRESH_COOKIE_PATH = "/api/v1/auth"
CSRF_COOKIE_PATH = "/"
API_CLIENT_TYPES = {"api", "cli", "sensor"}


# --- Request & Response Schemas ---


class LoginRequest(BaseModel):
    email: EmailStr = Field(description="Operator login email")
    password: str = Field(min_length=8, description="Operator password")


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: Optional[str] = None
    refresh_token_in_cookie: bool = True
    token_type: str = "bearer"
    expires_in_minutes: int
    user_id: str
    tenant_id: str
    roles: List[str]
    permissions: List[str]


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str
    organization_id: str = Field(default="")
    roles: Optional[List[str]] = None
    invite_token: Optional[str] = None


class RegisterResponse(BaseModel):
    message: str
    user_id: str
    tenant_id: str
    email: str
    roles: List[str]


class RefreshRequest(BaseModel):
    refresh_token: Optional[str] = None


class RefreshResponse(BaseModel):
    access_token: str
    refresh_token: Optional[str] = None
    refresh_token_in_cookie: bool = True
    token_type: str = "bearer"


class PasswordResetRequest(BaseModel):
    email: EmailStr


class PasswordResetConfirmRequest(BaseModel):
    token: str
    new_password: str


class StatusResponse(BaseModel):
    message: str


class SessionRecoveryRevokeRequest(BaseModel):
    challenge_token: str = Field(min_length=16, description="Single-use recovery challenge token")
    session_id: str = Field(min_length=1, description="Explicitly selected session ID to revoke")


class SessionRecoveryRevokeResponse(BaseModel):
    message: str
    revoked_session_id: str


class UserProfileResponse(BaseModel):
    id: str
    tenant_id: str
    email: str
    roles: List[str]
    permissions: List[str]
    is_active: bool


class SessionSummary(BaseModel):
    session_id: str
    client_type: str
    created_at: datetime
    last_rotated_at: datetime
    expires_at: datetime
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    is_current: bool = False


class SessionListResponse(BaseModel):
    total_sessions: int
    sessions: List[SessionSummary]


def _resolve_client_type(request: Request) -> str:
    header_val = request.headers.get("X-AEGIS-Client", "").lower().strip()
    if header_val in API_CLIENT_TYPES:
        return header_val
    return "browser"


def _set_refresh_cookies(
    response: Response,
    refresh_token: str,
    csrf_token: str,
    expires_at: Optional[datetime] = None,
) -> None:
    is_prod = settings.AEGIS_ENV == "production"
    max_age = settings.AEGIS_REFRESH_TOKEN_EXPIRE_DAYS * 86400
    cookie_expires = expires_at or (datetime.now(timezone.utc) + timedelta(seconds=max_age))
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=refresh_token,
        httponly=True,
        secure=is_prod,
        samesite="strict",
        path=REFRESH_COOKIE_PATH,
        max_age=max_age,
        expires=cookie_expires,
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,
        secure=is_prod,
        samesite="strict",
        path=CSRF_COOKIE_PATH,
        max_age=max_age,
        expires=cookie_expires,
    )


def _clear_refresh_cookies(response: Response) -> None:
    response.delete_cookie(key=REFRESH_COOKIE_NAME, path=REFRESH_COOKIE_PATH)
    response.delete_cookie(key=CSRF_COOKIE_NAME, path=CSRF_COOKIE_PATH)


# --- Authentication Dependency ---


async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security_bearer),
) -> TokenPayload:
    """Dependency validating the incoming Bearer JWT access token and persistent revocation state."""
    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Bearer authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    raw_token = credentials.credentials

    if await iam_service.is_token_revoked(raw_token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token has been revoked. Please re-authenticate.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    payload = decode_access_token(raw_token)
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid, expired, or malformed authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return payload


# --- API Routes ---


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Authenticate Operator",
    tags=["Authentication"],
    dependencies=[Depends(rate_limit_auth_login)],
)
async def login(payload: LoginRequest, request: Request, response: Response) -> TokenResponse | JSONResponse:
    """Verify credentials, enforce active tenant & atomic session cap, and issue tokens."""
    client_ip = request.client.host if request.client else "127.0.0.1"
    user_agent = request.headers.get("User-Agent")
    client_type = _resolve_client_type(request)
    existing_refresh = request.cookies.get(REFRESH_COOKIE_NAME) if client_type == "browser" else None

    success, msg, tokens = await iam_service.authenticate_user(
        email=payload.email,
        password=payload.password,
        ip_address=client_ip,
        user_agent=user_agent,
        client_type=client_type,
        existing_refresh_token=existing_refresh,
    )

    if not success or not tokens:
        if tokens and tokens.get("error_code") == "SESSION_LIMIT_REACHED":
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={
                    "detail": msg,
                    "error_code": "SESSION_LIMIT_REACHED",
                    "recovery_challenge_token": tokens.get("recovery_challenge_token"),
                    "recovery_expires_at": tokens.get("recovery_expires_at"),
                    "eligible_sessions": tokens.get("eligible_sessions", []),
                },
            )
        if "locked" in msg.lower() or "suspended" in msg.lower():
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=msg,
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=msg,
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = await iam_service.get_user_by_id(tokens["user_id"])
    try:
        roles = json.loads(user.roles or "[]") if user else []
    except Exception:
        roles = []
    permissions = sorted(list(get_permissions_for_roles(roles)))

    if client_type == "browser":
        expires_at = datetime.fromisoformat(tokens["expires_at"]) if tokens.get("expires_at") else None
        _set_refresh_cookies(response, tokens["refresh_token"], tokens["csrf_token"], expires_at=expires_at)
        refresh_out: Optional[str] = None
        in_cookie = True
    else:
        refresh_out = tokens["refresh_token"]
        in_cookie = False

    return TokenResponse(
        access_token=tokens["access_token"],
        refresh_token=refresh_out,
        refresh_token_in_cookie=in_cookie,
        token_type="bearer",  # nosec B106 - OAuth2 RFC 6750 standard token type identifier, not a secret  # noqa: S106
        expires_in_minutes=settings.AEGIS_ACCESS_TOKEN_EXPIRE_MINUTES,
        user_id=tokens["user_id"],
        tenant_id=tokens["tenant_id"],
        roles=roles,
        permissions=permissions,
    )


@router.post(
    "/register",
    response_model=RegisterResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register New User (Admin or Invitation Controlled)",
    tags=["Authentication"],
)
async def register(
    payload: RegisterRequest,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_bearer),
) -> RegisterResponse:
    """Register an account via an admin JWT (users:manage) or a single-use invitation token."""
    if payload.invite_token:
        success, msg, user = await iam_service.register_user(
            email=payload.email,
            password=payload.password,
            organization_id=payload.organization_id,
            roles=None,
            actor_email="invite",
            invite_token=payload.invite_token,
        )
    else:
        if credentials is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Not authenticated",
            )
        caller = await get_current_user(credentials)
        caller_perms = get_permissions_for_roles(caller.roles)
        if PermissionCode.USERS_MANAGE not in caller_perms:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: Insufficient privileges. Required permission: 'users:manage'.",
            )
        target_org = (
            payload.organization_id
            if RoleName.PLATFORM_OWNER in caller.roles and payload.organization_id
            else caller.tenant_id
        )
        success, msg, user = await iam_service.register_user(
            email=payload.email,
            password=payload.password,
            organization_id=target_org,
            roles=payload.roles,
            actor_email=caller.email,
        )

    if not success or not user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=msg,
        )

    try:
        user_roles = json.loads(user.roles or "[]")
    except Exception:
        user_roles = []

    return RegisterResponse(
        message=msg,
        user_id=user.id,
        tenant_id=user.tenant_id,
        email=user.email,
        roles=user_roles,
    )


@router.post(
    "/logout",
    response_model=StatusResponse,
    summary="Revoke Active Session Token",
    tags=["Authentication"],
)
async def logout(
    response: Response,
    current_user: TokenPayload = Depends(get_current_user),
    credentials: HTTPAuthorizationCredentials = Depends(security_bearer),
) -> StatusResponse:
    """Revoke the current access token and invalidate its session family."""
    if credentials and credentials.credentials:
        await iam_service.revoke_token(
            credentials.credentials,
            actor_email=current_user.email,
            session_id=current_user.session_id,
        )
    _clear_refresh_cookies(response)
    return StatusResponse(message="Logged out successfully. Token and session have been revoked.")


@router.post(
    "/refresh",
    response_model=RefreshResponse,
    summary="Rotate Refresh Token",
    tags=["Authentication"],
    dependencies=[Depends(rate_limit_auth_sensitive)],
)
async def refresh_token_route(
    request: Request,
    response: Response,
    payload: Optional[RefreshRequest] = Body(default=None),
) -> RefreshResponse:
    """Rotate an active refresh token. Enforces Double Submit CSRF on browser cookies."""
    client_ip = request.client.host if request.client else "127.0.0.1"
    user_agent = request.headers.get("User-Agent")
    client_type = _resolve_client_type(request)

    if client_type in API_CLIENT_TYPES:
        raw_refresh = payload.refresh_token if payload else None
        if not raw_refresh:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing refresh token.",
                headers={"WWW-Authenticate": "Bearer"},
            )
    else:
        raw_refresh = request.cookies.get(REFRESH_COOKIE_NAME)
        if not raw_refresh:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing refresh cookie.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        csrf_cookie = request.cookies.get(CSRF_COOKIE_NAME, "")
        csrf_header = request.headers.get("X-CSRF-Token", "")
        if not csrf_cookie or not csrf_header or not hmac.compare_digest(csrf_cookie, csrf_header):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="CSRF validation failed.",
            )

    success, msg, tokens = await iam_service.rotate_refresh_token(
        old_refresh_token=raw_refresh,
        ip_address=client_ip,
        user_agent=user_agent,
    )

    if not success or not tokens:
        if client_type == "browser":
            problem = create_problem_details(
                request=request,
                title=msg,
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=msg,
                error_code="UNAUTHORIZED",
            )
            err_response = JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content=problem,
                headers={"WWW-Authenticate": "Bearer"},
            )
            _clear_refresh_cookies(err_response)
            return err_response  # type: ignore[return-value]
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=msg,
            headers={"WWW-Authenticate": "Bearer"},
        )

    if tokens.get("client_type") == "browser":
        expires_at = datetime.fromisoformat(tokens["expires_at"]) if tokens.get("expires_at") else None
        _set_refresh_cookies(response, tokens["refresh_token"], tokens["csrf_token"], expires_at=expires_at)
        refresh_out: Optional[str] = None
        in_cookie = True
    else:
        refresh_out = tokens["refresh_token"]
        in_cookie = False

    return RefreshResponse(
        access_token=tokens["access_token"],
        refresh_token=refresh_out,
        refresh_token_in_cookie=in_cookie,
        token_type="bearer",  # nosec B106 - OAuth2 RFC 6750 standard token type identifier, not a secret  # noqa: S106
    )


@router.post(
    "/password-reset/request",
    response_model=StatusResponse,
    summary="Request Password Reset Token",
    tags=["Authentication"],
    dependencies=[Depends(rate_limit_auth_sensitive)],
)
async def request_password_reset(payload: PasswordResetRequest, request: Request) -> StatusResponse:
    """Request a password reset token. Resists user enumeration by returning a constant response."""
    client_ip = request.client.host if request.client else "127.0.0.1"
    await iam_service.request_password_reset(email=payload.email, ip_address=client_ip)
    return StatusResponse(
        message="If an account exists for this email, password reset instructions have been dispatched."
    )


@router.post(
    "/password-reset/confirm",
    response_model=StatusResponse,
    summary="Confirm Password Reset",
    tags=["Authentication"],
    dependencies=[Depends(rate_limit_auth_sensitive)],
)
async def confirm_password_reset(payload: PasswordResetConfirmRequest, request: Request) -> StatusResponse:
    """Consume single-use password reset token, update password, and revoke all user sessions."""
    client_ip = request.client.host if request.client else "127.0.0.1"
    success, msg = await iam_service.confirm_password_reset(
        token=payload.token, new_password=payload.new_password, ip_address=client_ip
    )

    if not success:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=msg,
        )

    return StatusResponse(message=msg)


@router.get(
    "/me",
    response_model=UserProfileResponse,
    summary="Get Current User Profile & Permissions",
    tags=["Authentication"],
)
async def get_my_profile(
    current_user: TokenPayload = Depends(get_current_user),
) -> UserProfileResponse:
    """Retrieve identity, assigned roles, and granular permissions for the authenticated operator."""
    permissions = sorted(list(get_permissions_for_roles(current_user.roles)))
    return UserProfileResponse(
        id=current_user.sub,
        tenant_id=current_user.tenant_id,
        email=current_user.email,
        roles=current_user.roles,
        permissions=permissions,
        is_active=True,
    )


@router.get(
    "/sessions",
    response_model=SessionListResponse,
    summary="List Active User Sessions",
    tags=["Authentication"],
)
async def list_my_sessions(
    current_user: TokenPayload = Depends(get_current_user),
) -> SessionListResponse:
    """Return active sessions strictly scoped to the authenticated caller."""
    sessions = await iam_service.list_user_sessions(
        user_id=current_user.sub,
        tenant_id=current_user.tenant_id,
    )
    items = [
        SessionSummary(
            session_id=s.session_id,
            client_type=s.client_type,
            created_at=s.created_at,
            last_rotated_at=s.last_rotated_at,
            expires_at=s.expires_at,
            ip_address=s.ip_address,
            user_agent=s.user_agent,
            is_current=(s.session_id == current_user.session_id),
        )
        for s in sessions
    ]
    return SessionListResponse(total_sessions=len(items), sessions=items)


@router.delete(
    "/sessions/{session_id}",
    response_model=StatusResponse,
    summary="Revoke Specific Session",
    tags=["Authentication"],
)
async def revoke_my_session(
    session_id: str,
    response: Response,
    current_user: TokenPayload = Depends(get_current_user),
) -> StatusResponse:
    """Revoke a specific session owned by the caller (or any tenant session by Tenant Admin)."""
    is_admin = PermissionCode.USERS_MANAGE in get_permissions_for_roles(current_user.roles)
    ok, code, msg = await iam_service.revoke_session(
        session_id=session_id,
        actor_user_id=current_user.sub,
        actor_tenant_id=current_user.tenant_id,
        is_admin=is_admin,
        actor_email=current_user.email,
    )
    if not ok:
        raise HTTPException(status_code=code, detail=msg)
    if session_id == current_user.session_id:
        _clear_refresh_cookies(response)
    return StatusResponse(message=msg)


@router.post(
    "/session-recovery/revoke",
    response_model=SessionRecoveryRevokeResponse,
    summary="Revoke Single Session via Recovery Challenge",
    tags=["Authentication"],
    dependencies=[Depends(rate_limit_auth_sensitive)],
)
async def revoke_session_via_recovery(
    payload: SessionRecoveryRevokeRequest,
    request: Request,
) -> SessionRecoveryRevokeResponse:
    """Atomically consume a single-use recovery challenge and revoke one owned session."""
    ip_address = request.client.host if request.client else None
    ok, code, msg = await iam_service.consume_recovery_challenge_and_revoke_session(
        challenge_token=payload.challenge_token,
        session_id=payload.session_id,
        ip_address=ip_address,
    )
    if not ok:
        raise HTTPException(status_code=code, detail=msg)
    return SessionRecoveryRevokeResponse(
        message=msg,
        revoked_session_id=payload.session_id,
    )
