"""AEGIS ONE — Authentication & Identity Endpoints.

Implements secure login, logout, registration, password reset, refresh token rotation,
and user profile retrieval with granular RBAC permissions.
"""

from typing import List, Optional, Set
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, EmailStr, Field

from backend.app.core.rbac import get_permissions_for_roles
from backend.app.core.security import TokenPayload, decode_access_token
from backend.app.services.iam_service import iam_service

router = APIRouter()
security_bearer = HTTPBearer(auto_error=False)


# --- Request & Response Schemas ---

class LoginRequest(BaseModel):
    email: EmailStr = Field(description="Operator login email")
    password: str = Field(min_length=8, description="Operator password")


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in_minutes: int
    user_id: str
    roles: List[str]
    permissions: List[str]


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str
    organization_id: str
    roles: Optional[List[str]] = None


class RegisterResponse(BaseModel):
    message: str
    user_id: str
    email: str
    roles: List[str]


class RefreshRequest(BaseModel):
    refresh_token: str


class RefreshResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class PasswordResetRequest(BaseModel):
    email: EmailStr


class PasswordResetConfirmRequest(BaseModel):
    token: str
    new_password: str


class StatusResponse(BaseModel):
    message: str


class UserProfileResponse(BaseModel):
    id: str
    tenant_id: str
    email: str
    roles: List[str]
    permissions: List[str]
    is_active: bool


# --- Authentication Dependency ---

async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security_bearer),
) -> TokenPayload:
    """Dependency validating the incoming Bearer JWT access token and revocation state."""
    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Bearer authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    raw_token = credentials.credentials

    # 1. Check revocation blacklist
    if iam_service.is_token_revoked(raw_token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token has been revoked. Please re-authenticate.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # 2. Decode and validate signature/expiration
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
)
async def login(payload: LoginRequest, request: Request) -> TokenResponse:
    """Verify operator credentials, check lockout status, and issue access & refresh tokens."""
    client_ip = request.client.host if request.client else "127.0.0.1"
    success, msg, tokens = iam_service.authenticate_user(
        email=payload.email, password=payload.password, ip_address=client_ip
    )

    if not success or not tokens:
        if "locked" in msg.lower():
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=msg,
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=msg,
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = iam_service.get_user_by_id(tokens["user_id"])
    roles = user.roles if user else []
    permissions = sorted(list(get_permissions_for_roles(roles)))

    return TokenResponse(
        access_token=tokens["access_token"],
        refresh_token=tokens["refresh_token"],
        token_type="bearer",
        expires_in_minutes=30,
        user_id=tokens["user_id"],
        roles=roles,
        permissions=permissions,
    )


@router.post(
    "/register",
    response_model=RegisterResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register New User",
    tags=["Authentication"],
)
async def register(payload: RegisterRequest) -> RegisterResponse:
    """Register an account subject to password complexity validation."""
    success, msg, user = iam_service.register_user(
        email=payload.email,
        password=payload.password,
        organization_id=payload.organization_id,
        roles=payload.roles,
    )

    if not success or not user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=msg,
        )

    return RegisterResponse(
        message=msg,
        user_id=user.id,
        email=user.email,
        roles=user.roles,
    )


@router.post(
    "/logout",
    response_model=StatusResponse,
    summary="Revoke Active Session Token",
    tags=["Authentication"],
)
async def logout(
    current_user: TokenPayload = Depends(get_current_user),
    credentials: HTTPAuthorizationCredentials = Depends(security_bearer),
) -> StatusResponse:
    """Revoke the current access token and invalidate session."""
    if credentials and credentials.credentials:
        iam_service.revoke_token(credentials.credentials, actor_email=current_user.email)
    return StatusResponse(message="Logged out successfully. Token has been revoked.")


@router.post(
    "/refresh",
    response_model=RefreshResponse,
    summary="Rotate Refresh Token",
    tags=["Authentication"],
)
async def refresh_token_route(payload: RefreshRequest, request: Request) -> RefreshResponse:
    """Rotate an active refresh token and issue fresh credentials. Detects reuse attacks."""
    client_ip = request.client.host if request.client else "127.0.0.1"
    success, msg, tokens = iam_service.rotate_refresh_token(
        old_refresh_token=payload.refresh_token, ip_address=client_ip
    )

    if not success or not tokens:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=msg,
            headers={"WWW-Authenticate": "Bearer"},
        )

    return RefreshResponse(
        access_token=tokens["access_token"],
        refresh_token=tokens["refresh_token"],
        token_type="bearer",
    )


@router.post(
    "/password-reset/request",
    response_model=StatusResponse,
    summary="Request Password Reset Token",
    tags=["Authentication"],
)
async def request_password_reset(payload: PasswordResetRequest, request: Request) -> StatusResponse:
    """Request a password reset token. Resists user enumeration by returning a constant response."""
    client_ip = request.client.host if request.client else "127.0.0.1"
    token = iam_service.request_password_reset(email=payload.email, ip_address=client_ip)
    # In automated testing / dev, if token is generated it's logged; in prod dispatched via email
    return StatusResponse(
        message="If an account exists for this email, password reset instructions have been dispatched."
    )


@router.post(
    "/password-reset/confirm",
    response_model=StatusResponse,
    summary="Confirm Password Reset",
    tags=["Authentication"],
)
async def confirm_password_reset(
    payload: PasswordResetConfirmRequest, request: Request
) -> StatusResponse:
    """Consume single-use password reset token and update account password."""
    client_ip = request.client.host if request.client else "127.0.0.1"
    success, msg = iam_service.confirm_password_reset(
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
