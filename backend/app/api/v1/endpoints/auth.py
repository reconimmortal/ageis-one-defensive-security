"""AEGIS ONE — Authentication & Identity Endpoints.

Implements baseline user login, credential verification, and user profile retrieval.
"""

from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, EmailStr, Field

from backend.app.core.security import (
    TokenPayload,
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)

router = APIRouter()
security_bearer = HTTPBearer(auto_error=False)

# In-memory baseline user store for Phase 3 bootstrap verification
# (Real database user authentication wired in Phase 4)
SEED_PASSWORD_HASH = hash_password("AegisSecureAdmin2026!")
MOCK_USERS_DB = {
    "admin@aegis-one.com": {
        "id": "usr-00000000-0000-0000-0000-000000000001",
        "tenant_id": "org-00000000-0000-0000-0000-000000000001",
        "email": "admin@aegis-one.com",
        "password_hash": SEED_PASSWORD_HASH,
        "roles": ["SuperAdmin", "SecurityAnalyst"],
        "is_active": True,
    }
}


class LoginRequest(BaseModel):
    email: EmailStr = Field(description="Operator login email")
    password: str = Field(min_length=8, description="Operator password")


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in_minutes: int
    user_id: str
    roles: List[str]


class UserProfileResponse(BaseModel):
    id: str
    tenant_id: str
    email: str
    roles: List[str]
    is_active: bool


async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security_bearer),
) -> TokenPayload:
    """Dependency validating the incoming Bearer JWT access token."""
    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Bearer authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    payload = decode_access_token(credentials.credentials)
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid, expired, or malformed authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return payload


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Authenticate User",
    tags=["Authentication"],
)
async def login(payload: LoginRequest) -> TokenResponse:
    """Verify operator credentials and issue a signed access token."""
    user = MOCK_USERS_DB.get(payload.email)
    if not user or not verify_password(payload.password, user["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user["is_active"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is deactivated. Contact platform administrator.",
        )

    token = create_access_token(
        subject=user["id"],
        tenant_id=user["tenant_id"],
        email=user["email"],
        roles=user["roles"],
    )

    return TokenResponse(
        access_token=token,
        token_type="bearer",
        expires_in_minutes=30,
        user_id=user["id"],
        roles=user["roles"],
    )


@router.get(
    "/me",
    response_model=UserProfileResponse,
    summary="Get Current User Profile",
    tags=["Authentication"],
)
async def get_my_profile(
    current_user: TokenPayload = Depends(get_current_user),
) -> UserProfileResponse:
    """Retrieve identity and roles for the currently authenticated operator."""
    return UserProfileResponse(
        id=current_user.sub,
        tenant_id=current_user.tenant_id,
        email=current_user.email,
        roles=current_user.roles,
        is_active=True,
    )
