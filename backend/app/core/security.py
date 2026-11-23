"""AEGIS ONE — Cryptographic Security & Authentication Utilities.

Implements Argon2 / bcrypt password verification and JWT bearer token issuance.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional
import bcrypt
from jose import JWTError, jwt
from pydantic import BaseModel

from backend.app.core.config import settings


class TokenPayload(BaseModel):
    """Schema for validated JWT claims."""

    sub: str
    tenant_id: str
    email: str
    roles: list[str] = []
    exp: int
    iat: int
    type: str = "access"

    @property
    def organization_id(self) -> str:
        """Alias for tenant_id providing backwards compatibility across services."""
        return self.tenant_id



def hash_password(password: str) -> str:
    """Generate a secure cryptographic salt and hash using bcrypt."""
    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(password.encode("utf-8"), salt)
    return hashed.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plain-text password against a stored cryptographic hash."""
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
    except Exception:
        return False


def create_access_token(
    subject: str,
    tenant_id: str,
    email: str,
    roles: list[str],
    expires_delta: Optional[timedelta] = None,
) -> str:
    """Create a signed JWT access token with defined expiration and tenant claims."""
    now = datetime.now(timezone.utc)
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + timedelta(minutes=settings.AEGIS_ACCESS_TOKEN_EXPIRE_MINUTES)

    claims: Dict[str, Any] = {
        "sub": subject,
        "tenant_id": tenant_id,
        "email": email,
        "roles": roles,
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
        "type": "access",
        "iss": "aegis-one-auth",
    }

    encoded_jwt = jwt.encode(
        claims,
        settings.AEGIS_SECRET_KEY.get_secret_value(),
        algorithm=settings.AEGIS_ALGORITHM,
    )
    return encoded_jwt


def decode_access_token(token: str) -> Optional[TokenPayload]:
    """Decode and validate a JWT access token."""
    try:
        payload = jwt.decode(
            token,
            settings.AEGIS_SECRET_KEY.get_secret_value(),
            algorithms=[settings.AEGIS_ALGORITHM],
            issuer="aegis-one-auth",
        )
        return TokenPayload(**payload)
    except JWTError:
        return None
