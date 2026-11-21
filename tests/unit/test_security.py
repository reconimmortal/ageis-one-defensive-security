"""Unit tests for Cryptographic Security & Password Hashing."""

from backend.app.core.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)


def test_password_hashing_and_verification():
    """Verify password hashing with bcrypt salt generation and verification."""
    password = "SuperSecurePassword2026!"
    hashed = hash_password(password)

    assert hashed != password
    assert verify_password(password, hashed) is True
    assert verify_password("WrongPassword123!", hashed) is False


def test_jwt_access_token_creation_and_decoding():
    """Verify creation and decoding of signed JWT access tokens with claims."""
    token = create_access_token(
        subject="usr-test-01",
        tenant_id="org-test-01",
        email="operator@aegis-one.local",
        roles=["SecurityAnalyst"],
    )
    assert isinstance(token, str)

    payload = decode_access_token(token)
    assert payload is not None
    assert payload.sub == "usr-test-01"
    assert payload.tenant_id == "org-test-01"
    assert payload.email == "operator@aegis-one.local"
    assert payload.roles == ["SecurityAnalyst"]
    assert payload.type == "access"


def test_tampered_token_is_rejected():
    """Verify that an altered JWT token fails signature verification."""
    token = create_access_token(
        subject="usr-test-01",
        tenant_id="org-test-01",
        email="operator@aegis-one.local",
        roles=["SecurityAnalyst"],
    )
    tampered_token = token[:-4] + "ABCD"
    assert decode_access_token(tampered_token) is None
