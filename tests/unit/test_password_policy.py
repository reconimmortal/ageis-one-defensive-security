"""Unit tests for NIST SP 800-63B Password Complexity Validator."""

from backend.app.core.password_policy import validate_password_complexity


def test_password_policy_accepts_strong_password():
    """Verify strong passwords satisfying all complexity criteria are accepted."""
    valid, msg = validate_password_complexity("CyberDefense2026!#Strong")
    assert valid is True
    assert "satisfies" in msg.lower()


def test_password_policy_rejects_short_password():
    """Verify passwords shorter than 12 characters are rejected."""
    valid, msg = validate_password_complexity("Short1!Aa")
    assert valid is False
    assert "at least 12 characters" in msg


def test_password_policy_rejects_missing_uppercase():
    """Verify passwords without uppercase letters are rejected."""
    valid, msg = validate_password_complexity("defense_only_2026!")
    assert valid is False
    assert "uppercase" in msg


def test_password_policy_rejects_missing_lowercase():
    """Verify passwords without lowercase letters are rejected."""
    valid, msg = validate_password_complexity("DEFENSE_ONLY_2026!")
    assert valid is False
    assert "lowercase" in msg


def test_password_policy_rejects_missing_digit():
    """Verify passwords without numerical digits are rejected."""
    valid, msg = validate_password_complexity("DefenseOnlySpecial!")
    assert valid is False
    assert "numerical digit" in msg


def test_password_policy_rejects_missing_special_char():
    """Verify passwords without special characters are rejected."""
    valid, msg = validate_password_complexity("DefenseOnly20261234")
    assert valid is False
    assert "special character" in msg


def test_password_policy_rejects_common_weak_passwords():
    """Verify common weak passwords are unconditionally rejected."""
    valid, msg = validate_password_complexity("password12345")
    assert valid is False
    assert "common" in msg.lower()
