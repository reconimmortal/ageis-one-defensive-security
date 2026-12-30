"""AEGIS ONE — NIST SP 800-63B Compliant Password Policy Validator.

Enforces length, character diversity, and common password rejection.
"""

import re
from typing import Tuple

# Common weak passwords dictionary for immediate rejection
COMMON_WEAK_PASSWORDS = {
    "password12345",
    "admin12345678",
    "aegispassword",
    "welcome12345",
    "letmein123456",
    "changeme12345",
    "iloveyou12345",
    "qwerty123456",
}


def validate_password_complexity(password: str) -> Tuple[bool, str]:
    """Validate password against enterprise security standards.

    Criteria:
    - Minimum length: 12 characters
    - At least one uppercase letter (A-Z)
    - At least one lowercase letter (a-z)
    - At least one decimal digit (0-9)
    - At least one special symbol (!@#$%^&*...)
    - Not on common compromised password list
    """
    if len(password) < 12:
        return False, "Password must be at least 12 characters long."

    if len(password) > 128:
        return False, "Password cannot exceed 128 characters."

    if password.lower() in COMMON_WEAK_PASSWORDS:
        return False, "Password is too common and easily guessable."

    if not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter."

    if not re.search(r"[a-z]", password):
        return False, "Password must contain at least one lowercase letter."

    if not re.search(r"[0-9]", password):
        return False, "Password must contain at least one numerical digit."

    if not re.search(r"[!@#$%^&*()_+\-=\[\]{}|;:,.<>?/~`]", password):
        return False, "Password must contain at least one special character."

    return True, "Password satisfies complexity policy."
