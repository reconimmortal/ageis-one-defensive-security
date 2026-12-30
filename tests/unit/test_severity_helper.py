"""Tests for severity normalization and model construction in SCA and Data Security services.

The tests directly import the production helpers and Pydantic models, ensuring that:
- All supported severity literals are normalized correctly.
- Invalid severity strings raise ``ValueError`` as documented.
- ``ScaFinding`` and ``PiiFinding`` can be instantiated with the required fields.
"""

import pytest

from backend.app.services.data_security_service import (
    PiiFinding,
    PiiType,
)
from backend.app.services.data_security_service import (
    Severity as DSecSeverity,
)
from backend.app.services.data_security_service import (
    _normalize_severity as normalize_dsec_severity,
)
from backend.app.services.sca_service import (
    ScaFinding,
)
from backend.app.services.sca_service import (
    Severity as ScaSeverity,
)
from backend.app.services.sca_service import (
    _normalize_severity as normalize_sca_severity,
)

# ---------------------------------------------------------------------------
# A. SCA severity normalization
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "input_sev,expected",
    [
        ("critical", "critical"),
        ("high", "high"),
        ("medium", "medium"),
        ("low", "low"),
        ("info", "info"),
    ],
)
def test_sca_normalize_valid(input_sev: str, expected: ScaSeverity):
    """All defined severity strings should be returned unchanged."""
    assert normalize_sca_severity(input_sev) == expected


def test_sca_normalize_invalid():
    """An unknown severity must raise ``ValueError``.

    The implementation re‑raises the ``KeyError`` as ``ValueError``.
    """
    with pytest.raises(ValueError) as exc:
        normalize_sca_severity("unknown")
    assert "Invalid severity" in str(exc.value)

# ---------------------------------------------------------------------------
# B. Data‑security severity normalization
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "input_sev,expected",
    [
        ("critical", "critical"),
        ("high", "high"),
        ("medium", "medium"),
        ("low", "low"),
        ("info", "info"),
    ],
)
def test_data_security_normalize_valid(input_sev: str, expected: DSecSeverity):
    """All defined severity strings should be returned unchanged for data security."""
    assert normalize_dsec_severity(input_sev) == expected


def test_data_security_normalize_invalid():
    """Invalid severity strings raise ``ValueError`` in the data‑security helper."""
    with pytest.raises(ValueError) as exc:
        normalize_dsec_severity("bogus")
    assert "Invalid severity" in str(exc.value)

# ---------------------------------------------------------------------------
# C. Model construction
# ---------------------------------------------------------------------------

def test_sca_finding_construction():
    """Construct a ``ScaFinding`` with all required fields and verify its attributes."""
    finding = ScaFinding(
        package_name="example-pkg",
        installed_version="1.2.3",
        source_file="requirements.txt",
        severity="high",
        finding_type="known_concern",
        evidence="Test evidence",
        recommendation="Test recommendation",
    )
    assert finding.package_name == "example-pkg"
    assert finding.severity == "high"
    # ``severity`` field is a ``Literal`` – the value must be one of the allowed literals.
    assert finding.severity in ("critical", "high", "medium", "low", "info")


def test_pii_finding_construction():
    """Construct a ``PiiFinding`` with required fields and verify its attributes."""
    finding = PiiFinding(
        pii_type=PiiType.EMAIL,
        field_or_location="user.email",
        severity="medium",
        evidence="Detected email pattern",
        recommendation="Redact email",
    )
    assert finding.pii_type == PiiType.EMAIL
    assert finding.severity == "medium"
    # Ensure the severity literal is among the allowed values.
    assert finding.severity in ("critical", "high", "medium", "low", "info")
