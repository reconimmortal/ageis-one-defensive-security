# Tests for the IoT/OT/ICS security service

import pytest

from backend.app.services.iot_security_service import (
    IcsProtocol,
    IotRiskCategory,
    IotSecurityReport,
    analyze_iot_posture,
)


@pytest.fixture
def sample_devices():
    return [
        {
            "device_id": "dev1",
            "protocol": "modbus",
            "default_credentials": True,
            "authentication_enabled": False,
            "firmware_current": False,
            "management_exposed": True,
        },
        {
            "device_id": "dev2",
            "protocol": "https",
            "default_credentials": False,
            "authentication_enabled": True,
            "firmware_current": True,
            "management_exposed": False,
        },
        {
            "device_id": "dev3",
            "protocol": "unknown",
            "default_credentials": False,
            "authentication_enabled": None,
            "firmware_current": False,
            "management_exposed": False,
        },
    ]

def test_analyze_iot_posture_basic(sample_devices):
    tenant_id = "tenant-123"
    report: IotSecurityReport = analyze_iot_posture(sample_devices, tenant_id)

    # Basic structural checks
    assert isinstance(report, IotSecurityReport)
    assert report.tenant_id == tenant_id
    assert report.devices_inspected == len(sample_devices)
    assert report.findings_count == len(report.findings)

    # Count expected findings
    # dev1: unencrypted protocol (high) + three device checks (default_credentials, authentication_enabled, firmware_current, management_exposed) => 4 findings, two critical (default_credentials, authentication_enabled)
    # dev2: no unencrypted protocol, no bad values => 0 findings
    # dev3: unknown protocol (treated as UNKNOWN, not in unencrypted set) + authentication_enabled=None (critical) and firmware_current=False (high) => 2 findings, one critical
    assert report.findings_count == 7
    assert report.critical_count == 3
    # Risk score calculation: penalty = critical*25 + high*15 + medium*8 + low*3 + info*0
    # Findings severity distribution: dev1 critical (2), high (2) ; dev3 critical (1), high (1)
    # penalty = 3*25 + 3*15 = 75 + 45 = 120, capped at 0 lower bound -> risk_score = max(0, 100-120) = 0
    assert report.risk_score == 0

def test_unencrypted_protocol_detection():
    devices = [
        {"device_id": "d1", "protocol": "modbus", "default_credentials": False, "authentication_enabled": True, "firmware_current": True, "management_exposed": False},
        {"device_id": "d2", "protocol": "mqtt", "default_credentials": False, "authentication_enabled": True, "firmware_current": True, "management_exposed": False},
    ]
    report = analyze_iot_posture(devices, "t1")
    # Both devices use unencrypted protocols -> two high‑severity findings
    protocols = {f.protocol for f in report.findings}
    assert IcsProtocol.MODBUS in protocols
    assert IcsProtocol.MQTT in protocols
    for f in report.findings:
        if f.category == IotRiskCategory.UNENCRYPTED_PROTOCOL:
            assert f.severity == "high"

def test_no_side_effects(sample_devices):
    # Ensure the function does not mutate the input list
    original = [d.copy() for d in sample_devices]
    _ = analyze_iot_posture(sample_devices, "tenant-x")
    assert sample_devices == original
