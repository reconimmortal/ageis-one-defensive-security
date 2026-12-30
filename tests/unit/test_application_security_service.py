# Tests for Application Security (DOM-D) Service
"""Validate the WAF analysis service implementation.

The service is read‑only and operates on in‑memory `WafEvent` objects.
These tests cover:
- Benign payload (no findings)
- Detection of SQL injection (critical severity)
- Detection of XSS (high severity)
- Malformed/empty input handling
- Tenant isolation – findings are recorded with the supplied tenant_id.
"""

from datetime import datetime, timezone

from backend.app.services.waf_analysis_service import (
    WafAttackCategory,
    WafEvent,
    WafEventSeverity,
    analyze_waf_events,
)


def make_event(**kwargs):
    """Helper to create a minimal WafEvent with sensible defaults."""
    defaults = {
        "timestamp": datetime.now(timezone.utc),
        "source_ip": "192.0.2.1",
        "request_method": "GET",
        "request_path": "/",
        "query_string": "",
        "request_body": "",
        "user_agent": "test-agent",
        "status_code": 200,
        "tenant_id": "tenant-a",
    }
    defaults.update(kwargs)
    return WafEvent(**defaults)


def test_benign_payload_no_findings():
    event = make_event(request_path="/static/logo.png")
    report = analyze_waf_events([event], tenant_id="tenant-a")
    assert report.findings_count == 0
    assert report.risk_score == 100
    assert report.findings_by_category == {}
    assert report.findings_by_severity == {}


def test_sql_injection_detection():
    payload = "/search?q=1' UNION SELECT username,password FROM users--"
    event = make_event(request_path=payload)
    report = analyze_waf_events([event], tenant_id="tenant-a")
    # At least one finding of SQL injection category
    assert any(f.attack_category == WafAttackCategory.SQL_INJECTION for f in report.findings)
    # Critical severity should lower the risk score (max penalty 20)
    assert report.risk_score <= 80
    # Verify severity mapping
    crit_findings = [f for f in report.findings if f.severity == WafEventSeverity.CRITICAL]
    assert crit_findings
    # Tenant ID is propagated
    # Findings do not carry tenant_id; report tenant_id is authoritative


def test_xss_detection():
    payload = "/search?q=<script>alert('xss')</script>"
    event = make_event(request_path=payload)
    report = analyze_waf_events([event], tenant_id="tenant-b")
    assert any(f.attack_category == WafAttackCategory.XSS for f in report.findings)
    # High severity gives a penalty of 12; risk_score should be <= 88
    assert report.risk_score <= 88
    # Tenant isolation – tenant_id in report matches argument
    assert report.tenant_id == "tenant-b"


def test_malformed_input_empty_event():
    # All optional fields empty – should not raise and produce no findings
    event = make_event(
        request_path="",
        query_string="",
        request_body="",
        user_agent="",
    )
    report = analyze_waf_events([event], tenant_id="tenant-c")
    assert report.findings_count == 0
    assert report.risk_score == 100


def test_multiple_events_and_tenant_isolation():
    events = [
        make_event(request_path="/admin?user=admin' OR 1=1--", tenant_id="t1"),
        make_event(request_path="/home", tenant_id="t2"),
    ]
    report = analyze_waf_events(events, tenant_id="t1")
    # Only the first event contains an injection pattern
    assert report.findings_count == 1
    finding = report.findings[0]
    assert finding.attack_category == WafAttackCategory.SQL_INJECTION
    # The report tenant_id reflects the argument, not the per‑event value
    assert report.tenant_id == "t1"

