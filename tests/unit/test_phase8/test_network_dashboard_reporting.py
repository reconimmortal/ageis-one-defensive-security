"""Focused tests for Phase 8.6 Network Security Dashboard, Reporting & Final Integration."""

import time

import pytest
from fastapi import HTTPException

from backend.app.api.v1.endpoints.network import (
    export_network_report_csv,
    export_network_report_printable_html,
    generate_network_report,
    get_network_asset_investigation,
    get_network_dashboard_overview,
    get_network_pipeline_health,
    get_network_report_by_id,
    get_network_threat_monitoring,
)
from backend.app.core.security import TokenPayload
from backend.app.models.network import (
    NetworkAdapterType,
    NetworkDirection,
    PassiveTelemetryEvent,
    ReportGenerateRequest,
    TelemetryScope,
)
from backend.app.services.network_asset_service import network_asset_service
from backend.app.services.network_dashboard_service import (
    network_dashboard_service,
)
from backend.app.services.network_report_service import (
    network_report_service,
    sanitize_csv_cell,
)


@pytest.fixture(autouse=True)
def reset_dashboard_service():
    """Reset dashboard and report service states before each test."""
    network_dashboard_service._flows_by_tenant.clear()
    network_dashboard_service._alerts_by_tenant.clear()
    network_dashboard_service._dns_correlations_by_tenant.clear()
    network_dashboard_service._total_events_by_tenant.clear()
    network_dashboard_service._total_bytes_by_tenant.clear()
    network_dashboard_service._protocols_by_tenant.clear()
    network_report_service._reports_by_id.clear()
    yield


# ==============================================================================
# Service Tier Tests
# ==============================================================================

def test_csv_formula_injection_sanitization():
    """Ensure spreadsheet formula injection characters are neutralized with leading quote."""
    # Test formula triggers: =, +, -, @, tab, newline
    assert sanitize_csv_cell("=1+1") == "'=1+1"
    assert sanitize_csv_cell("+1234") == "'+1234"
    assert sanitize_csv_cell("-50") == "'-50"
    assert sanitize_csv_cell("@SUM(A1:A10)") == "'@SUM(A1:A10)"
    assert sanitize_csv_cell("\tmalicious_tab") == "'\tmalicious_tab"
    assert sanitize_csv_cell("\rmalicious_cr") == "'\rmalicious_cr"

    # Benign strings
    assert sanitize_csv_cell("192.168.1.1") == "192.168.1.1"
    assert sanitize_csv_cell("Normal Asset Name") == "Normal Asset Name"
    assert sanitize_csv_cell(None) == ""


def test_network_dashboard_overview_aggregation():
    """Verify overview calculation for active assets, flow metrics, and time series."""
    tenant_id = "tenant_alpha"

    # Register an adapter and ingest sample events
    resp = network_asset_service.register_adapter(
        tenant_id=tenant_id,
        name="Test Tap 01",
        adapter_type=NetworkAdapterType.SURICATA_EVE,
        telemetry_scope=TelemetryScope.TELEMETRY_NETWORK_WIDE,
        actor_email="admin@test.com",
    )
    adapter = network_asset_service._adapters_by_id[resp.adapter_id]

    events = [
        PassiveTelemetryEvent(
            src_ip="192.168.1.50",
            dst_ip="1.1.1.1",
            src_port=45000,
            dst_port=443,
            protocol="TCP",
            app_protocol="TLS",
            direction=NetworkDirection.OUTBOUND,
            bytes_sent=1500,
            bytes_received=4500,
            raw_payload_discarded=True,
        ),
        PassiveTelemetryEvent(
            src_ip="192.168.1.50",
            dst_ip="192.168.1.1",
            src_port=52000,
            dst_port=53,
            protocol="UDP",
            app_protocol="DNS",
            direction=NetworkDirection.LOCAL_LOOPBACK,
            bytes_sent=120,
            bytes_received=280,
            raw_payload_discarded=True,
        ),
    ]
    network_asset_service.ingest_telemetry_batch(
        authenticated_adapter=adapter,
        events=events,
    )

    overview = network_dashboard_service.get_overview(tenant_id)
    assert overview.tenant_id == tenant_id
    assert overview.total_assets >= 2
    assert overview.active_adapters == 1
    assert overview.total_flow_count == 2
    assert overview.total_bytes_outbound == 6000
    assert overview.total_bytes_internal == 400
    assert "TLS" in overview.protocol_distribution
    assert len(overview.time_series) == 24
    assert overview.telemetry_health["status"] == "OPTIMAL"


def test_network_rule_detections_evaluation():
    """Verify deterministic evaluation of RULE-010, RULE-011, and RULE-013."""
    tenant_id = "tenant_alpha"

    events = [
        # RULE-011 trigger: High-entropy long DNS query
        PassiveTelemetryEvent(
            src_ip="192.168.1.99",
            dst_ip="8.8.8.8",
            src_port=53210,
            dst_port=53,
            protocol="UDP",
            app_protocol="DNS",
            direction=NetworkDirection.OUTBOUND,
            metadata={"dns_query": "aW5maWx0cmF0aW9uLXN1YmRvbWFpbi1kYXRhLXZlY3Rvci1leGZpbHRyYXRpb24tZGVtbw.attacker.net"},
            bytes_sent=200,
            bytes_received=200,
            raw_payload_discarded=True,
        ),
        # RULE-010 trigger: Scan flag in metadata
        PassiveTelemetryEvent(
            src_ip="192.168.1.42",
            dst_ip="192.168.1.1",
            src_port=41234,
            dst_port=1337,
            protocol="TCP",
            direction=NetworkDirection.EAST_WEST,
            bytes_sent=60,
            bytes_received=0,
            metadata={"scan_flag": True},
            raw_payload_discarded=True,
        ),
        # RULE-013 trigger: East-west SMB port 445
        PassiveTelemetryEvent(
            src_ip="192.168.1.80",
            dst_ip="192.168.1.10",
            src_port=51234,
            dst_port=445,
            protocol="TCP",
            app_protocol="SMB",
            direction=NetworkDirection.EAST_WEST,
            bytes_sent=1500,
            bytes_received=1200,
            raw_payload_discarded=True,
        ),
    ]

    network_dashboard_service.record_telemetry_batch(tenant_id, events)

    threats = network_dashboard_service.get_threat_monitoring(tenant_id)
    assert threats.total_network_alerts >= 3
    rule_ids = {a.rule_id for a in threats.rule_detections}
    assert "RULE-011" in rule_ids
    assert "RULE-010" in rule_ids
    assert "RULE-013" in rule_ids

    # Top suspicious sources
    top_ips = [s["ip"] for s in threats.top_suspicious_sources]
    assert "192.168.1.99" in top_ips or "192.168.1.42" in top_ips


def test_network_investigation_and_ai_hypothesis():
    """Verify forensic investigation drilldown with decoupled confidence and AI hypothesis badge."""
    tenant_id = "tenant_alpha"

    # Create asset
    asset = network_asset_service._resolve_or_create_asset(tenant_id, "192.168.1.200", "00:11:22:33:44:55")
    asset.hostname = "srv-core-vault"
    asset.os_fingerprint = "Linux Ubuntu 22.04"
    asset.confidence_device = 1.0
    asset.confidence_os = 0.75  # Capped at 0.75 per passive NDR policy

    inv = network_dashboard_service.get_investigation(tenant_id, asset.asset_id)
    assert inv is not None
    assert inv.asset.asset_id == asset.asset_id
    assert inv.asset.confidence_os <= 0.75
    assert inv.ai_summary is not None
    assert inv.ai_summary["hypothesis_badge"] == "AI HYPOTHESIS - REQUIRES VERIFICATION"
    assert len(inv.ai_summary["recommended_actions"]) > 0


def test_network_report_generation_and_provenance_hmac():
    """Verify security report generation, provenance HMAC signature, and audit emission."""
    tenant_id = "tenant_alpha"

    req = ReportGenerateRequest(window_hours=24, title="Q4 Network Audit")
    rep = network_report_service.generate_report(tenant_id, req, "analyst@tenant-alpha.com")

    assert rep.tenant_id == tenant_id
    assert rep.title == "Q4 Network Audit"
    assert rep.hmac_signature != ""
    assert len(rep.hmac_signature) == 64  # SHA-256 hex digest
    assert "posture_score" in rep.executive_summary
    assert "unmonitored_subnets_warning" in rep.data_coverage_limitations

    # Verify CSV Export
    csv_assets = network_report_service.export_csv(tenant_id, rep.report_id, "assets")
    assert csv_assets is not None
    assert "Asset ID,IP Address,MAC Address" in csv_assets

    csv_threats = network_report_service.export_csv(tenant_id, rep.report_id, "threats")
    assert csv_threats is not None
    assert "Alert ID,Rule ID,Title" in csv_threats

    # Verify Printable HTML Template
    html_out = network_report_service.export_html_printable(tenant_id, rep.report_id)
    assert html_out is not None
    assert "<!DOCTYPE html>" in html_out
    assert tenant_id in html_out
    assert rep.report_id in html_out


# ==============================================================================
# REST API Endpoint Controller Tests (Direct Endpoint Execution)
# ==============================================================================





@pytest.fixture
def user_alpha() -> TokenPayload:
    now = int(time.time())
    return TokenPayload(
        sub="usr_alpha_01",
        tenant_id="tenant_alpha",
        email="analyst@tenant-alpha.com",
        roles=["SECURITY_ANALYST"],
        exp=now + 3600,
        iat=now,
    )


@pytest.fixture
def user_beta() -> TokenPayload:
    now = int(time.time())
    return TokenPayload(
        sub="usr_beta_01",
        tenant_id="tenant_beta",
        email="analyst@tenant-beta.com",
        roles=["SECURITY_ANALYST"],
        exp=now + 3600,
        iat=now,
    )


def test_api_dashboard_overview_endpoint(user_alpha: TokenPayload):
    """GET /dashboard/overview handler returns valid NetworkDashboardOverviewResponse."""
    res = get_network_dashboard_overview(window="24h", current_user=user_alpha)
    assert res.tenant_id == "tenant_alpha"
    assert hasattr(res, "total_assets")
    assert hasattr(res, "time_series")
    assert res.total_flow_count == 0
    assert res.total_bytes_inbound == 0
    assert res.total_bytes_outbound == 0
    assert res.total_bytes_internal == 0
    assert res.protocol_distribution == {}
    assert res.telemetry_health["status"] == "NO_ADAPTERS"
    assert res.time_series == []


def test_api_dashboard_threats_endpoint(user_alpha: TokenPayload):
    """GET /dashboard/threats handler returns valid NetworkThreatMonitoringResponse."""
    res = get_network_threat_monitoring(limit=10, current_user=user_alpha)
    assert res.tenant_id == "tenant_alpha"
    assert hasattr(res, "total_network_alerts")
    assert hasattr(res, "rule_detections")


def test_api_dashboard_health_endpoint(user_alpha: TokenPayload):
    """GET /dashboard/health handler returns valid NetworkHealthResponse."""
    res = get_network_pipeline_health(current_user=user_alpha)
    assert res.tenant_id == "tenant_alpha"
    assert hasattr(res, "health_status")
    assert hasattr(res, "current_eps")


def test_api_dashboard_investigation_endpoint(user_alpha: TokenPayload):
    """GET /dashboard/investigation/{id} handler returns valid forensic details."""
    asset = network_asset_service._resolve_or_create_asset("tenant_alpha", "10.0.0.15")
    res = get_network_asset_investigation(asset_id=asset.asset_id, current_user=user_alpha)
    assert res.asset.asset_id == asset.asset_id
    assert hasattr(res, "observed_flows")
    assert hasattr(res, "ai_summary")


def test_api_report_lifecycle_and_exports(user_alpha: TokenPayload):
    """Verify report generation, retrieval, CSV export, and printable HTML export."""
    req = ReportGenerateRequest(window_hours=24, title="Automated Audit Report")

    # 1. Generate Report
    gen_res = generate_network_report(payload=req, current_user=user_alpha)
    report_id = gen_res.report_id
    assert report_id.startswith("rep-net-")

    # 2. Retrieve Report
    get_res = get_network_report_by_id(report_id=report_id, current_user=user_alpha)
    assert get_res.report_id == report_id

    # 3. Export CSV Assets
    csv_res = export_network_report_csv(report_id=report_id, section="assets", current_user=user_alpha)
    assert "Asset ID,IP Address" in csv_res.body.decode("utf-8")

    # 4. Export Printable PDF / HTML
    pdf_res = export_network_report_printable_html(report_id=report_id, current_user=user_alpha)
    assert "<!DOCTYPE html>" in pdf_res.body.decode("utf-8")


def test_api_strict_tenant_isolation(user_alpha: TokenPayload, user_beta: TokenPayload):
    """Ensure cross-tenant asset or report access raises HTTP 404."""
    alpha_asset = network_asset_service._resolve_or_create_asset("tenant_alpha", "10.10.10.10")
    req = ReportGenerateRequest(window_hours=24, title="Confidential Report")
    rep = generate_network_report(payload=req, current_user=user_alpha)

    # Beta attempts to read Alpha asset investigation -> 404
    with pytest.raises(HTTPException) as exc_info:
        get_network_asset_investigation(asset_id=alpha_asset.asset_id, current_user=user_beta)
    assert exc_info.value.status_code == 404

    # Beta attempts to read Alpha report -> 404
    with pytest.raises(HTTPException) as exc_info:
        get_network_report_by_id(report_id=rep.report_id, current_user=user_beta)
    assert exc_info.value.status_code == 404

    # Beta attempts to export Alpha CSV -> 404
    with pytest.raises(HTTPException) as exc_info:
        export_network_report_csv(report_id=rep.report_id, section="assets", current_user=user_beta)
    assert exc_info.value.status_code == 404
