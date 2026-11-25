"""
Integration tests for AEGIS ONE SIEM & Threat Detection API (Phase 6).

Covers:
- Event ingestion with authentication and schema validation.
- In-memory event deduplication.
- Rule triggering upon ingestion resulting in alerts and correlated incidents.
- Endpoints: /events, /alerts, /incidents, /incidents/{id}/status, /rules, /rules/{id}/toggle, /graph, /dashboard.
- RBAC authorization checks (401 unauthenticated, 403 unauthorized).
"""

import uuid
from datetime import datetime, timezone
import pytest
import pytest_asyncio
from httpx import AsyncClient

from backend.app.services.iam_service import iam_service
from backend.app.services.siem_service import siem_service


# --- Fixtures ---

@pytest_asyncio.fixture
async def admin_token(async_client: AsyncClient):
    """Create and authenticate a Platform Owner user."""
    email = f"siem_admin_{uuid.uuid4().hex[:6]}@test.com"
    pw = "AegisSecureAdmin2026!"
    await iam_service.create_tenant(tenant_id="org-test", display_name="Test Org")
    await iam_service.register_user(
        email=email,
        password=pw,
        organization_id="org-test",
        roles=["Platform Owner"],
    )
    response = await async_client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": pw},
    )
    assert response.status_code == 200
    return response.json()["access_token"]


@pytest_asyncio.fixture
async def analyst_token(async_client: AsyncClient):
    """Create and authenticate a Security Analyst user."""
    email = f"siem_analyst_{uuid.uuid4().hex[:6]}@test.com"
    pw = "AnalystSecure2026!"
    await iam_service.create_tenant(tenant_id="org-test", display_name="Test Org")
    await iam_service.register_user(
        email=email,
        password=pw,
        organization_id="org-test",
        roles=["Security Analyst"],
    )
    response = await async_client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": pw},
    )
    assert response.status_code == 200
    return response.json()["access_token"]


@pytest_asyncio.fixture
async def unprivileged_token(async_client: AsyncClient):
    """Create and authenticate a user with no operational security permissions."""
    email = f"guest_{uuid.uuid4().hex[:6]}@test.com"
    pw = "GuestSecure2026!"
    await iam_service.create_tenant(tenant_id="org-test", display_name="Test Org")
    await iam_service.register_user(
        email=email,
        password=pw,
        organization_id="org-test",
        roles=[],
    )
    response = await async_client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": pw},
    )
    assert response.status_code == 200
    return response.json()["access_token"]


# --- Tests ---

@pytest.mark.asyncio
async def test_siem_event_ingest_and_deduplication(async_client: AsyncClient, analyst_token: str):
    """Test standard event ingestion and SHA-256 deduplication."""
    headers = {"Authorization": f"Bearer {analyst_token}"}
    
    unique_suffix = uuid.uuid4().hex[:6]
    event_payload = {
        "source": "sensor_fim",
        "category": "endpoint_fim",
        "event_type": "file_modified",
        "severity": "medium",
        "asset_id": f"WIN-SRV-{unique_suffix}",
        "user_id": "SYSTEM",
        "details": {"path": "C:\\Windows\\System32\\drivers\\etc\\hosts"},
    }
    
    # 1. Ingest event first time
    res1 = await async_client.post("/api/v1/siem/events/ingest", json=event_payload, headers=headers)
    assert res1.status_code == 200
    data1 = res1.json()
    assert data1["status"] == "success"
    assert data1["deduplicated"] is False
    assert "event_id" in data1
    event_id = data1["event_id"]

    # 2. Ingest identical event again (within dedup window)
    res2 = await async_client.post("/api/v1/siem/events/ingest", json=event_payload, headers=headers)
    assert res2.status_code == 200
    data2 = res2.json()
    assert data2["status"] == "success"
    assert data2["deduplicated"] is True
    assert data2["event_id"] == event_id


@pytest.mark.asyncio
async def test_siem_rule_trigger_and_incident_creation(async_client: AsyncClient, analyst_token: str):
    """Test that ingesting 5 failed logins triggers RULE-001 and correlates into an incident."""
    headers = {"Authorization": f"Bearer {analyst_token}"}
    victim_user = f"victim_{uuid.uuid4().hex[:6]}"
    
    # Ingest 5 distinct failed login events
    for i in range(5):
        event_payload = {
            "source": "iam_auth",
            "category": "iam_auth",
            "event_type": "user_login_failed",
            "severity": "low",
            "user_id": victim_user,
            "ip_address": "198.51.100.42",
            "details": {"attempt": i + 1, "nonce": uuid.uuid4().hex},
        }
        res = await async_client.post("/api/v1/siem/events/ingest", json=event_payload, headers=headers)
        assert res.status_code == 200

    # Verify alert was generated
    res_alerts = await async_client.get("/api/v1/siem/alerts", headers=headers)
    assert res_alerts.status_code == 200
    alerts = res_alerts.json()["alerts"]
    matching_alerts = [a for a in alerts if a["rule_id"] == "RULE-001" and victim_user in a["title"]]
    assert len(matching_alerts) >= 1
    target_alert = matching_alerts[0]
    assert target_alert["severity"].upper() == "HIGH"

    # Verify incident was correlated
    res_incidents = await async_client.get("/api/v1/siem/incidents", headers=headers)
    assert res_incidents.status_code == 200
    incidents = res_incidents.json()["incidents"]
    matching_incidents = [inc for inc in incidents if inc["user_id"] == victim_user]
    assert len(matching_incidents) >= 1
    assert matching_incidents[0]["risk_score"] > 0


@pytest.mark.asyncio
async def test_siem_incident_lifecycle_and_triage(async_client: AsyncClient, analyst_token: str):
    """Test incident retrieval and status update (triage lifecycle)."""
    headers = {"Authorization": f"Bearer {analyst_token}"}
    
    # Get current incidents
    res = await async_client.get("/api/v1/siem/incidents", headers=headers)
    assert res.status_code == 200
    incidents = res.json()["incidents"]
    assert len(incidents) > 0
    incident_id = incidents[0]["incident_id"]

    # 1. Get single incident
    res_single = await async_client.get(f"/api/v1/siem/incidents/{incident_id}", headers=headers)
    assert res_single.status_code == 200
    assert res_single.json()["incident"]["incident_id"] == incident_id

    # 2. Update status to 'investigating'
    res_update = await async_client.patch(
        f"/api/v1/siem/incidents/{incident_id}/status",
        params={"new_status": "investigating", "note": "Analyst investigating anomaly."},
        headers=headers,
    )
    assert res_update.status_code == 200
    assert res_update.json()["status"] == "investigating"


@pytest.mark.asyncio
async def test_siem_detection_rules_and_toggle(async_client: AsyncClient, admin_token: str):
    """Test listing rules and toggling rule active state."""
    headers = {"Authorization": f"Bearer {admin_token}"}
    
    # List rules
    res = await async_client.get("/api/v1/siem/rules", headers=headers)
    assert res.status_code == 200
    rules = res.json()["rules"]
    expected_rule_ids = {
        "RULE-001",
        "RULE-002",
        "RULE-003",
        "RULE-004",
        "RULE-005",
        "RULE-006",
        "RULE-007",
        "RULE-008",
    }
    rule_ids = {r["rule_id"] for r in rules}
    assert rule_ids == expected_rule_ids
    assert len(rules) == 8

    # Toggle RULE-002 to False
    res_toggle = await async_client.patch(
        "/api/v1/siem/rules/RULE-002/toggle",
        params={"enabled": False},
        headers=headers,
    )
    assert res_toggle.status_code == 200
    assert res_toggle.json()["status"] == "updated"
    assert res_toggle.json()["enabled"] is False

    # Toggle RULE-002 back to True
    res_toggle_back = await async_client.patch(
        "/api/v1/siem/rules/RULE-002/toggle",
        params={"enabled": True},
        headers=headers,
    )
    assert res_toggle_back.status_code == 200
    assert res_toggle_back.json()["enabled"] is True


@pytest.mark.asyncio
async def test_siem_graph_and_dashboard_endpoints(async_client: AsyncClient, analyst_token: str):
    """Test context graph and dashboard metrics endpoints."""
    headers = {"Authorization": f"Bearer {analyst_token}"}
    
    # Graph endpoint
    res_graph = await async_client.get("/api/v1/siem/graph", headers=headers)
    assert res_graph.status_code == 200
    graph = res_graph.json()["graph"]
    assert "nodes" in graph
    assert "edges" in graph

    # Dashboard metrics endpoint
    res_dash = await async_client.get("/api/v1/siem/dashboard", headers=headers)
    assert res_dash.status_code == 200
    dash = res_dash.json()
    assert "total_events" in dash
    assert "total_alerts" in dash
    assert "total_incidents" in dash
    assert "severity_distribution" in dash
    assert "recent_incidents" in dash
    assert "rules" in dash


@pytest.mark.asyncio
async def test_siem_rbac_unauthorized_and_forbidden(
    async_client: AsyncClient,
    unprivileged_token: str,
):
    """Test that missing or insufficient tokens return 401 and 403."""
    # 1. No auth -> 401
    res_no_auth = await async_client.get("/api/v1/siem/dashboard")
    assert res_no_auth.status_code == 401

    # 2. Unprivileged user attempting to read alerts -> 403
    unprivileged_headers = {"Authorization": f"Bearer {unprivileged_token}"}
    res_read = await async_client.get("/api/v1/siem/alerts", headers=unprivileged_headers)
    assert res_read.status_code == 403

    # 3. Unprivileged user attempting to toggle rule -> 403
    res_toggle = await async_client.patch(
        "/api/v1/siem/rules/RULE-001/toggle",
        params={"enabled": False},
        headers=unprivileged_headers,
    )
    assert res_toggle.status_code == 403
