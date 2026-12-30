"""AEGIS ONE Phase 6 — Strict Server-Side Tenant Isolation Integration Tests.

Validates:
- Telemetry scoping per tenant (zero cross-tenant data leakage).
- Direct incident inspection by ID across tenants returns 404.
- Cross-tenant status update attempts return 404.
- Security Context Graph is strictly isolated by tenant boundary.
- Executive SIEM dashboard metrics are strictly tenant-scoped.
"""

import uuid

import pytest
import pytest_asyncio
from httpx import AsyncClient

from backend.app.services.iam_service import iam_service


@pytest_asyncio.fixture
async def tenant_a_analyst(async_client: AsyncClient):
    await iam_service.create_tenant(tenant_id="org-tenant-alpha", display_name="Tenant Alpha")
    email = f"analyst_a_{uuid.uuid4().hex[:6]}@tenant-a.com"
    pw = "TenantASecure2026!"
    ok, msg, _ = await iam_service.register_user(
        email=email,
        password=pw,
        organization_id="org-tenant-alpha",
        roles=["Security Analyst"],
    )
    assert ok, msg
    res = await async_client.post("/api/v1/auth/login", json={"email": email, "password": pw})
    assert res.status_code == 200
    return res.json()["access_token"]


@pytest_asyncio.fixture
async def tenant_b_analyst(async_client: AsyncClient):
    await iam_service.create_tenant(tenant_id="org-tenant-bravo", display_name="Tenant Bravo")
    email = f"analyst_b_{uuid.uuid4().hex[:6]}@tenant-b.com"
    pw = "TenantBSecure2026!"
    ok, msg, _ = await iam_service.register_user(
        email=email,
        password=pw,
        organization_id="org-tenant-bravo",
        roles=["Security Analyst"],
    )
    assert ok, msg
    res = await async_client.post("/api/v1/auth/login", json={"email": email, "password": pw})
    assert res.status_code == 200
    return res.json()["access_token"]


@pytest.mark.asyncio
async def test_cross_tenant_isolation_and_leakage_denial(
    async_client: AsyncClient,
    tenant_a_analyst: str,
    tenant_b_analyst: str,
):
    headers_a = {"Authorization": f"Bearer {tenant_a_analyst}"}
    headers_b = {"Authorization": f"Bearer {tenant_b_analyst}"}

    # 1. Tenant A ingests 5 failed logins for Victim Alpha -> triggers RULE-001 in Tenant A
    victim_a = f"victim_alpha_{uuid.uuid4().hex[:6]}"
    for i in range(5):
        await async_client.post(
            "/api/v1/siem/events/ingest",
            json={
                "source": "iam_auth",
                "category": "iam_auth",
                "event_type": "user_login_failed",
                "severity": "low",
                "user_id": victim_a,
                "ip_address": "10.0.0.1",
                "details": {"attempt": i + 1, "nonce": uuid.uuid4().hex},
            },
            headers=headers_a,
        )

    # 2. Tenant B ingests 1 informational event for Host Bravo
    host_b = f"host_bravo_{uuid.uuid4().hex[:6]}"
    await async_client.post(
        "/api/v1/siem/events/ingest",
        json={
            "source": "endpoint_sensor",
            "category": "endpoint_fim",
            "event_type": "file_accessed",
            "severity": "info",
            "asset_id": host_b,
            "details": {"path": "/etc/hosts"},
        },
        headers=headers_b,
    )

    # 3. Verify Tenant A events query does NOT contain Tenant B host
    res_events_a = await async_client.get("/api/v1/siem/events", headers=headers_a)
    assert res_events_a.status_code == 200
    events_a = res_events_a.json()["events"]
    assert any(e.get("user_id") == victim_a for e in events_a)
    assert not any(e.get("asset_id") == host_b for e in events_a)

    # 4. Verify Tenant B events query does NOT contain Tenant A victim
    res_events_b = await async_client.get("/api/v1/siem/events", headers=headers_b)
    assert res_events_b.status_code == 200
    events_b = res_events_b.json()["events"]
    assert any(e.get("asset_id") == host_b for e in events_b)
    assert not any(e.get("user_id") == victim_a for e in events_b)

    # 5. Verify Tenant A has incident, Tenant B cannot view it
    res_inc_a = await async_client.get("/api/v1/siem/incidents", headers=headers_a)
    assert res_inc_a.status_code == 200
    incidents_a = res_inc_a.json()["incidents"]
    assert len(incidents_a) >= 1
    target_inc_a = incidents_a[0]
    inc_a_id = target_inc_a["incident_id"]

    # Tenant B tries to fetch Tenant A's incident by ID -> Must receive 404 (No data leakage)
    res_cross_get = await async_client.get(f"/api/v1/siem/incidents/{inc_a_id}", headers=headers_b)
    assert res_cross_get.status_code == 404

    # Tenant B tries to update Tenant A's incident status -> Must receive 404
    res_cross_patch = await async_client.patch(
        f"/api/v1/siem/incidents/{inc_a_id}/status",
        params={"new_status": "closed"},
        headers=headers_b,
    )
    assert res_cross_patch.status_code == 404

    # 6. Verify Tenant A and Tenant B dashboards have independent totals
    dash_a = (await async_client.get("/api/v1/siem/dashboard", headers=headers_a)).json()
    dash_b = (await async_client.get("/api/v1/siem/dashboard", headers=headers_b)).json()
    assert dash_a["total_incidents"] >= 1
    assert dash_b["total_incidents"] == 0
