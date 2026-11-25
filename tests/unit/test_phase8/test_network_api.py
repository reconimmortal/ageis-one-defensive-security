"""Unit integration tests for Phase 8 Network Security REST API endpoints."""

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_telemetry_ingest_missing_credentials(async_client: AsyncClient):
    """Ingestion without credentials must return HTTP 401 Unauthorized."""
    res = await async_client.post(
        "/api/v1/network/telemetry/ingest",
        json={"adapter_id": "adp_dummy", "events": []},
    )
    assert res.status_code == 401
    assert "Missing network adapter credentials" in res.json()["detail"]


@pytest.mark.asyncio
async def test_telemetry_ingest_invalid_credentials(async_client: AsyncClient):
    """Ingestion with invalid API key must return HTTP 401 Unauthorized."""
    res = await async_client.post(
        "/api/v1/network/telemetry/ingest",
        headers={"X-Adapter-Key": "invalid_forged_key"},
        json={"adapter_id": "adp_dummy", "events": []},
    )
    assert res.status_code == 401
    assert "Unauthorized" in res.json()["detail"]


@pytest.mark.asyncio
async def test_telemetry_ingest_valid_batch(
    async_client: AsyncClient, admin_token: str
):
    """Valid adapter credentials ingest telemetry successfully."""
    # Register adapter
    reg_res = await async_client.post(
        "/api/v1/network/adapters/register",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={
            "adapter_name": "suricata-edge-01",
            "adapter_type": "SURICATA_EVE",
            "telemetry_scope": "TELEMETRY_NETWORK_WIDE",
        },
    )
    assert reg_res.status_code == 200
    reg_data = reg_res.json()
    api_key = reg_data["api_key"]
    adapter_id = reg_data["adapter_id"]

    # Ingest valid telemetry batch
    event = {
        "src_ip": "10.0.10.5",
        "src_port": 50000,
        "dst_ip": "10.0.10.1",
        "dst_port": 443,
        "protocol": "TCP",
        "app_protocol": "TLS",
        "bytes_sent": 1200,
        "bytes_received": 5400,
    }
    good_res = await async_client.post(
        "/api/v1/network/telemetry/ingest",
        headers={"X-Adapter-Key": api_key},
        json={"adapter_id": adapter_id, "events": [event]},
    )
    assert good_res.status_code == 200
    good_data = good_res.json()
    assert good_data["accepted_count"] == 1
    assert good_data["status"] == "success"


@pytest.mark.asyncio
async def test_telemetry_ingest_tenant_spoofing_rejected(
    async_client: AsyncClient, admin_token: str
):
    """Adapter registered to tenant_alpha attempting to ingest for tenant_beta gets 403."""
    reg_res = await async_client.post(
        "/api/v1/network/adapters/register",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={
            "adapter_name": "suricata-edge-alpha",
            "adapter_type": "SURICATA_EVE",
            "telemetry_scope": "TELEMETRY_NETWORK_WIDE",
        },
    )
    api_key = reg_res.json()["api_key"]
    adapter_id = reg_res.json()["adapter_id"]

    event = {
        "src_ip": "10.0.10.5",
        "src_port": 50000,
        "dst_ip": "10.0.10.1",
        "dst_port": 443,
    }

    spoof_res = await async_client.post(
        "/api/v1/network/telemetry/ingest",
        headers={"X-Adapter-Key": api_key},
        json={
            "adapter_id": adapter_id,
            "events": [event],
            "client_reported_tenant_id": "tenant_beta",
        },
    )
    assert spoof_res.status_code == 403
    assert "Tenant mismatch" in spoof_res.json()["detail"]


@pytest.mark.asyncio
async def test_telemetry_ingest_rate_limiting_429(
    async_client: AsyncClient, admin_token: str
):
    """Exceeding burst token-bucket rate limits returns HTTP 429 with Retry-After header."""
    reg_res = await async_client.post(
        "/api/v1/network/adapters/register",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={
            "adapter_name": "rate-limit-test",
            "adapter_type": "SURICATA_EVE",
            "telemetry_scope": "TELEMETRY_NETWORK_WIDE",
        },
    )
    api_key = reg_res.json()["api_key"]
    adapter_id = reg_res.json()["adapter_id"]

    # Send rapid large batches to exhaust tokens
    event_batch = [
        {"src_ip": f"10.0.1.{i % 200}", "src_port": 1000 + i, "dst_ip": "10.0.1.1", "dst_port": 80}
        for i in range(500)
    ]

    hit_429 = False
    for _ in range(10):
        res = await async_client.post(
            "/api/v1/network/telemetry/ingest",
            headers={"X-Adapter-Key": api_key},
            json={"adapter_id": adapter_id, "events": event_batch},
        )
        if res.status_code == 429:
            hit_429 = True
            assert "Retry-After" in res.headers
            break

    assert hit_429 is True


@pytest.mark.asyncio
async def test_asset_listing_rbac_and_tenant_isolation(
    async_client: AsyncClient, admin_token: str, analyst_token: str, tenant_beta_token: str
):
    """Listing assets enforces ASSETS_READ and strict tenant boundary isolation."""
    # 1. Register adapter and ingest flow to discover an asset in tenant_alpha
    reg_res = await async_client.post(
        "/api/v1/network/adapters/register",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={
            "adapter_name": "alpha-zeek",
            "adapter_type": "ZEEK_LOG",
            "telemetry_scope": "TELEMETRY_NETWORK_WIDE",
        },
    )
    api_key = reg_res.json()["api_key"]
    adapter_id = reg_res.json()["adapter_id"]

    await async_client.post(
        "/api/v1/network/telemetry/ingest",
        headers={"X-Adapter-Key": api_key},
        json={
            "adapter_id": adapter_id,
            "events": [{"src_ip": "172.16.50.15", "src_port": 1024, "dst_ip": "172.16.50.1", "dst_port": 80}],
        },
    )

    # 2. List assets with analyst token for tenant_alpha (has assets:read)
    list_res = await async_client.get(
        "/api/v1/network/assets",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert list_res.status_code == 200
    assets = list_res.json()["items"]
    assert any(a["ip_address"] == "172.16.50.15" for a in assets)

    # 3. List assets with tenant_beta token -> Zero tenant_alpha assets returned
    beta_list = await async_client.get(
        "/api/v1/network/assets",
        headers={"Authorization": f"Bearer {tenant_beta_token}"},
    )
    assert beta_list.status_code == 200
    beta_assets = beta_list.json()["items"]
    assert not any(a["ip_address"] == "172.16.50.15" for a in beta_assets)


@pytest.mark.asyncio
async def test_asset_authorization_rbac_enforcement(
    async_client: AsyncClient, admin_token: str, analyst_token: str
):
    """Analyst lacking assets:manage gets 403; Admin with assets:manage succeeds."""
    # Register & discover asset
    reg_res = await async_client.post(
        "/api/v1/network/adapters/register",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={
            "adapter_name": "auth-test-zeek",
            "adapter_type": "ZEEK_LOG",
            "telemetry_scope": "TELEMETRY_NETWORK_WIDE",
        },
    )
    api_key = reg_res.json()["api_key"]
    adapter_id = reg_res.json()["adapter_id"]

    await async_client.post(
        "/api/v1/network/telemetry/ingest",
        headers={"X-Adapter-Key": api_key},
        json={
            "adapter_id": adapter_id,
            "events": [{"src_ip": "192.168.99.10", "src_port": 2048, "dst_ip": "192.168.99.1", "dst_port": 443}],
        },
    )

    list_res = await async_client.get(
        "/api/v1/network/assets",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    asset_id = next(a["asset_id"] for a in list_res.json()["items"] if a["ip_address"] == "192.168.99.10")

    # Analyst lacks assets:manage -> 403 Forbidden
    denied = await async_client.post(
        f"/api/v1/network/assets/{asset_id}/authorize",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={"note": "Analyst attempt without manage permission"},
    )
    assert denied.status_code == 403

    # Admin has assets:manage -> 200 OK
    allowed = await async_client.post(
        f"/api/v1/network/assets/{asset_id}/authorize",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={"note": "Approved by security lead"},
    )
    assert allowed.status_code == 200
    assert allowed.json()["asset"]["lifecycle_status"] == "AUTHORIZED"
    assert allowed.json()["asset"]["authorized_by"] == "admin@tenant-alpha.com"


@pytest.mark.asyncio
async def test_asset_flag_unauthorized_advisory(
    async_client: AsyncClient, admin_token: str
):
    """Admin flags rogue asset as unauthorized (advisory, zero blocking)."""
    reg_res = await async_client.post(
        "/api/v1/network/adapters/register",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={
            "adapter_name": "flag-test-adp",
            "adapter_type": "SURICATA_EVE",
            "telemetry_scope": "TELEMETRY_NETWORK_WIDE",
        },
    )
    api_key = reg_res.json()["api_key"]
    adapter_id = reg_res.json()["adapter_id"]

    await async_client.post(
        "/api/v1/network/telemetry/ingest",
        headers={"X-Adapter-Key": api_key},
        json={
            "adapter_id": adapter_id,
            "events": [{"src_ip": "10.99.99.99", "src_port": 3389, "dst_ip": "10.99.99.1", "dst_port": 80}],
        },
    )

    list_res = await async_client.get(
        "/api/v1/network/assets",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    asset_id = next(a["asset_id"] for a in list_res.json()["items"] if a["ip_address"] == "10.99.99.99")

    flag_res = await async_client.post(
        f"/api/v1/network/assets/{asset_id}/flag-unauthorized",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={"reason": "Suspicious RDP scanning behavior observed"},
    )
    assert flag_res.status_code == 200
    assert flag_res.json()["asset"]["lifecycle_status"] == "FLAGGED_UNAUTHORIZED"


@pytest.mark.asyncio
async def test_adapter_management_lifecycle(
    async_client: AsyncClient, admin_token: str, analyst_token: str
):
    """Adapter registration, listing, key rotation, and deactivation lifecycle."""
    # 1. Register adapter as admin (policies:manage)
    reg_res = await async_client.post(
        "/api/v1/network/adapters/register",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={
            "adapter_name": "lifecycle-adapter",
            "adapter_type": "ZEEK_LOG",
            "telemetry_scope": "TELEMETRY_NETWORK_WIDE",
        },
    )
    assert reg_res.status_code == 200
    adp_data = reg_res.json()
    adapter_id = adp_data["adapter_id"]
    old_key = adp_data["api_key"]

    # 2. List adapters as analyst (assets:read)
    list_res = await async_client.get(
        "/api/v1/network/adapters",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert list_res.status_code == 200
    assert any(a["adapter_id"] == adapter_id for a in list_res.json()["items"])

    # 3. Rotate key as admin
    rot_res = await async_client.post(
        f"/api/v1/network/adapters/{adapter_id}/rotate-key",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert rot_res.status_code == 200
    new_key = rot_res.json()["api_key"]
    assert new_key != old_key

    # Old key fails ingestion (401)
    fail_old = await async_client.post(
        "/api/v1/network/telemetry/ingest",
        headers={"X-Adapter-Key": old_key},
        json={"adapter_id": adapter_id, "events": []},
    )
    assert fail_old.status_code == 401

    # New key succeeds (200)
    ok_new = await async_client.post(
        "/api/v1/network/telemetry/ingest",
        headers={"X-Adapter-Key": new_key},
        json={"adapter_id": adapter_id, "events": []},
    )
    assert ok_new.status_code == 200

    # 4. Deactivate adapter as admin
    deact_res = await async_client.post(
        f"/api/v1/network/adapters/{adapter_id}/deactivate",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert deact_res.status_code == 200

    # After deactivation, even new key fails (401)
    fail_deact = await async_client.post(
        "/api/v1/network/telemetry/ingest",
        headers={"X-Adapter-Key": new_key},
        json={"adapter_id": adapter_id, "events": []},
    )
    assert fail_deact.status_code == 401


@pytest.mark.asyncio
async def test_asset_not_found_cross_tenant(
    async_client: AsyncClient, admin_token: str, tenant_beta_token: str
):
    """Querying an asset ID belonging to another tenant returns HTTP 404."""
    # Discover asset in tenant_alpha
    reg_res = await async_client.post(
        "/api/v1/network/adapters/register",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={
            "adapter_name": "alpha-adp-iso",
            "adapter_type": "SURICATA_EVE",
            "telemetry_scope": "TELEMETRY_NETWORK_WIDE",
        },
    )
    api_key = reg_res.json()["api_key"]
    adapter_id = reg_res.json()["adapter_id"]

    await async_client.post(
        "/api/v1/network/telemetry/ingest",
        headers={"X-Adapter-Key": api_key},
        json={
            "adapter_id": adapter_id,
            "events": [{"src_ip": "10.200.1.5", "src_port": 1000, "dst_ip": "10.200.1.1", "dst_port": 80}],
        },
    )

    alpha_assets = (await async_client.get(
        "/api/v1/network/assets",
        headers={"Authorization": f"Bearer {admin_token}"},
    )).json()["items"]
    asset_id = next(a["asset_id"] for a in alpha_assets if a["ip_address"] == "10.200.1.5")

    # Tenant Alpha can access it
    alpha_get = await async_client.get(
        f"/api/v1/network/assets/{asset_id}",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert alpha_get.status_code == 200

    # Tenant Beta cannot access it -> 404 Not Found
    beta_get = await async_client.get(
        f"/api/v1/network/assets/{asset_id}",
        headers={"Authorization": f"Bearer {tenant_beta_token}"},
    )
    assert beta_get.status_code == 404
