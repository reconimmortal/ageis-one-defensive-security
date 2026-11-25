"""AEGIS ONE Phase 5 — Endpoint API Integration Tests.

Tests backend endpoint and FIM event API with authentication and authorization.
Uses AsyncClient test pattern matching Phase 3/4 patterns.
"""

import hashlib
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from backend.app.main import app
from backend.app.services.endpoint_service import endpoint_service
from backend.app.services.iam_service import iam_service


# --- Fixtures ---

@pytest_asyncio.fixture
async def admin_token(async_client):
    """Create and authenticate a Platform Owner user."""
    email = f"admin_{uuid.uuid4().hex[:6]}@test.com"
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
async def analyst_token(async_client):
    """Create and authenticate a Security Analyst user."""
    email = f"analyst_{uuid.uuid4().hex[:6]}@test.com"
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


def _make_device_id() -> str:
    return f"sensor-{uuid.uuid4().hex[:8]}-test"


def _make_registration_payload(device_id: str = None) -> Dict[str, Any]:
    device_id = device_id or _make_device_id()
    return {
        "device_id": device_id,
        "hostname": "test-endpoint-01",
        "platform_name": "Windows",
        "platform_version": "10.0.19041",
        "sensor_version": "1.0.0-phase5",
        "registered_at": datetime.now(timezone.utc).isoformat(),
    }


def _make_fim_event(device_id: str, event_type: str = "FILE_MODIFIED") -> Dict[str, Any]:
    return {
        "event_id": str(uuid.uuid4()),
        "schema_version": "1.0",
        "event_type": event_type,
        "severity": "MEDIUM",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "device_id": device_id,
        "hostname": "test-endpoint-01",
        "path": "C:\\test\\monitored\\config.ini",
        "sha256_before": "aaa" * 21 + "a",
        "sha256_after": "bbb" * 21 + "b",
        "sha256_baseline": "aaa" * 21 + "a",
        "file_size_bytes": 1024,
        "file_mtime": datetime.now(timezone.utc).isoformat(),
        "details": {"reason": "hash_mismatch"},
    }


# ============================================================
# 1. Authentication Required
# ============================================================

class TestEndpointAuthRequired:
    async def test_register_requires_auth(self, async_client):
        """Endpoint registration without token should return 401/403."""
        response = await async_client.post(
            "/api/v1/endpoints/register",
            json=_make_registration_payload(),
        )
        assert response.status_code in (401, 403)

    async def test_ingest_events_requires_auth(self, async_client):
        """FIM event ingestion without token should return 401/403."""
        response = await async_client.post(
            "/api/v1/endpoints/events",
            json={"events": []},
        )
        assert response.status_code in (401, 403)

    async def test_list_endpoints_requires_auth(self, async_client):
        """Endpoint listing without token should return 401/403."""
        response = await async_client.get("/api/v1/endpoints")
        assert response.status_code in (401, 403)

    async def test_query_fim_events_requires_auth(self, async_client):
        """FIM event query without token should return 401/403."""
        response = await async_client.get("/api/v1/endpoints/events/fim")
        assert response.status_code in (401, 403)

    async def test_revoked_token_rejected(self, async_client):
        """Revoked token should be rejected."""
        # Use a distinct dedicated user account so the admin fixture token is never revoked
        email = f"revoked_user_{uuid.uuid4().hex[:6]}@test.com"
        pw = "RevokeSecure2026!"
        await iam_service.create_tenant(tenant_id="org-test", display_name="Test Org")
        await iam_service.register_user(
            email=email, password=pw, organization_id="org-test",
            roles=["Security Analyst"],
        )
        login_resp = await async_client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": pw},
        )
        isolated_token = login_resp.json()["access_token"]
        # Logout to revoke
        await async_client.post(
            "/api/v1/auth/logout",
            headers={"Authorization": f"Bearer {isolated_token}"},
        )
        response = await async_client.get(
            "/api/v1/endpoints",
            headers={"Authorization": f"Bearer {isolated_token}"},
        )
        assert response.status_code == 401


# ============================================================
# 2. Endpoint Registration
# ============================================================

class TestEndpointRegistration:
    async def test_register_endpoint_success(self, async_client, admin_token):
        """Admin can register an endpoint."""
        payload = _make_registration_payload()
        response = await async_client.post(
            "/api/v1/endpoints/register",
            json=payload,
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert response.status_code == 201
        data = response.json()
        assert data["device_id"] == payload["device_id"]
        assert data["created"] is True

    async def test_register_duplicate_returns_update(self, async_client, admin_token):
        """Registering same device_id twice should succeed (409 or 200+update)."""
        payload = _make_registration_payload()
        await async_client.post(
            "/api/v1/endpoints/register",
            json=payload,
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        response = await async_client.post(
            "/api/v1/endpoints/register",
            json=payload,
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        # Second registration is an update — still succeeds
        assert response.status_code in (200, 201)

    async def test_registered_endpoint_appears_in_inventory(self, async_client, admin_token):
        """Registered endpoint should appear in /endpoints listing."""
        device_id = _make_device_id()
        payload = _make_registration_payload(device_id)
        await async_client.post(
            "/api/v1/endpoints/register",
            json=payload,
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        response = await async_client.get(
            "/api/v1/endpoints",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert response.status_code == 200
        data = response.json()
        device_ids = [e["device_id"] for e in data["endpoints"]]
        assert device_id in device_ids


# ============================================================
# 3. FIM Event Ingestion
# ============================================================

class TestFIMEventIngestion:
    async def test_ingest_single_event(self, async_client, admin_token):
        """Single FIM event should be accepted."""
        device_id = _make_device_id()
        event = _make_fim_event(device_id)
        response = await async_client.post(
            "/api/v1/endpoints/events",
            json={"events": [event]},
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert response.status_code == 202
        data = response.json()
        assert data["accepted"] == 1
        assert data["rejected"] == 0

    async def test_ingest_batch_events(self, async_client, admin_token):
        """Batch of events should all be accepted."""
        device_id = _make_device_id()
        events = [_make_fim_event(device_id) for _ in range(10)]
        response = await async_client.post(
            "/api/v1/endpoints/events",
            json={"events": events},
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert response.status_code == 202
        data = response.json()
        assert data["accepted"] == 10

    async def test_duplicate_event_id_rejected(self, async_client, admin_token):
        """Events with duplicate event_id should be rejected after first ingestion."""
        device_id = _make_device_id()
        event = _make_fim_event(device_id)
        fixed_id = str(uuid.uuid4())
        event["event_id"] = fixed_id

        # First ingestion
        await async_client.post(
            "/api/v1/endpoints/events",
            json={"events": [event]},
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        # Second ingestion with same event_id
        response = await async_client.post(
            "/api/v1/endpoints/events",
            json={"events": [event]},
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert response.status_code == 202
        data = response.json()
        assert data["rejected"] == 1

    async def test_empty_batch_accepted(self, async_client, admin_token):
        """Empty event batch should return 202 with 0 accepted."""
        response = await async_client.post(
            "/api/v1/endpoints/events",
            json={"events": []},
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert response.status_code == 202

    async def test_all_fim_event_types_accepted(self, async_client, admin_token):
        """All FIM event types should be accepted."""
        device_id = _make_device_id()
        event_types = [
            "FILE_CREATED", "FILE_MODIFIED", "FILE_DELETED", "FILE_RENAMED",
            "INTEGRITY_VIOLATION", "BASELINE_ESTABLISHED", "SENSOR_STARTED",
            "SENSOR_STOPPED", "SENSOR_HEALTH", "ENDPOINT_REGISTERED",
        ]
        events = []
        for et in event_types:
            e = _make_fim_event(device_id, event_type=et)
            events.append(e)

        response = await async_client.post(
            "/api/v1/endpoints/events",
            json={"events": events},
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert response.status_code == 202
        data = response.json()
        assert data["accepted"] == len(event_types)


# ============================================================
# 4. Event Query & Authorization
# ============================================================

class TestFIMEventQuery:
    async def test_admin_can_query_fim_events(self, async_client, admin_token):
        """Admin can query FIM events."""
        device_id = _make_device_id()
        event = _make_fim_event(device_id)
        await async_client.post(
            "/api/v1/endpoints/events",
            json={"events": [event]},
            headers={"Authorization": f"Bearer {admin_token}"},
        )

        response = await async_client.get(
            "/api/v1/endpoints/events/fim",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert response.status_code == 200
        data = response.json()
        assert "events" in data
        assert "total" in data

    async def test_analyst_can_query_fim_events(self, async_client, analyst_token):
        """Security Analyst can query FIM events (has alerts:read)."""
        response = await async_client.get(
            "/api/v1/endpoints/events/fim",
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
        assert response.status_code == 200

    async def test_filter_by_device_id(self, async_client, admin_token):
        """Querying by device_id should return only that device's events."""
        device_id = _make_device_id()
        event = _make_fim_event(device_id)
        await async_client.post(
            "/api/v1/endpoints/events",
            json={"events": [event]},
            headers={"Authorization": f"Bearer {admin_token}"},
        )

        response = await async_client.get(
            f"/api/v1/endpoints/events/fim?device_id={device_id}",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert response.status_code == 200
        data = response.json()
        for e in data["events"]:
            assert e["device_id"] == device_id

    async def test_filter_by_severity(self, async_client, admin_token):
        """Filter by severity should return only matching events."""
        device_id = _make_device_id()
        events = [
            {**_make_fim_event(device_id), "severity": "HIGH", "event_id": str(uuid.uuid4())},
            {**_make_fim_event(device_id), "severity": "INFO", "event_id": str(uuid.uuid4())},
        ]
        await async_client.post(
            "/api/v1/endpoints/events",
            json={"events": events},
            headers={"Authorization": f"Bearer {admin_token}"},
        )

        response = await async_client.get(
            f"/api/v1/endpoints/events/fim?device_id={device_id}&severity=HIGH",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert response.status_code == 200
        data = response.json()
        for e in data["events"]:
            assert e["severity"] == "HIGH"

    async def test_pagination_works(self, async_client, admin_token):
        """Pagination parameters should be respected."""
        device_id = _make_device_id()
        events = [_make_fim_event(device_id) for _ in range(20)]
        await async_client.post(
            "/api/v1/endpoints/events",
            json={"events": events},
            headers={"Authorization": f"Bearer {admin_token}"},
        )

        response = await async_client.get(
            f"/api/v1/endpoints/events/fim?device_id={device_id}&limit=5&offset=0",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert response.status_code == 200
        data = response.json()
        assert len(data["events"]) <= 5


# ============================================================
# 5. Health Reporting
# ============================================================

class TestSensorHealthAPI:
    async def test_health_report_accepted(self, async_client, admin_token):
        """Health report from authenticated sensor should be accepted."""
        device_id = _make_device_id()
        payload = {
            "device_id": device_id,
            "hostname": "test-host",
            "uptime_seconds": 3600,
            "queue_depth": 50,
            "queue_capacity": 10000,
            "queue_utilization_pct": 0.5,
            "fim_status": "running",
            "platform": "Windows",
            "python_version": "3.11.0",
        }
        response = await async_client.post(
            "/api/v1/endpoints/health",
            json=payload,
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert response.status_code == 202

    async def test_health_report_requires_auth(self, async_client):
        """Health report without token should be rejected."""
        response = await async_client.post(
            "/api/v1/endpoints/health",
            json={"device_id": "x", "hostname": "h", "uptime_seconds": 0,
                  "queue_depth": 0, "queue_capacity": 1, "queue_utilization_pct": 0.0,
                  "fim_status": "running", "platform": "Windows", "python_version": "3.11"},
        )
        assert response.status_code in (401, 403)


# ============================================================
# 6. Endpoint Inventory Authorization
# ============================================================

class TestEndpointInventoryAuth:
    async def test_unprivileged_role_cannot_list_endpoints(self, async_client):
        """User without assets:read permission should be denied access with HTTP 403."""
        email = f"guest_{uuid.uuid4().hex[:6]}@test.com"
        pw = "GuestSecure2026!"
        await iam_service.create_tenant(tenant_id="org-test", display_name="Test Org")
        await iam_service.register_user(
            email=email, password=pw, organization_id="org-test",
            roles=["Guest"]
        )
        login = await async_client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": pw},
        )
        token = login.json()["access_token"]

        response = await async_client.get(
            "/api/v1/endpoints",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert response.status_code == 403

    async def test_get_nonexistent_endpoint_returns_404(self, async_client, admin_token):
        """Querying non-existent device_id should return 404."""
        response = await async_client.get(
            "/api/v1/endpoints/sensor-does-not-exist-00000000",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert response.status_code == 404

    async def test_analyst_can_list_endpoints(self, async_client, analyst_token):
        """Security Analyst has assets:read and can list endpoints."""
        response = await async_client.get(
            "/api/v1/endpoints",
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
        assert response.status_code == 200


# ============================================================
# 7. Event Timestamp and Device Identity Preservation
# ============================================================

class TestEventIntegrity:
    async def test_event_timestamp_preserved(self, async_client, admin_token):
        """Original event timestamp should be preserved, not overwritten."""
        device_id = _make_device_id()
        original_ts = "2026-11-22T00:00:00+00:00"
        event = {**_make_fim_event(device_id), "timestamp": original_ts}
        await async_client.post(
            "/api/v1/endpoints/events",
            json={"events": [event]},
            headers={"Authorization": f"Bearer {admin_token}"},
        )

        response = await async_client.get(
            f"/api/v1/endpoints/events/fim?device_id={device_id}",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        data = response.json()
        found = [e for e in data["events"] if e["device_id"] == device_id]
        assert any(e["timestamp"] == original_ts for e in found)

    async def test_device_id_preserved_in_events(self, async_client, admin_token):
        """Device identity should be preserved in stored events."""
        device_id = _make_device_id()
        event = _make_fim_event(device_id)
        await async_client.post(
            "/api/v1/endpoints/events",
            json={"events": [event]},
            headers={"Authorization": f"Bearer {admin_token}"},
        )

        response = await async_client.get(
            f"/api/v1/endpoints/events/fim?device_id={device_id}",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        data = response.json()
        for e in data["events"]:
            assert e["device_id"] == device_id
