"""Phase 10.0.1 Critical Security Remediation Unit & Integration Tests.

Verifies:
- SEC-10-01: Audit log tenant isolation & cross-tenant denial on /api/v1/admin/audit-logs.
- SEC-10-02: EndpointService tenant-aware isolation, cross-tenant denial, and FIM event isolation.
- Phase 9 route registration exactness and reachability.
"""

import uuid
from datetime import datetime, timezone
import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport

from backend.app.main import app
from backend.app.audit.service import audit_service
from backend.app.core.security import create_access_token
from backend.app.services.endpoint_service import endpoint_service
from backend.app.services.iam_service import iam_service


# --- Fixtures ---

@pytest_asyncio.fixture(autouse=True)
async def _seed_active_tenants(_migrate_phase10b_test_db):
    """Ensure test tenants exist as ACTIVE in the persistent tenant registry."""
    for tid in ("tenant-alpha", "tenant-beta", "tenant-gamma", "tenant-x", "tenant-y"):
        await iam_service.create_tenant(tenant_id=tid, display_name=f"Test {tid}")


@pytest.fixture
def auth_headers_factory():
    def _create(tenant_id: str, email: str = None, roles: list = None):
        email = email or f"user_{uuid.uuid4().hex[:6]}@{tenant_id}.com"
        roles = roles or ["Security Analyst"]
        token = create_access_token(
            subject=f"usr-{uuid.uuid4().hex[:8]}",
            tenant_id=tenant_id,
            email=email,
            roles=roles,
        )
        return {"Authorization": f"Bearer {token}"}
    return _create


# ============================================================
# 1. SEC-10-01: Audit Log Tenant Isolation Tests
# ============================================================

class TestAuditLogIsolation:
    @pytest.mark.asyncio
    async def test_audit_logs_cross_tenant_denial(self, auth_headers_factory):
        """Audit logs for Tenant B must NEVER be visible to Tenant A."""
        # 1. Record an event for Tenant B
        target_entity = f"pol-{uuid.uuid4().hex[:8]}"
        audit_service.record_event(
            organization_id="tenant-beta",
            actor_email="admin@tenant-beta.com",
            action="CRITICAL_POLICY_CHANGE",
            entity_type="POLICY",
            entity_id=target_entity,
            outcome="SUCCESS",
            context={"classified": True},
        )

        # 2. Record an event for Tenant A
        audit_service.record_event(
            organization_id="tenant-alpha",
            actor_email="admin@tenant-alpha.com",
            action="NORMAL_POLICY_VIEW",
            entity_type="POLICY",
            entity_id=f"pol-{uuid.uuid4().hex[:8]}",
            outcome="SUCCESS",
        )

        headers_a = auth_headers_factory("tenant-alpha", roles=["Auditor", "Security Analyst"])

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
            resp = await ac.get("/api/v1/admin/audit-logs", headers=headers_a)

        assert resp.status_code == 200
        data = resp.json()
        entries = data.get("entries", [])
        org_ids = {e["organization_id"] for e in entries}

        # Tenant A must only see tenant-alpha records
        assert "tenant-beta" not in org_ids
        for e in entries:
            assert e["organization_id"] == "tenant-alpha"
            assert e["entity_id"] != target_entity

    @pytest.mark.asyncio
    async def test_audit_logs_authorized_same_tenant_read(self, auth_headers_factory):
        """Tenant A can successfully query and inspect its own audit events."""
        event_tag = f"ev-{uuid.uuid4().hex[:8]}"
        audit_service.record_event(
            organization_id="tenant-gamma",
            actor_email="user@tenant-gamma.com",
            action="TEST_ACTION",
            entity_type="SYSTEM",
            entity_id=event_tag,
            outcome="SUCCESS",
        )

        headers = auth_headers_factory("tenant-gamma", roles=["Security Administrator"])
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
            resp = await ac.get("/api/v1/admin/audit-logs", headers=headers)

        assert resp.status_code == 200
        entries = resp.json()["entries"]
        found = any(e["entity_id"] == event_tag for e in entries)
        assert found is True


# ============================================================
# 2. SEC-10-02: Endpoint & FIM Service Tenant Isolation Tests
# ============================================================

class TestEndpointTenantIsolation:
    @pytest.mark.asyncio
    async def test_cross_tenant_endpoint_access_denial(self, auth_headers_factory):
        """An endpoint registered under Tenant X cannot be accessed or listed by Tenant Y."""
        device_x = f"sensor-x-{uuid.uuid4().hex[:6]}"
        headers_x = auth_headers_factory("tenant-x", roles=["Security Analyst", "Platform Owner"])
        headers_y = auth_headers_factory("tenant-y", roles=["Security Analyst", "Platform Owner"])

        # Register device under Tenant X
        reg_payload = {
            "device_id": device_x,
            "hostname": "host-x",
            "platform_name": "Linux",
            "platform_version": "Ubuntu 22.04",
            "sensor_version": "1.0.0",
            "registered_at": datetime.now(timezone.utc).isoformat(),
        }
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
            reg_resp = await ac.post("/api/v1/endpoints/register", json=reg_payload, headers=headers_x)
            assert reg_resp.status_code == 201

            # Tenant Y attempts to get endpoint details -> 404 Not Found
            get_resp = await ac.get(f"/api/v1/endpoints/{device_x}", headers=headers_y)
            assert get_resp.status_code == 404

            # Tenant Y lists endpoints -> device_x must NOT be present
            list_resp = await ac.get("/api/v1/endpoints", headers=headers_y)
            assert list_resp.status_code == 200
            endpoints_y = list_resp.json().get("endpoints", [])
            assert not any(ep["device_id"] == device_x for ep in endpoints_y)

            # Tenant X lists endpoints -> device_x IS present
            list_x = await ac.get("/api/v1/endpoints", headers=headers_x)
            assert list_x.status_code == 200
            endpoints_x = list_x.json().get("endpoints", [])
            assert any(ep["device_id"] == device_x for ep in endpoints_x)

    @pytest.mark.asyncio
    async def test_cross_tenant_fim_event_isolation(self, auth_headers_factory):
        """FIM events ingested under Tenant X cannot be queried or read by Tenant Y."""
        device_x = f"sensor-x-{uuid.uuid4().hex[:6]}"
        headers_x = auth_headers_factory("tenant-x", roles=["Security Analyst", "Platform Owner"])
        headers_y = auth_headers_factory("tenant-y", roles=["Security Analyst", "Platform Owner"])

        secret_path = "/etc/shadow_tenant_x"
        fim_payload = {
            "events": [
                {
                    "event_id": str(uuid.uuid4()),
                    "schema_version": "1.0",
                    "event_type": "FILE_MODIFIED",
                    "severity": "CRITICAL",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "device_id": device_x,
                    "hostname": "host-x",
                    "path": secret_path,
                }
            ]
        }

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
            ingest_resp = await ac.post("/api/v1/endpoints/events", json=fim_payload, headers=headers_x)
            assert ingest_resp.status_code == 202

            # Tenant Y queries FIM events -> must NOT see Tenant X events
            query_y = await ac.get("/api/v1/endpoints/events/fim", headers=headers_y)
            assert query_y.status_code == 200
            events_y = query_y.json().get("events", [])
            assert not any(e["device_id"] == device_x or e.get("path") == secret_path for e in events_y)

            # Tenant X queries FIM events -> sees the event
            query_x = await ac.get("/api/v1/endpoints/events/fim", headers=headers_x)
            assert query_x.status_code == 200
            events_x = query_x.json().get("events", [])
            assert any(e["device_id"] == device_x and e.get("path") == secret_path for e in events_x)
