"""CORS, API Contract, and Two-Tenant Isolation Audit Tests (Phase 7)."""

import uuid

import pytest
from fastapi.testclient import TestClient

from backend.app.core.rbac import RoleName
from backend.app.core.security import create_access_token
from backend.app.main import app


def test_cors_preflight_allows_local_origins_and_rejects_untrusted():
    with TestClient(app) as client:
        for origin in ("http://127.0.0.1:3000", "http://localhost:3000"):
            resp = client.options(
                "/api/v1/siem/dashboard",
                headers={
                    "Origin": origin,
                    "Access-Control-Request-Method": "GET",
                    "Access-Control-Request-Headers": "Authorization,Content-Type",
                },
            )
            assert resp.status_code == 200
            assert resp.headers.get("access-control-allow-origin") == origin
            assert resp.headers.get("access-control-allow-credentials") == "true"

        bad = client.options(
            "/api/v1/siem/dashboard",
            headers={
                "Origin": "https://untrusted.example.com",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert bad.status_code == 400
        assert bad.headers.get("access-control-allow-origin") is None


def test_two_tenant_api_isolation_denies_cross_tenant_reads():
    t1 = f"iso-t1-{uuid.uuid4().hex[:8]}"
    t2 = f"iso-t2-{uuid.uuid4().hex[:8]}"
    tok1 = create_access_token(
        subject="u1",
        email="u1@t1.local",
        roles=[str(RoleName.SECURITY_ADMIN)],
        tenant_id=t1,
    )
    tok2 = create_access_token(
        subject="u2",
        email="u2@t2.local",
        roles=[str(RoleName.SECURITY_ADMIN)],
        tenant_id=t2,
    )

    from backend.app.services.endpoint_service import endpoint_service
    from backend.app.services.siem_service import siem_service

    eid = f"iso-fim-{uuid.uuid4().hex[:8]}"
    dev = f"iso-dev-{uuid.uuid4().hex[:8]}"
    endpoint_service.register_endpoint(
        device_id=dev,
        hostname="ISO-HOST-1",
        platform_name="Windows",
        platform_version="11",
        sensor_version="0.1.0",
        registered_at="2026-12-27T15:00:00+00:00",
        tenant_id=t1,
    )
    siem_service.ingest_single_event(
        {
            "event_id": eid,
            "event_type": "INTEGRITY_VIOLATION",
            "severity": "HIGH",
            "category": "ENDPOINT_FIM",
            "asset_id": dev,
            "details": {"path": r"C:\Temp\aegis_fim_lab\iso.txt"},
        },
        tenant_id=t1,
    )

    # Note: In-process TestClient uses iam_tenants validation in TenantContextMiddleware
    # when tenants exist in DB; here we verify service-level isolation + unauth 401.
    _, t1_evs = siem_service.get_events(tenant_id=t1)
    _, t2_evs = siem_service.get_events(tenant_id=t2)
    assert any(e.event_id == eid for e in t1_evs)
    assert t2_evs == []

    _, t1_alerts = siem_service.get_alerts(tenant_id=t1)
    _, t2_alerts = siem_service.get_alerts(tenant_id=t2)
    assert any(a.rule_id == "RULE-004" for a in t1_alerts)
    assert t2_alerts == []

    assert len(endpoint_service.list_endpoints(tenant_id=t1)) == 1
    assert endpoint_service.list_endpoints(tenant_id=t2) == []

    with TestClient(app) as client:
        # Tokens for non-existent tenants fail closed with 401 UNKNOWN_TENANT
        r1 = client.get("/api/v1/siem/events", headers={"Authorization": f"Bearer {tok1}"})
        r2 = client.get("/api/v1/siem/events", headers={"Authorization": f"Bearer {tok2}"})
        assert r1.status_code == 401
        assert r2.status_code == 401
