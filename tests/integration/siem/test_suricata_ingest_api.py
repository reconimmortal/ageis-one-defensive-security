"""Integration tests for authenticated Suricata EVE-JSON ingestion."""

from __future__ import annotations

import json
import uuid

import pytest

from backend.app.core.rbac import RoleName
from backend.app.core.security import create_access_token
from backend.app.services.iam_service import iam_service


def _token(role: str, tenant_id: str) -> str:
    return create_access_token(
        subject=f"usr-{uuid.uuid4().hex[:8]}",
        email=f"op-{uuid.uuid4().hex[:6]}@aegis-one.com",
        roles=[role],
        tenant_id=tenant_id,
    )


@pytest.mark.asyncio
async def test_suricata_ingest_requires_auth(async_client):
    resp = await async_client.post(
        "/api/v1/siem/events/ingest/suricata",
        json={"eve_lines": []},
    )
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_suricata_ingest_rbac_denies_guest(async_client):
    await iam_service.create_tenant(tenant_id="tenant-suricata-a", display_name="Suricata A")
    tok = _token("guest", "tenant-suricata-a")
    resp = await async_client.post(
        "/api/v1/siem/events/ingest/suricata",
        headers={"Authorization": f"Bearer {tok}"},
        json={"eve_lines": []},
    )
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_suricata_ingest_persists_dedups_and_isolates_tenants(async_client):
    tenant_a = f"tenant-sur-a-{uuid.uuid4().hex[:6]}"
    tenant_b = f"tenant-sur-b-{uuid.uuid4().hex[:6]}"
    await iam_service.create_tenant(tenant_id=tenant_a, display_name="Suricata Tenant A")
    await iam_service.create_tenant(tenant_id=tenant_b, display_name="Suricata Tenant B")
    tok_a = _token(RoleName.SECURITY_ANALYST, tenant_a)
    tok_b = _token(RoleName.SECURITY_ANALYST, tenant_b)

    flow_line = json.dumps(
        {
            "timestamp": "2026-12-08T14:00:00.000000+0000",
            "flow_id": 1001,
            "event_type": "flow",
            "src_ip": "198.51.100.10",
            "dest_ip": "203.0.113.20",
            "proto": "UDP",
        }
    )
    stats_line = json.dumps(
        {
            "timestamp": "2026-12-08T14:00:01.000000+0000",
            "event_type": "stats",
        }
    )

    # First ingest: 1 accepted (flow), 1 unsupported (stats), 1 rejected (bad json)
    # Also attempts tenant_id spoofing in body -> must be ignored in favor of JWT tenant_a
    resp = await async_client.post(
        "/api/v1/siem/events/ingest/suricata",
        headers={"Authorization": f"Bearer {tok_a}"},
        json={
            "tenant_id": tenant_b,
            "eve_lines": [flow_line, stats_line, "{not-valid-json"],
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["tenant_id"] == tenant_a
    assert data["accepted"] == 1
    assert data["unsupported"] == 1
    assert data["rejected"] == 1

    # Duplicate ingest -> accepted == 0 (not persisted twice)
    resp_dup = await async_client.post(
        "/api/v1/siem/events/ingest/suricata",
        headers={"Authorization": f"Bearer {tok_a}"},
        json={"eve_lines": [flow_line]},
    )
    assert resp_dup.status_code == 200
    assert resp_dup.json()["accepted"] == 0

    # Tenant A sees its single persisted event; Tenant B does not
    ev_a = await async_client.get(
        "/api/v1/siem/events",
        headers={"Authorization": f"Bearer {tok_a}"},
    )
    assert ev_a.status_code == 200
    assert ev_a.json()["total"] == 1

    ev_b = await async_client.get(
        "/api/v1/siem/events",
        headers={"Authorization": f"Bearer {tok_b}"},
    )
    assert ev_b.status_code == 200
    assert ev_b.json()["total"] == 0


@pytest.mark.asyncio
async def test_suricata_ingest_enforces_line_limit(async_client):
    await iam_service.create_tenant(tenant_id="tenant-sur-limit", display_name="Suricata Limit")
    tok = _token(RoleName.SECURITY_ANALYST, "tenant-sur-limit")
    resp = await async_client.post(
        "/api/v1/siem/events/ingest/suricata",
        headers={"Authorization": f"Bearer {tok}"},
        json={"eve_lines": ["{}"] * 501},
    )
    assert resp.status_code == 413


@pytest.mark.asyncio
async def test_suricata_ingest_distinct_signatures_do_not_collide(async_client):
    tenant = f"tenant-sur-col-{uuid.uuid4().hex[:6]}"
    await iam_service.create_tenant(tenant_id=tenant, display_name="Suricata Collision")
    tok = _token(RoleName.SECURITY_ANALYST, tenant)

    base = {
        "timestamp": "2026-12-08T14:10:00.000000+0000",
        "flow_id": 2002,
        "event_type": "alert",
        "src_ip": "198.51.100.10",
        "dest_ip": "203.0.113.20",
        "proto": "TCP",
    }
    ev1 = json.dumps({**base, "alert": {"signature": "ET SCAN Nmap", "severity": 2}})
    ev2 = json.dumps({**base, "alert": {"signature": "ET EXPLOIT Attempt", "severity": 1}})

    r1 = await async_client.post(
        "/api/v1/siem/events/ingest/suricata",
        headers={"Authorization": f"Bearer {tok}"},
        json={"eve_lines": [ev1, ev2]},
    )
    assert r1.status_code == 200
    assert r1.json()["accepted"] == 2
    assert r1.json()["duplicates"] == 0
