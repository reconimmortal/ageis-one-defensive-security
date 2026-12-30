"""PostgreSQL integration tests for the FIM-to-SIEM bridge (RLS, dedup, rollback)."""

import uuid
from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select, text
from sqlalchemy.exc import DBAPIError

from backend.app.core.rbac import RoleName
from backend.app.core.security import create_access_token
from backend.app.db.models.endpoint_orm import FIMEventORM
from backend.app.db.models.siem_orm import SIEMAlertORM, SIEMEventORM, SIEMIncidentORM
from backend.app.db.session import AsyncSessionLocal, engine
from backend.app.main import app
from backend.app.services.endpoint_service import endpoint_service
from backend.app.services.siem_service import siem_service


async def _pg_available() -> bool:
    if engine.dialect.name != "postgresql":
        return False
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


def _sensor_token(tenant_id: str) -> str:
    return create_access_token(
        subject=f"sensor-{tenant_id}",
        email=f"sensor@{tenant_id}.local",
        roles=[str(RoleName.ENDPOINT_SENSOR)],
        tenant_id=tenant_id,
    )


async def _ensure_tenant(tenant_id: str) -> None:
    async with AsyncSessionLocal() as session:
        async with session.begin():
            await session.execute(
                text(
                    "INSERT INTO iam_tenants (id, display_name, status, plan_tier, created_by) "
                    "VALUES (:tid, :name, 'ACTIVE', 'enterprise', 'test_fim_siem_bridge_pg') "
                    "ON CONFLICT (id) DO NOTHING"
                ),
                {"tid": tenant_id, "name": f"Test Tenant {tenant_id}"},
            )


async def _cleanup_tenant(tenant_id: str) -> None:
    async with AsyncSessionLocal() as session:
        async with session.begin():
            await session.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": tenant_id},
            )
            await session.execute(delete(SIEMIncidentORM).where(SIEMIncidentORM.tenant_id == tenant_id))
            await session.execute(delete(SIEMAlertORM).where(SIEMAlertORM.tenant_id == tenant_id))
            await session.execute(delete(SIEMEventORM).where(SIEMEventORM.tenant_id == tenant_id))
            await session.execute(delete(FIMEventORM).where(FIMEventORM.tenant_id == tenant_id))
            await session.execute(text("DELETE FROM iam_tenants WHERE id = :tid"), {"tid": tenant_id})
    siem_service._events_by_tenant.pop(tenant_id, None)
    siem_service._alerts_by_tenant.pop(tenant_id, None)
    siem_service._incidents_by_tenant.pop(tenant_id, None)
    siem_service._dedup_cache_by_tenant.pop(tenant_id, None)


@pytest.mark.asyncio
async def test_pg_fim_to_siem_bridge_dedup_and_rls_isolation():
    if not await _pg_available():
        pytest.skip("Live PostgreSQL not configured in this test environment")

    tenant_a = f"t-bridge-a-{uuid.uuid4().hex[:8]}"
    tenant_b = f"t-bridge-b-{uuid.uuid4().hex[:8]}"
    eid = f"fim-pg-{uuid.uuid4().hex[:12]}"
    dev_id = f"dev-pg-{uuid.uuid4().hex[:8]}"
    sha_after = "c" * 64
    sha_base = "d" * 64

    payload = {
        "events": [
            {
                "event_id": eid,
                "event_type": "INTEGRITY_VIOLATION",
                "severity": "HIGH",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "device_id": dev_id,
                "hostname": "WIN-PG-TEST",
                "path": r"C:\Temp\aegis_fim_lab\pg_probe.txt",
                "sha256_before": sha_base,
                "sha256_after": sha_after,
                "sha256_baseline": sha_base,
                "details": {"reason": "pg_bridge_test"},
            }
        ]
    }
    headers_a = {"Authorization": f"Bearer {_sensor_token(tenant_a)}"}

    try:
        await _ensure_tenant(tenant_a)
        await _ensure_tenant(tenant_b)
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp1 = await client.post("/api/v1/endpoints/events", json=payload, headers=headers_a)
            assert resp1.status_code == 202
            assert resp1.json()["accepted"] == 1

            # Duplicate submission must be rejected and must NOT create duplicate SIEM rows
            resp2 = await client.post("/api/v1/endpoints/events", json=payload, headers=headers_a)
            assert resp2.status_code == 202
            assert resp2.json()["accepted"] == 0
            assert resp2.json()["rejected"] == 1

        # Verify Tenant A sees persisted FIM, SIEM event, and RULE-004 alert in PostgreSQL
        async with AsyncSessionLocal() as session:
            await session.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": tenant_a},
            )
            fim_rows = (await session.execute(select(FIMEventORM).where(FIMEventORM.event_id == eid))).scalars().all()
            siem_ev_rows = (await session.execute(select(SIEMEventORM).where(SIEMEventORM.event_id == eid))).scalars().all()
            siem_al_rows = (
                await session.execute(select(SIEMAlertORM).where(SIEMAlertORM.tenant_id == tenant_a))
            ).scalars().all()

            assert len(fim_rows) == 1
            assert len(siem_ev_rows) == 1
            assert siem_ev_rows[0].asset_id == dev_id
            assert siem_ev_rows[0].details["sha256_after"] == sha_after
            assert len(siem_al_rows) == 1
            assert siem_al_rows[0].rule_id == "RULE-004"

        # Verify Cross-Tenant Isolation: Tenant B sees 0 rows under RLS
        async with AsyncSessionLocal() as session:
            await session.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": tenant_b},
            )
            assert (await session.execute(select(FIMEventORM))).scalars().all() == []
            assert (await session.execute(select(SIEMEventORM))).scalars().all() == []
            assert (await session.execute(select(SIEMAlertORM))).scalars().all() == []

        # Verify Missing Tenant Context Fail-Closed: 0 rows returned, INSERT rejected by RLS
        async with AsyncSessionLocal() as session:
            assert (await session.execute(select(SIEMEventORM))).scalars().all() == []
            assert (await session.execute(select(SIEMAlertORM))).scalars().all() == []
            with pytest.raises(DBAPIError):
                await session.execute(
                    text(
                        "INSERT INTO siem_events (id, event_id, timestamp, source, tenant_id, category, event_type, details, correlation_id) "
                        "VALUES (:id, :eid, NOW(), 'test', 'spoof-tenant', 'ENDPOINT_FIM', 'FILE_MODIFIED', '{}'::json, 'corr-1')"
                    ),
                    {"id": str(uuid.uuid4()), "eid": f"spoof-{uuid.uuid4().hex[:8]}"},
                )
                await session.commit()
    finally:
        await _cleanup_tenant(tenant_a)
        await _cleanup_tenant(tenant_b)
        await engine.dispose()


@pytest.mark.asyncio
async def test_pg_transaction_rollback_leaves_db_and_cache_clean():
    if not await _pg_available():
        pytest.skip("Live PostgreSQL not configured in this test environment")

    tenant_rb = f"t-bridge-rb-{uuid.uuid4().hex[:8]}"
    eid = f"fim-rb-{uuid.uuid4().hex[:12]}"
    dev_id = f"dev-rb-{uuid.uuid4().hex[:8]}"
    payload = {
        "events": [
            {
                "event_id": eid,
                "event_type": "INTEGRITY_VIOLATION",
                "severity": "HIGH",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "device_id": dev_id,
                "hostname": "WIN-RB-TEST",
                "path": r"C:\Temp\aegis_fim_lab\rb_probe.txt",
                "sha256_after": "e" * 64,
                "sha256_baseline": "f" * 64,
            }
        ]
    }
    headers = {"Authorization": f"Bearer {_sensor_token(tenant_rb)}"}

    try:
        await _ensure_tenant(tenant_rb)
        transport = ASGITransport(app=app)
        with patch.object(
            siem_service,
            "persist_pg_bundle_in_tx",
            new=AsyncMock(side_effect=RuntimeError("simulated_siem_write_failure")),
        ):
            async with AsyncClient(transport=transport, base_url="http://test") as client:
                with pytest.raises(RuntimeError, match="simulated_siem_write_failure"):
                    await client.post("/api/v1/endpoints/events", json=payload, headers=headers)

        # Neither fim_events nor siem_events should exist in PostgreSQL
        async with AsyncSessionLocal() as session:
            await session.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": tenant_rb},
            )
            assert (await session.execute(select(FIMEventORM).where(FIMEventORM.event_id == eid))).scalars().all() == []
            assert (await session.execute(select(SIEMEventORM).where(SIEMEventORM.event_id == eid))).scalars().all() == []

        # In-memory caches must also remain empty
        assert endpoint_service.get_fim_events(device_id=dev_id, tenant_id=tenant_rb) == []
        _, evs = siem_service.get_events(tenant_id=tenant_rb)
        assert evs == []
    finally:
        await _cleanup_tenant(tenant_rb)
        await engine.dispose()
