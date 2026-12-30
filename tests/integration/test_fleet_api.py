"""Integration tests for DOM-N Enterprise & Fleet Management API."""

from __future__ import annotations

from collections.abc import AsyncGenerator

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from backend.app.api.v1.router import api_router
from backend.app.core.rbac import RoleName
from backend.app.core.security import create_access_token
from backend.app.db.base import Base
from backend.app.db.models import fleet_orm  # noqa: F401
from backend.app.db.session import get_db


@pytest_asyncio.fixture
async def db_session_factory() -> AsyncGenerator[async_sessionmaker[AsyncSession], None]:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", future=True)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    try:
        yield factory
    finally:
        await engine.dispose()


def _make_app(session_factory: async_sessionmaker[AsyncSession]) -> FastAPI:
    app = FastAPI()
    app.include_router(api_router, prefix="/api/v1")

    async def _override_get_db() -> AsyncGenerator[AsyncSession, None]:
        async with session_factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    app.dependency_overrides[get_db] = _override_get_db
    return app


def _auth_header(role: str, tenant_id: str, user_id: str = "u-1") -> dict[str, str]:
    token = create_access_token(
        subject=user_id,
        email=f"{user_id}@aegis.local",
        roles=[role],
        tenant_id=tenant_id,
    )
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.asyncio
async def test_unauthenticated_requests_rejected(
    db_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    app = _make_app(db_session_factory)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
        assert (await client.get("/api/v1/fleet/health")).status_code == 401
        assert (await client.post("/api/v1/fleet/nodes", json={"hostname": "h1"})).status_code == 401
        assert (await client.get("/api/v1/fleet/nodes")).status_code == 401


@pytest.mark.asyncio
async def test_rbac_denies_viewer_from_registering_node(
    db_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    app = _make_app(db_session_factory)
    headers = _auth_header(RoleName.READ_ONLY_VIEWER, "tenant-a", "viewer-1")
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
        resp = await client.post("/api/v1/fleet/nodes", json={"hostname": "h1"}, headers=headers)
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_fleet_persistence_and_tenant_isolation(
    db_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    app = _make_app(db_session_factory)
    owner_a = _auth_header(RoleName.PLATFORM_OWNER, "tenant-a", "owner-a")
    owner_b = _auth_header(RoleName.PLATFORM_OWNER, "tenant-b", "owner-b")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
        health = await client.get("/api/v1/fleet/health", headers=owner_a)
        assert health.status_code == 200
        assert health.json()["domain"] == "DOM-N"
        assert health.json()["mode"] == "advisory_inventory_human_approval_required"

        reg = await client.post(
            "/api/v1/fleet/nodes",
            json={
                "hostname": "sensor-win-01",
                "platform": "windows",
                "agent_version": "1.2.0",
                "posture_status": "healthy",
                "notes": "Bearer secret-token-should-redact",
            },
            headers=owner_a,
        )
        assert reg.status_code == 201
        node = reg.json()
        assert node["approval_gate"] == "human_approval_required"
        assert "secret-token-should-redact" not in node["notes"]
        node_id = node["node_id"]

        list_a = await client.get("/api/v1/fleet/nodes", headers=owner_a)
        assert list_a.status_code == 200
        assert len(list_a.json()) == 1

        summary_a = await client.get("/api/v1/fleet/summary", headers=owner_a)
        assert summary_a.status_code == 200
        assert summary_a.json()["total_nodes"] == 1

        list_b = await client.get("/api/v1/fleet/nodes", headers=owner_b)
        assert list_b.status_code == 200
        assert list_b.json() == []

        get_b = await client.get(f"/api/v1/fleet/nodes/{node_id}", headers=owner_b)
        assert get_b.status_code == 404
