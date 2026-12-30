"""Pytest fixtures for Phase 8 Network Security unit & API tests."""

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from backend.app.core.rbac import RoleName
from backend.app.core.security import create_access_token
from backend.app.db.models.iam_orm import IamTenant
from backend.app.db.session import AsyncSessionLocal
from backend.app.main import app
from backend.app.services.network_asset_service import network_asset_service


@pytest_asyncio.fixture(autouse=True)
async def seed_phase8_tenants():
    """Seed IamTenant rows required by TenantContextMiddleware for Phase 8 JWT tokens."""
    from tests.conftest import _assert_not_protected_db

    bound_engine = AsyncSessionLocal.kw.get("bind")
    if bound_engine is not None:
        _assert_not_protected_db(str(bound_engine.url))
    async with AsyncSessionLocal() as db:
        for tid, name in [
            ("tenant_alpha", "Tenant Alpha"),
            ("tenant_beta", "Tenant Beta"),
        ]:
            existing = await db.get(IamTenant, tid)
            if existing is None:
                db.add(IamTenant(id=tid, display_name=name, status="ACTIVE", plan_tier="standard"))
        await db.commit()
    yield


@pytest.fixture(autouse=True)
def reset_network_service():
    """Ensure in-memory service state is clean before each test."""
    network_asset_service._assets_by_tenant.clear()
    network_asset_service._asset_ip_index.clear()
    network_asset_service._asset_mac_index.clear()
    network_asset_service._adapters_by_id.clear()
    network_asset_service._api_key_hash_index.clear()
    network_asset_service._rate_limits_by_adapter.clear()
    network_asset_service._adapter_queue_depth.clear()
    network_asset_service._adapter_queue_bytes.clear()
    network_asset_service._tenant_event_counts.clear()
    network_asset_service._tenant_memory_bytes.clear()
    network_asset_service.events_dropped_backpressure_total = 0
    network_asset_service.bytes_dropped_backpressure_total = 0
    yield


@pytest.fixture
def analyst_token() -> str:
    """Security Analyst JWT token with assets:read and alerts:read permissions."""
    return create_access_token(
        subject="usr_analyst_01",
        tenant_id="tenant_alpha",
        email="analyst@tenant-alpha.com",
        roles=[RoleName.SECURITY_ANALYST],
    )


@pytest.fixture
def admin_token() -> str:
    """Platform Owner JWT token with all permissions."""
    return create_access_token(
        subject="usr_admin_01",
        tenant_id="tenant_alpha",
        email="admin@tenant-alpha.com",
        roles=[RoleName.PLATFORM_OWNER],
    )


@pytest.fixture
def tenant_beta_token() -> str:
    """Security Analyst JWT token for an isolated second tenant."""
    return create_access_token(
        subject="usr_beta_01",
        tenant_id="tenant_beta",
        email="analyst@tenant-beta.com",
        roles=[RoleName.SECURITY_ANALYST],
    )


@pytest_asyncio.fixture
async def async_client() -> AsyncClient:
    """Async test client bound to FastAPI application."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client
