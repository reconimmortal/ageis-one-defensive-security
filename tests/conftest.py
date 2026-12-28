"""AEGIS ONE — Test Configuration & Shared Fixtures."""

import os
import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from backend.app.db.migrations.manager import migration_manager
from backend.app.db.session import engine
from backend.app.main import app
from backend.app.services.iam_service import iam_service


@pytest.fixture(autouse=True)
def reset_rate_limiters():
    """Reset rate limiter state before and after each test to prevent cross-test state bleed.

    The auth_login_limiter and auth_sensitive_limiter are process-level singletons.
    Without this fixture the accumulated request counts from earlier tests cause
    legitimate login requests in later tests to receive HTTP 429.
    """
    from backend.app.core.rate_limit import auth_login_limiter, auth_sensitive_limiter
    auth_login_limiter.reset()
    auth_sensitive_limiter.reset()
    yield
    auth_login_limiter.reset()
    auth_sensitive_limiter.reset()


@pytest_asyncio.fixture(scope="session", autouse=True)
async def _migrate_phase10b_test_db():
    """Ensure Phase 10.1B IAM/session tables exist in the configured test database."""
    await migration_manager.apply_phase10b_migration(engine)
    yield


@pytest_asyncio.fixture
async def bootstrap_test_admin(_migrate_phase10b_test_db):
    """Ensure a test Platform Owner exists via the approved bootstrap_admin path."""
    email = os.environ.get("AEGIS_TEST_ADMIN_EMAIL", "test-owner@aegis-one.com")
    password = os.environ.get("AEGIS_TEST_ADMIN_PASSWORD", "AegisTestOwner2026!#99")
    await iam_service.bootstrap_admin(email=email, password=password)
    return {"email": email, "password": password}


@pytest_asyncio.fixture
async def async_client(_migrate_phase10b_test_db):
    """Provides an asynchronous HTTP test client bound to the FastAPI application."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client
