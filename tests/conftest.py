"""AEGIS ONE — Test Configuration & Shared Fixtures."""

import atexit
import os
import shutil
import tempfile
from pathlib import Path
from urllib.parse import urlparse

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

# ---------------------------------------------------------------------------
# Fail-closed disposable test database isolation (MUST run before app imports)
# ---------------------------------------------------------------------------
_PROTECTED_DB_TARGETS = frozenset({
    "aegis_one_db",
    "aegis_one_dev.db",
    "aegis_one_clean_dev.db",
    "aegis_one_stage1_test.db",
    "aegis_one_stage2_test.db",
})

_TEST_DB_TEMP_DIR: str | None = None
_TEST_DB_PATH: Path | None = None


def _extract_db_target_name(db_url: str) -> str:
    """Return the normalized database/file name without exposing credentials."""
    parsed = urlparse(db_url)
    path = parsed.path or ""
    if path.startswith("/") and len(path) > 2 and path[2] == ":":
        path = path[1:]
    return Path(path.lstrip("/")).name.lower() if path else ""


def _assert_not_protected_db(db_url: str) -> None:
    """Fail closed if a test database URL resolves to a protected database."""
    target = _extract_db_target_name(db_url)
    if target in _PROTECTED_DB_TARGETS:
        raise RuntimeError(
            f"SAFETY BLOCK: Test process attempted to use protected database '{target}'. "
            "Refusing to run migrations or tests."
        )


def _cleanup_temp_test_db() -> None:
    """Remove only the disposable temp directory created by this test process."""
    if _TEST_DB_TEMP_DIR and Path(_TEST_DB_TEMP_DIR).exists():
        shutil.rmtree(_TEST_DB_TEMP_DIR, ignore_errors=True)


if not os.environ.get("DATABASE_URL_OVERRIDE"):
    _TEST_DB_TEMP_DIR = tempfile.mkdtemp(prefix="aegis_test_db_")
    _TEST_DB_PATH = Path(_TEST_DB_TEMP_DIR) / "aegis_one_isolated_test.db"
    os.environ["DATABASE_URL_OVERRIDE"] = f"sqlite+aiosqlite:///{_TEST_DB_PATH.as_posix()}"
    atexit.register(_cleanup_temp_test_db)
else:
    _assert_not_protected_db(os.environ["DATABASE_URL_OVERRIDE"])

from backend.app.core.config import settings  # noqa: E402
from backend.app.db.migrations.manager import migration_manager  # noqa: E402
from backend.app.db.session import engine  # noqa: E402
from backend.app.main import app  # noqa: E402
from backend.app.services.iam_service import iam_service  # noqa: E402

# Re-verify the effective resolved settings URL before any fixture executes.
_assert_not_protected_db(settings.database_url)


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
    """Ensure Phase 10.1B IAM/session, 0006 SIEM, and 0025 endpoint/FIM tables exist in the isolated test database."""
    _assert_not_protected_db(str(engine.url))
    await migration_manager.apply_phase10b_migration(engine)
    await migration_manager.apply_phase6_migration(engine)
    await migration_manager.execute_migration(engine, "0025", "up")
    await engine.dispose()
    yield
    await engine.dispose()


@pytest_asyncio.fixture(autouse=True)
async def _dispose_async_engine_after_test():
    """Dispose pooled asyncpg connections after each test to prevent cross-loop reuse on Windows."""
    yield
    await engine.dispose()
    engine.sync_engine.dispose()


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
