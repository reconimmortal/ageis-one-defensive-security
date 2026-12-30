"""AEGIS ONE — Database Connectivity & Async Session Management.

Manages connection pooling, transactions, and graceful health checks.
"""

import asyncio
from typing import AsyncGenerator

from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from backend.app.core.config import settings
from backend.app.core.logging import logger

# Create asynchronous engine with explicit pool bounds for PostgreSQL
_engine_kwargs: dict = {
    "echo": settings.AEGIS_DEBUG,
    "future": True,
    "pool_pre_ping": True,
}
if not settings.database_url.startswith("sqlite"):
    _engine_kwargs["pool_size"] = settings.POSTGRES_POOL_SIZE
    _engine_kwargs["max_overflow"] = settings.POSTGRES_MAX_OVERFLOW
    _engine_kwargs["pool_recycle"] = 1800

engine = create_async_engine(settings.database_url, **_engine_kwargs)

# Async session factory
AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False,
)


async def set_rls_tenant(session: AsyncSession, tenant_id: str) -> None:
    """Set transaction-local PostgreSQL RLS tenant context (fail-closed if empty)."""
    clean_tenant = (tenant_id or "").strip()
    if not clean_tenant:
        raise ValueError("Missing tenant_id: fail-closed.")
    bind = session.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": clean_tenant},
        )


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """Dependency injection yield for transactional database sessions."""
    async with AsyncSessionLocal() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


async def check_db_connectivity(timeout_seconds: float = 3.0) -> bool:
    """Verify database responsiveness within a strict timeout budget."""
    try:
        async with asyncio.timeout(timeout_seconds):
            async with AsyncSessionLocal() as session:
                result = await session.execute(text("SELECT 1"))
                return result.scalar() == 1
    except Exception as e:
        logger.warning(f"Database connectivity check failed: {str(e)}")
        return False
