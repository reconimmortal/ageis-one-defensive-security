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

# Create asynchronous engine
engine = create_async_engine(
    settings.database_url,
    echo=settings.AEGIS_DEBUG,
    future=True,
    pool_pre_ping=True,
)

# Async session factory
AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False,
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
