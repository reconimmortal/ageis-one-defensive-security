"""Integration tests for Option B: dedicated iam_session_recovery_challenges.

Runs strictly against an isolated in-memory SQLite database migrated with 0010
and 0024 via migration_manager. Never touches aegis_one_db or existing admin sessions.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from backend.app.core.security import hash_password, hash_token
from backend.app.db.migrations.manager import migration_manager
from backend.app.db.models.iam_orm import (
    IamSession,
    IamSessionRecoveryChallenge,
    IamTenant,
    IamUser,
)
from backend.app.services.iam_service import IAMService


@pytest_asyncio.fixture
async def recovery_env():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")

    @event.listens_for(engine.sync_engine, "connect")
    def _enable_sqlite_fk(dbapi_conn, _connection_record):
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    await migration_manager.apply_phase10b_migration(engine)
    await migration_manager.execute_migration(engine, "0024", "up")
    sf = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    svc = IAMService(session_factory=sf)
    try:
        yield svc, sf
    finally:
        await engine.dispose()


async def _seed_user(sf, tenant_id: str, email: str, password: str) -> tuple[str, str]:
    user_id = str(uuid.uuid4())
    async with sf() as db:
        db.add(
            IamTenant(
                id=tenant_id,
                display_name=f"Recovery Test {tenant_id}",
                status="ACTIVE",
                plan_tier="ENTERPRISE",
                max_sessions_per_user=5,
            )
        )
        db.add(
            IamUser(
                id=user_id,
                tenant_id=tenant_id,
                email=email,
                password_hash=hash_password(password),
                roles='["SECURITY_ANALYST"]',
                is_active=True,
            )
        )
        await db.commit()
    return tenant_id, user_id


@pytest.mark.asyncio
async def test_session_recovery_lifecycle_and_security(recovery_env):
    svc, sf = recovery_env
    suffix = uuid.uuid4().hex[:8]
    test_pw = "Str0ng!Pass#" + suffix
    email_a = f"rec-a-{suffix}@example.test"
    email_b = f"rec-b-{suffix}@example.test"

    tenant_a, user_a = await _seed_user(sf, f"tenant-rec-a-{suffix}", email_a, test_pw)
    tenant_b, user_b = await _seed_user(sf, f"tenant-rec-b-{suffix}", email_b, test_pw)

    # 1. Fill all 5 active session slots for user_a
    session_ids: list[str] = []
    for _ in range(5):
        ok, msg, tokens = await svc.authenticate_user(
            email=email_a,
            password=test_pw,
            ip_address="127.0.0.1",
            user_agent="pytest-recovery",
            client_type="api",
        )
        assert ok, f"Expected login to succeed within cap: {msg}"
        assert tokens is not None
        session_ids.append(tokens["session_id"])

    # 2. 6th login must return SESSION_LIMIT_REACHED and issue a 5-min hashed challenge
    ok, _, data = await svc.authenticate_user(
        email=email_a,
        password=test_pw,
        ip_address="127.0.0.1",
        user_agent="pytest-recovery",
        client_type="api",
    )
    assert not ok and data is not None
    assert data["error_code"] == "SESSION_LIMIT_REACHED"
    raw_challenge = data["recovery_challenge_token"]
    assert raw_challenge
    assert len(data["eligible_sessions"]) == 5

    # 3. Verify SHA-256 hash stored (never raw token) and 5-minute TTL
    async with sf() as db:
        row = (
            await db.execute(
                select(IamSessionRecoveryChallenge).where(
                    IamSessionRecoveryChallenge.token_hash == hash_token(raw_challenge)
                )
            )
        ).scalar_one_or_none()
        assert row is not None
        assert row.token_hash != raw_challenge
        assert row.user_id == user_a
        assert row.tenant_id == tenant_a
        assert row.purpose == "session_recovery"
        assert row.consumed_at is None
        ttl = (row.expires_at - row.created_at).total_seconds()
        assert 295 <= ttl <= 305

    # 4. Invalid challenge rejected
    ok_inv, code_inv, _ = await svc.consume_recovery_challenge_and_revoke_session(
        challenge_token="invalid-" + uuid.uuid4().hex,
        session_id=session_ids[0],
        ip_address="127.0.0.1",
    )
    assert not ok_inv and code_inv == 401

    # 5. Cross-user / cross-tenant session rejected WITHOUT consuming challenge
    other_session_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    async with sf() as db:
        db.add(
            IamSession(
                session_id=other_session_id,
                user_id=user_b,
                tenant_id=tenant_b,
                refresh_hash=hash_token(uuid.uuid4().hex),
                family_id=str(uuid.uuid4()),
                client_type="api",
                created_at=now,
                last_rotated_at=now,
                expires_at=now + timedelta(days=1),
                is_revoked=False,
            )
        )
        await db.commit()

    ok_wrong, code_wrong, _ = await svc.consume_recovery_challenge_and_revoke_session(
        challenge_token=raw_challenge,
        session_id=other_session_id,
        ip_address="127.0.0.1",
    )
    assert not ok_wrong and code_wrong == 404

    # 6. Valid explicit single-session revocation succeeds
    ok_rev, code_rev, _ = await svc.consume_recovery_challenge_and_revoke_session(
        challenge_token=raw_challenge,
        session_id=session_ids[0],
        ip_address="127.0.0.1",
    )
    assert ok_rev and code_rev == 200

    # 7. Replay of consumed challenge is rejected
    ok_replay, code_replay, _ = await svc.consume_recovery_challenge_and_revoke_session(
        challenge_token=raw_challenge,
        session_id=session_ids[1],
        ip_address="127.0.0.1",
    )
    assert not ok_replay and code_replay == 401

    # 8. Retry login succeeds cleanly (back to cap 5)
    ok_retry, msg_retry, tokens_retry = await svc.authenticate_user(
        email=email_a,
        password=test_pw,
        ip_address="127.0.0.1",
        user_agent="pytest-recovery",
        client_type="api",
    )
    assert ok_retry, f"Retry login after explicit revocation should succeed: {msg_retry}"
    assert tokens_retry is not None

    # 9. Only target session revoked; remaining 4 original sessions stay active
    async with sf() as db:
        s0 = await db.get(IamSession, session_ids[0])
        s1 = await db.get(IamSession, session_ids[1])
        assert s0 is not None and s0.is_revoked is True
        assert s1 is not None and s1.is_revoked is False


@pytest.mark.asyncio
async def test_session_recovery_postgresql_16():
    """Verify Option B session recovery end-to-end on a disposable PostgreSQL 16 database.

    Creates a uniquely named database on the existing PG16 instance, applies migrations
    0010 + 0024 through migration_manager, verifies the full recovery lifecycle over
    postgresql+asyncpg, and drops only the disposable database in finally.
    Never touches aegis_one_db or prints credentials.
    """
    from sqlalchemy import text

    from backend.app.db.session import engine as base_engine

    base_url = base_engine.url
    if base_url.get_backend_name() != "postgresql":
        pytest.skip("Configured test engine is not PostgreSQL.")

    db_name = f"aegis_rec_verify_{uuid.uuid4().hex[:10]}"
    admin_url = base_url.set(database="postgres")
    test_url = base_url.set(database=db_name)

    admin_engine = create_async_engine(admin_url, isolation_level="AUTOCOMMIT")
    pg_engine = None
    try:
        async with admin_engine.connect() as conn:
            exists = (
                await conn.execute(
                    text("SELECT 1 FROM pg_database WHERE datname = :n"), {"n": db_name}
                )
            ).scalar()
            assert not exists, f"Refusing to reuse existing database {db_name}"
            await conn.execute(text(f'CREATE DATABASE "{db_name}"'))

        pg_engine = create_async_engine(test_url)
        async with pg_engine.connect() as conn:
            dialect_name = conn.dialect.name
            version_num = (await conn.execute(text("SHOW server_version_num"))).scalar()
            assert dialect_name == "postgresql"
            assert str(version_num).startswith("16")

        await migration_manager.apply_phase10b_migration(pg_engine)
        await migration_manager.execute_migration(pg_engine, "0024", "up")

        sf = async_sessionmaker(bind=pg_engine, class_=AsyncSession, expire_on_commit=False)
        svc = IAMService(session_factory=sf)

        suffix = uuid.uuid4().hex[:8]
        test_pw = "Str0ng!Pass#" + suffix
        email_a = f"pg-rec-a-{suffix}@example.test"
        email_b = f"pg-rec-b-{suffix}@example.test"
        tenant_a, user_a = await _seed_user(sf, f"pg-tenant-a-{suffix}", email_a, test_pw)
        tenant_b, user_b = await _seed_user(sf, f"pg-tenant-b-{suffix}", email_b, test_pw)

        session_ids: list[str] = []
        for _ in range(5):
            ok, msg, tokens = await svc.authenticate_user(
                email=email_a,
                password=test_pw,
                ip_address="127.0.0.1",
                user_agent="pytest-pg16-recovery",
                client_type="api",
            )
            assert ok, f"PG16 login within cap failed: {msg}"
            assert tokens is not None
            session_ids.append(tokens["session_id"])

        # 6th login triggers SESSION_LIMIT_REACHED with 5-min SHA-256 challenge
        ok, _, data = await svc.authenticate_user(
            email=email_a,
            password=test_pw,
            ip_address="127.0.0.1",
            user_agent="pytest-pg16-recovery",
            client_type="api",
        )
        assert not ok and data is not None and data["error_code"] == "SESSION_LIMIT_REACHED"
        raw_challenge = data["recovery_challenge_token"]
        assert len(data["eligible_sessions"]) == 5

        async with sf() as db:
            row = (
                await db.execute(
                    select(IamSessionRecoveryChallenge).where(
                        IamSessionRecoveryChallenge.token_hash == hash_token(raw_challenge)
                    )
                )
            ).scalar_one_or_none()
            assert row is not None and row.token_hash != raw_challenge
            assert row.user_id == user_a and row.tenant_id == tenant_a
            assert row.purpose == "session_recovery" and row.consumed_at is None

        # Cross-user/tenant session rejected without consuming challenge
        other_sid = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        async with sf() as db:
            db.add(
                IamSession(
                    session_id=other_sid,
                    user_id=user_b,
                    tenant_id=tenant_b,
                    refresh_hash=hash_token(uuid.uuid4().hex),
                    family_id=str(uuid.uuid4()),
                    client_type="api",
                    created_at=now,
                    last_rotated_at=now,
                    expires_at=now + timedelta(days=1),
                    is_revoked=False,
                )
            )
            await db.commit()

        ok_w, code_w, _ = await svc.consume_recovery_challenge_and_revoke_session(
            challenge_token=raw_challenge, session_id=other_sid, ip_address="127.0.0.1"
        )
        assert not ok_w and code_w == 404

        # Explicit revocation succeeds atomically on PG16
        ok_r, code_r, _ = await svc.consume_recovery_challenge_and_revoke_session(
            challenge_token=raw_challenge, session_id=session_ids[0], ip_address="127.0.0.1"
        )
        assert ok_r and code_r == 200

        # Replay rejected on PG16
        ok_rep, code_rep, _ = await svc.consume_recovery_challenge_and_revoke_session(
            challenge_token=raw_challenge, session_id=session_ids[1], ip_address="127.0.0.1"
        )
        assert not ok_rep and code_rep == 401

        # Retry login succeeds (cap 5 preserved)
        ok_retry, msg_retry, tokens_retry = await svc.authenticate_user(
            email=email_a,
            password=test_pw,
            ip_address="127.0.0.1",
            user_agent="pytest-pg16-recovery",
            client_type="api",
        )
        assert ok_retry and tokens_retry is not None, msg_retry

        # Verify only selected session revoked
        async with sf() as db:
            s0 = await db.get(IamSession, session_ids[0])
            s1 = await db.get(IamSession, session_ids[1])
            assert s0 is not None and s0.is_revoked is True
            assert s1 is not None and s1.is_revoked is False
    finally:
        if pg_engine is not None:
            await pg_engine.dispose()
        async with admin_engine.connect() as conn:
            await conn.execute(
                text(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = :n AND pid <> pg_backend_pid()"
                ),
                {"n": db_name},
            )
            await conn.execute(text(f'DROP DATABASE IF EXISTS "{db_name}"'))
        await admin_engine.dispose()
