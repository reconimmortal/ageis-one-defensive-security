"""AEGIS ONE Phase 10.1B Gate 2 — ORM Schema & Relationship Unit Tests.

Verifies exact 1:1 alignment between Gate 1 migration 0010 SQL and Gate 2 ORM models
(iam_tenants, iam_users, iam_sessions, iam_revoked_tokens, iam_invitations),
including primary/foreign keys, nullability, uniqueness, indexes, relationships,
and negative integrity constraints.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from sqlalchemy import event, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from backend.app.db.migrations.manager import migration_manager
from backend.app.db.models.iam_orm import (
    Base,
    IamInvitation,
    IamRevokedToken,
    IamSession,
    IamTenant,
    IamUser,
)


@pytest_asyncio.fixture
async def migrated_session_factory():
    """Create an in-memory SQLite DB migrated with 0010 and foreign keys enabled."""
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")

    @event.listens_for(engine.sync_engine, "connect")
    def _enable_sqlite_fk(dbapi_conn, _connection_record):
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    await migration_manager.apply_phase10b_migration(engine)
    factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    try:
        yield factory
    finally:
        await engine.dispose()


def test_orm_tables_columns_and_indexes_match_migration_0010():
    """Verify ORM metadata matches every table, column, FK, unique constraint, and index in 0010."""
    tables = Base.metadata.tables
    migration_0010_tables = {
        "iam_tenants",
        "iam_users",
        "iam_sessions",
        "iam_revoked_tokens",
        "iam_invitations",
    }
    assert migration_0010_tables.issubset(set(tables.keys()))

    # iam_tenants
    t_tenants = tables["iam_tenants"]
    assert set(t_tenants.columns.keys()) == {
        "id",
        "display_name",
        "status",
        "plan_tier",
        "max_sessions_per_user",
        "created_at",
        "updated_at",
        "created_by",
    }
    assert [c.name for c in t_tenants.primary_key.columns] == ["id"]
    assert t_tenants.c.max_sessions_per_user.nullable is True
    assert t_tenants.c.created_by.nullable is True
    assert "ix_iam_tenants_status" in {idx.name for idx in t_tenants.indexes}

    # iam_users
    t_users = tables["iam_users"]
    assert set(t_users.columns.keys()) == {
        "id",
        "tenant_id",
        "email",
        "password_hash",
        "roles",
        "is_active",
        "must_change_password",
        "mfa_enabled",
        "mfa_secret_enc",
        "failed_logins",
        "locked_until",
        "created_at",
        "last_login_at",
    }
    assert [c.name for c in t_users.primary_key.columns] == ["id"]
    assert t_users.c.email.unique is True
    assert {fk.target_fullname for fk in t_users.foreign_keys} == {"iam_tenants.id"}
    assert {"ix_iam_users_tenant", "ix_iam_users_email"}.issubset(
        {idx.name for idx in t_users.indexes}
    )

    # iam_sessions
    t_sessions = tables["iam_sessions"]
    assert set(t_sessions.columns.keys()) == {
        "session_id",
        "user_id",
        "tenant_id",
        "refresh_hash",
        "family_id",
        "client_type",
        "created_at",
        "last_rotated_at",
        "expires_at",
        "is_revoked",
        "revoked_at",
        "revoked_reason",
        "ip_address",
        "user_agent",
    }
    assert [c.name for c in t_sessions.primary_key.columns] == ["session_id"]
    assert t_sessions.c.refresh_hash.unique is True
    assert {fk.target_fullname for fk in t_sessions.foreign_keys} == {
        "iam_users.id",
        "iam_tenants.id",
    }
    assert {
        "ix_iam_sessions_user",
        "ix_iam_sessions_family",
        "ix_iam_sessions_expire",
        "ix_iam_sessions_tenant",
    }.issubset({idx.name for idx in t_sessions.indexes})

    # iam_revoked_tokens
    t_revoked = tables["iam_revoked_tokens"]
    assert set(t_revoked.columns.keys()) == {
        "token_hash",
        "user_id",
        "tenant_id",
        "revoked_at",
        "expires_at",
        "revoked_by",
    }
    assert [c.name for c in t_revoked.primary_key.columns] == ["token_hash"]
    assert "ix_iam_revoked_expires" in {idx.name for idx in t_revoked.indexes}

    # iam_invitations
    t_inv = tables["iam_invitations"]
    assert set(t_inv.columns.keys()) == {
        "id",
        "token_hash",
        "tenant_id",
        "email",
        "roles",
        "expires_at",
        "is_used",
        "used_at",
        "created_by",
        "created_at",
    }
    assert [c.name for c in t_inv.primary_key.columns] == ["id"]
    assert t_inv.c.token_hash.unique is True
    assert {fk.target_fullname for fk in t_inv.foreign_keys} == {"iam_tenants.id"}
    assert {"ix_iam_invitations_tenant", "ix_iam_invitations_expires"}.issubset(
        {idx.name for idx in t_inv.indexes}
    )


@pytest.mark.asyncio
async def test_orm_crud_and_relationships_against_migrated_db(migrated_session_factory):
    """Verify ORM read/write and relationships work cleanly against Gate 1 migrated schema."""
    now = datetime.now(timezone.utc)
    async with migrated_session_factory() as db:
        # System tenant seeded by migration 0010 must be readable via ORM
        sys_tenant = await db.get(IamTenant, "org-00000000-0000-0000-0000-000000000001")
        assert sys_tenant is not None
        assert sys_tenant.status == "ACTIVE"

        tenant = IamTenant(id="tenant-alpha", display_name="Alpha Corp", max_sessions_per_user=3)
        user = IamUser(
            id="usr-alpha-1",
            tenant_id="tenant-alpha",
            email="alice@alpha.example",
            password_hash="bcrypt-placeholder",
            roles='["Security Analyst"]',
        )
        session = IamSession(
            session_id="sess-alpha-1",
            user_id="usr-alpha-1",
            tenant_id="tenant-alpha",
            refresh_hash="a" * 64,
            family_id="fam-1",
            expires_at=now + timedelta(days=7),
        )
        inv = IamInvitation(
            id="inv-1",
            token_hash="b" * 64,
            tenant_id="tenant-alpha",
            email="bob@alpha.example",
            roles='["Read-Only Viewer"]',
            expires_at=now + timedelta(days=1),
        )
        revoked = IamRevokedToken(
            token_hash="c" * 64,
            user_id="usr-alpha-1",
            tenant_id="tenant-alpha",
            expires_at=now + timedelta(minutes=30),
            revoked_by="alice@alpha.example",
        )
        db.add_all([tenant, user, session, inv, revoked])
        await db.commit()

        loaded_session = (
            await db.execute(select(IamSession).where(IamSession.session_id == "sess-alpha-1"))
        ).scalar_one()
        assert loaded_session.user_id == "usr-alpha-1"
        assert loaded_session.tenant_id == "tenant-alpha"
        assert loaded_session.client_type == "browser"
        assert loaded_session.is_revoked is False


@pytest.mark.asyncio
async def test_negative_user_with_nonexistent_tenant_rejected(migrated_session_factory):
    """Negative: IamUser with nonexistent tenant_id must fail foreign-key constraint."""
    async with migrated_session_factory() as db:
        db.add(
            IamUser(
                id="usr-orphan",
                tenant_id="nonexistent-tenant",
                email="orphan@example.com",
                password_hash="hash",
            )
        )
        with pytest.raises(IntegrityError):
            await db.commit()
        await db.rollback()


@pytest.mark.asyncio
async def test_negative_duplicate_user_email_rejected(migrated_session_factory):
    """Negative: Duplicate email across users must fail unique constraint."""
    async with migrated_session_factory() as db:
        db.add(
            IamUser(
                id="usr-1",
                tenant_id="org-00000000-0000-0000-0000-000000000001",
                email="dup@example.com",
                password_hash="hash1",
            )
        )
        await db.commit()

        db.add(
            IamUser(
                id="usr-2",
                tenant_id="org-00000000-0000-0000-0000-000000000001",
                email="dup@example.com",
                password_hash="hash2",
            )
        )
        with pytest.raises(IntegrityError):
            await db.commit()
        await db.rollback()


@pytest.mark.asyncio
async def test_negative_session_with_mismatched_user_or_tenant_rejected(migrated_session_factory):
    """Negative: IamSession referencing missing user_id or tenant_id must fail FK constraint."""
    now = datetime.now(timezone.utc)
    async with migrated_session_factory() as db:
        db.add(
            IamSession(
                session_id="sess-bad-user",
                user_id="nonexistent-user",
                tenant_id="org-00000000-0000-0000-0000-000000000001",
                refresh_hash="d" * 64,
                family_id="fam-bad",
                expires_at=now + timedelta(days=1),
            )
        )
        with pytest.raises(IntegrityError):
            await db.commit()
        await db.rollback()

        db.add(
            IamUser(
                id="usr-valid",
                tenant_id="org-00000000-0000-0000-0000-000000000001",
                email="valid@example.com",
                password_hash="hash",
            )
        )
        await db.commit()

        db.add(
            IamSession(
                session_id="sess-bad-tenant",
                user_id="usr-valid",
                tenant_id="nonexistent-tenant",
                refresh_hash="e" * 64,
                family_id="fam-bad2",
                expires_at=now + timedelta(days=1),
            )
        )
        with pytest.raises(IntegrityError):
            await db.commit()
        await db.rollback()


@pytest.mark.asyncio
async def test_negative_duplicate_refresh_hash_and_invitation_token_rejected(migrated_session_factory):
    """Negative: Duplicate refresh_hash or invitation token_hash must fail unique constraints."""
    now = datetime.now(timezone.utc)
    async with migrated_session_factory() as db:
        db.add(
            IamUser(
                id="usr-u1",
                tenant_id="org-00000000-0000-0000-0000-000000000001",
                email="u1@example.com",
                password_hash="hash",
            )
        )
        await db.flush()

        db.add(
            IamSession(
                session_id="s1",
                user_id="usr-u1",
                tenant_id="org-00000000-0000-0000-0000-000000000001",
                refresh_hash="f" * 64,
                family_id="fam1",
                expires_at=now + timedelta(days=1),
            )
        )
        await db.commit()

        db.add(
            IamSession(
                session_id="s2",
                user_id="usr-u1",
                tenant_id="org-00000000-0000-0000-0000-000000000001",
                refresh_hash="f" * 64,
                family_id="fam2",
                expires_at=now + timedelta(days=1),
            )
        )
        with pytest.raises(IntegrityError):
            await db.commit()
        await db.rollback()

        db.add(
            IamInvitation(
                id="i1",
                token_hash="1" * 64,
                tenant_id="org-00000000-0000-0000-0000-000000000001",
                expires_at=now + timedelta(days=1),
            )
        )
        await db.commit()

        db.add(
            IamInvitation(
                id="i2",
                token_hash="1" * 64,
                tenant_id="org-00000000-0000-0000-0000-000000000001",
                expires_at=now + timedelta(days=1),
            )
        )
        with pytest.raises(IntegrityError):
            await db.commit()
        await db.rollback()
