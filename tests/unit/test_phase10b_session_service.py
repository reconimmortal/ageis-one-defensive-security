"""AEGIS ONE Phase 10.1B Gate 6 — IAMService & CLI Session Lifecycle Invariant Tests.

Covers SI-06, SI-07, SI-08, SI-10, SI-12, SI-13, SI-14, and SI-15 directly against
IAMService and CLI GC entrypoints using an isolated in-memory SQLite DB migrated
with 0010.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from backend.app.cli import run_gc_sessions
from backend.app.core.config import settings
from backend.app.core.rbac import RoleName
from backend.app.core.security import hash_token
from backend.app.db.migrations.manager import migration_manager
from backend.app.db.models.iam_orm import (
    IamInvitation,
    IamRevokedToken,
    IamSession,
    IamUser,
)
from backend.app.services.iam_service import IAMService

STRONG_PASS = "AegisService!#2026Valid"
NEW_STRONG_PASS = "AegisRotated!#2026Valid"


@pytest_asyncio.fixture
async def service_db():
    """Provide an isolated IAMService and in-memory SQLite session_factory."""
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")

    @event.listens_for(engine.sync_engine, "connect")
    def _enable_sqlite_fk(dbapi_conn, _connection_record):
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    await migration_manager.apply_phase10b_migration(engine)
    await migration_manager.execute_migration(engine, "0024", "up")
    factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    svc = IAMService(session_factory=factory)
    try:
        yield svc, factory
    finally:
        await engine.dispose()


async def _create_tenant_user(
    svc: IAMService,
    tenant_id: str = "tenant-svc",
    email: str = "user@svc.example",
    max_sessions_per_user: int | None = None,
    roles: list[str] | None = None,
):
    await svc.create_tenant(
        tenant_id=tenant_id,
        display_name=f"Tenant {tenant_id}",
        max_sessions_per_user=max_sessions_per_user,
    )
    ok, msg, user = await svc.register_user(
        email=email,
        password=STRONG_PASS,
        organization_id=tenant_id,
        roles=roles or [RoleName.SECURITY_ANALYST],
    )
    assert ok, msg
    assert user is not None
    return user


@pytest.mark.asyncio
async def test_si06_refresh_token_rotation_and_single_use(service_db):
    """SI-06: Refresh rotation issues new session/token in same family and marks old ROTATED."""
    svc, factory = service_db
    user = await _create_tenant_user(svc, email="rot@svc.example")

    ok, _, login_data = await svc.authenticate_user("rot@svc.example", STRONG_PASS, client_type="cli")
    assert ok and login_data is not None

    rot_ok, _, rot_data = await svc.rotate_refresh_token(login_data["refresh_token"])
    assert rot_ok and rot_data is not None
    assert rot_data["session_id"] != login_data["session_id"]
    assert rot_data["refresh_token"] != login_data["refresh_token"]
    assert rot_data["client_type"] == "cli"

    async with factory() as db:
        old_sess = await db.get(IamSession, login_data["session_id"])
        new_sess = await db.get(IamSession, rot_data["session_id"])
        assert old_sess is not None and new_sess is not None
        assert old_sess.is_revoked is True
        assert old_sess.revoked_reason == "ROTATED"
        assert new_sess.is_revoked is False
        assert new_sess.family_id == old_sess.family_id

        # Negative: expired refresh token is rejected
        new_sess.expires_at = datetime.now(timezone.utc) - timedelta(seconds=10)
        await db.commit()

    exp_ok, exp_msg, _ = await svc.rotate_refresh_token(rot_data["refresh_token"])
    assert exp_ok is False
    assert "expired" in exp_msg.lower()

    # Negative: unknown refresh token is rejected
    unk_ok, _, _ = await svc.rotate_refresh_token("completely-unknown-refresh-token")
    assert unk_ok is False
    assert user.id is not None


@pytest.mark.asyncio
async def test_si07_refresh_token_reuse_detection_revokes_entire_family(service_db):
    """SI-07: Replaying a rotated refresh token revokes the entire session family."""
    svc, factory = service_db
    await _create_tenant_user(svc, email="reuse@svc.example")

    ok, _, s1 = await svc.authenticate_user("reuse@svc.example", STRONG_PASS, client_type="api")
    assert ok and s1 is not None

    ok2, _, s2 = await svc.rotate_refresh_token(s1["refresh_token"])
    assert ok2 and s2 is not None

    # Replay S1's already-rotated refresh token
    replay_ok, replay_msg, _ = await svc.rotate_refresh_token(s1["refresh_token"])
    assert replay_ok is False
    assert "reuse detected" in replay_msg.lower()

    # Verify S2 (active child in same family) was also revoked with REUSE_DETECTED
    async with factory() as db:
        s2_row = await db.get(IamSession, s2["session_id"])
        assert s2_row is not None
        assert s2_row.is_revoked is True
        assert s2_row.revoked_reason == "REUSE_DETECTED"

    # Subsequent attempt with S2's refresh token must also fail
    s2_ok, _, _ = await svc.rotate_refresh_token(s2["refresh_token"])
    assert s2_ok is False


@pytest.mark.asyncio
async def test_si08_concurrent_session_cap_per_tenant_and_default(service_db):
    """SI-08: Concurrent session cap enforces per-tenant override and global default."""
    svc, factory = service_db
    user_a = await _create_tenant_user(
        svc, tenant_id="tenant-cap-2", email="capa@svc.example", max_sessions_per_user=2
    )

    # 2 logins succeed
    sessions = []
    for _ in range(2):
        ok, _, data = await svc.authenticate_user("capa@svc.example", STRONG_PASS, client_type="api")
        assert ok and data is not None
        sessions.append(data)

    # 3rd login blocked with SESSION_LIMIT_REACHED
    ok3, _, err3 = await svc.authenticate_user("capa@svc.example", STRONG_PASS, client_type="api")
    assert ok3 is False
    assert err3 is not None and err3["error_code"] == "SESSION_LIMIT_REACHED"

    # Expired sessions must not count toward cap
    async with factory() as db:
        row = await db.get(IamSession, sessions[0]["session_id"])
        assert row is not None
        row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
        await db.commit()

    ok4, _, _ = await svc.authenticate_user("capa@svc.example", STRONG_PASS, client_type="api")
    assert ok4 is True

    # Global default cap when tenant max_sessions_per_user is None
    await _create_tenant_user(
        svc, tenant_id="tenant-cap-default", email="capdef@svc.example", max_sessions_per_user=None
    )
    for _ in range(settings.AEGIS_MAX_SESSIONS_PER_USER):
        ok_d, _, _ = await svc.authenticate_user("capdef@svc.example", STRONG_PASS, client_type="api")
        assert ok_d is True

    ok_over, _, err_over = await svc.authenticate_user("capdef@svc.example", STRONG_PASS, client_type="api")
    assert ok_over is False
    assert err_over is not None and err_over["error_code"] == "SESSION_LIMIT_REACHED"
    assert user_a.id is not None


@pytest.mark.asyncio
async def test_si10_cross_tenant_and_cross_user_session_isolation(service_db):
    """SI-10: Session listing and revocation enforce strict tenant and user ownership."""
    svc, _ = service_db
    alice = await _create_tenant_user(svc, tenant_id="tenant-iso-a", email="alice@iso.example")
    await _create_tenant_user(svc, tenant_id="tenant-iso-a", email="bob@iso.example")
    charlie = await _create_tenant_user(svc, tenant_id="tenant-iso-b", email="charlie@iso.example")

    _, _, a_sess = await svc.authenticate_user("alice@iso.example", STRONG_PASS, client_type="api")
    _, _, b_sess = await svc.authenticate_user("bob@iso.example", STRONG_PASS, client_type="api")
    _, _, c_sess = await svc.authenticate_user("charlie@iso.example", STRONG_PASS, client_type="api")
    assert a_sess and b_sess and c_sess

    # Positive: list_user_sessions returns only caller's own tenant+user sessions
    alice_list = await svc.list_user_sessions(alice.id, "tenant-iso-a")
    assert [s.session_id for s in alice_list] == [a_sess["session_id"]]
    # Wrong tenant returns empty even for Alice's user_id
    assert await svc.list_user_sessions(alice.id, "tenant-iso-b") == []

    # Negative: non-admin cannot revoke another user's session in same tenant
    ok, code, _ = await svc.revoke_session(
        session_id=b_sess["session_id"],
        actor_user_id=alice.id,
        actor_tenant_id="tenant-iso-a",
        is_admin=False,
    )
    assert ok is False and code == 403

    # Negative: even an admin cannot revoke a session in a different tenant
    ok_ct, code_ct, _ = await svc.revoke_session(
        session_id=c_sess["session_id"],
        actor_user_id=alice.id,
        actor_tenant_id="tenant-iso-a",
        is_admin=True,
    )
    assert ok_ct is False and code_ct == 403

    # Positive: same-tenant admin can revoke Bob's session
    ok_adm, code_adm, _ = await svc.revoke_session(
        session_id=b_sess["session_id"],
        actor_user_id=alice.id,
        actor_tenant_id="tenant-iso-a",
        is_admin=True,
    )
    assert ok_adm is True and code_adm == 200

    # Positive: self-revocation works; missing session returns 404
    ok_self, code_self, _ = await svc.revoke_session(
        session_id=a_sess["session_id"],
        actor_user_id=alice.id,
        actor_tenant_id="tenant-iso-a",
        is_admin=False,
    )
    assert ok_self is True and code_self == 200

    ok_404, code_404, _ = await svc.revoke_session(
        session_id="nonexistent-session",
        actor_user_id=charlie.id,
        actor_tenant_id="tenant-iso-b",
        is_admin=True,
    )
    assert ok_404 is False and code_404 == 404


@pytest.mark.asyncio
async def test_si12_password_reset_single_use_and_full_session_revocation(service_db):
    """SI-12: Password reset is single-use, enforces complexity, and revokes all user sessions."""
    svc, _ = service_db
    user = await _create_tenant_user(svc, email="reset@svc.example")

    # Open 2 active sessions
    ok1, _, _ = await svc.authenticate_user("reset@svc.example", STRONG_PASS, client_type="api")
    ok2, _, _ = await svc.authenticate_user("reset@svc.example", STRONG_PASS, client_type="cli")
    assert ok1 and ok2
    assert len(await svc.list_user_sessions(user.id, "tenant-svc")) == 2

    # Unknown user returns empty token (anti-enumeration)
    assert await svc.request_password_reset("nobody@svc.example") == ""

    raw_reset = await svc.request_password_reset("reset@svc.example")
    assert raw_reset != ""

    # Negative: weak password rejected without consuming reset token
    weak_ok, _ = await svc.confirm_password_reset(raw_reset, "weak")
    assert weak_ok is False

    # Positive: valid reset succeeds and revokes all active sessions
    conf_ok, _ = await svc.confirm_password_reset(raw_reset, NEW_STRONG_PASS)
    assert conf_ok is True
    assert await svc.list_user_sessions(user.id, "tenant-svc") == []

    # Negative: single-use token cannot be replayed
    replay_ok, _ = await svc.confirm_password_reset(raw_reset, "AnotherStrong!#2026")
    assert replay_ok is False

    # Negative: expired token rejected
    raw_exp = await svc.request_password_reset("reset@svc.example")
    svc._reset_tokens[hash_token(raw_exp)].expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    exp_ok, _ = await svc.confirm_password_reset(raw_exp, "AnotherStrong!#2026")
    assert exp_ok is False

    # Positive: login works with new password, fails with old password
    old_login, _, _ = await svc.authenticate_user("reset@svc.example", STRONG_PASS)
    new_login, _, _ = await svc.authenticate_user("reset@svc.example", NEW_STRONG_PASS)
    assert old_login is False and new_login is True


@pytest.mark.asyncio
async def test_si13_service_registration_and_invitation_constraints(service_db):
    """SI-13 (Service): Registration enforces tenant status, email uniqueness, password policy, and invites."""
    svc, factory = service_db
    await _create_tenant_user(svc, tenant_id="tenant-reg", email="existing@reg.example")

    # Negative: duplicate email
    dup_ok, _, _ = await svc.register_user("existing@reg.example", STRONG_PASS, "tenant-reg")
    assert dup_ok is False

    # Negative: weak password
    weak_ok, _, _ = await svc.register_user("weak@reg.example", "short", "tenant-reg")
    assert weak_ok is False

    # Negative: expired invitation
    async with factory() as db:
        db.add(
            IamInvitation(
                id="inv-exp",
                token_hash=hash_token("expired-inv"),
                tenant_id="tenant-reg",
                email="exp@reg.example",
                roles='["Read-Only Viewer"]',
                expires_at=datetime.now(timezone.utc) - timedelta(minutes=1),
                is_used=False,
            )
        )
        await db.commit()

    exp_ok, _, _ = await svc.register_user(
        "exp@reg.example", STRONG_PASS, "tenant-reg", invite_token="expired-inv"
    )
    assert exp_ok is False


@pytest.mark.asyncio
async def test_si14_account_lockout_and_inactive_user_enforcement(service_db):
    """SI-14: 5 failed logins lock account; disabled users cannot log in or rotate tokens."""
    svc, factory = service_db
    user = await _create_tenant_user(svc, email="lock@svc.example")

    for _ in range(5):
        ok, _, _ = await svc.authenticate_user("lock@svc.example", "WrongPass!#2026")
        assert ok is False

    # Even correct password is denied while locked
    locked_ok, locked_msg, _ = await svc.authenticate_user("lock@svc.example", STRONG_PASS)
    assert locked_ok is False
    assert "locked" in locked_msg.lower()

    # Fast-forward lockout expiry -> login succeeds and resets failed_logins
    async with factory() as db:
        u = await db.get(IamUser, user.id)
        assert u is not None
        u.locked_until = datetime.now(timezone.utc) - timedelta(seconds=1)
        await db.commit()

    unlocked_ok, _, tokens = await svc.authenticate_user("lock@svc.example", STRONG_PASS, client_type="api")
    assert unlocked_ok is True and tokens is not None

    # Disable user -> both login and refresh rotation fail
    async with factory() as db:
        u = await db.get(IamUser, user.id)
        assert u is not None
        assert u.failed_logins == 0
        u.is_active = False
        await db.commit()

    dis_login, _, _ = await svc.authenticate_user("lock@svc.example", STRONG_PASS)
    dis_rot, _, _ = await svc.rotate_refresh_token(tokens["refresh_token"])
    assert dis_login is False
    assert dis_rot is False


@pytest.mark.asyncio
async def test_si15_bounded_opportunistic_and_cli_garbage_collection(service_db):
    """SI-15: GC deletes expired records within bounds while retaining unexpired revoked sessions."""
    svc, factory = service_db
    user = await _create_tenant_user(svc, email="gc@svc.example")
    now = datetime.now(timezone.utc)

    async with factory() as db:
        # 3 expired sessions (should be eligible for deletion)
        for i in range(3):
            db.add(
                IamSession(
                    session_id=f"sess-exp-{i}",
                    user_id=user.id,
                    tenant_id="tenant-svc",
                    refresh_hash=hash_token(f"exp-ref-{i}"),
                    family_id="fam-exp",
                    expires_at=now - timedelta(hours=1),
                    is_revoked=False,
                )
            )
        # 1 revoked-but-unexpired session (MUST be retained for SI-07 reuse detection)
        db.add(
            IamSession(
                session_id="sess-revoked-unexpired",
                user_id=user.id,
                tenant_id="tenant-svc",
                refresh_hash=hash_token("rev-unexp-ref"),
                family_id="fam-rev",
                expires_at=now + timedelta(days=5),
                is_revoked=True,
                revoked_reason="ROTATED",
            )
        )
        # 1 active unexpired session (MUST be retained)
        db.add(
            IamSession(
                session_id="sess-active",
                user_id=user.id,
                tenant_id="tenant-svc",
                refresh_hash=hash_token("active-ref"),
                family_id="fam-act",
                expires_at=now + timedelta(days=5),
                is_revoked=False,
            )
        )
        # 2 expired revoked tokens + 1 unexpired revoked token
        for i in range(2):
            db.add(
                IamRevokedToken(
                    token_hash=hash_token(f"exp-tok-{i}"),
                    user_id=user.id,
                    tenant_id="tenant-svc",
                    expires_at=now - timedelta(minutes=10),
                )
            )
        db.add(
            IamRevokedToken(
                token_hash=hash_token("unexp-tok"),
                user_id=user.id,
                tenant_id="tenant-svc",
                expires_at=now + timedelta(minutes=30),
            )
        )
        await db.commit()

    # Bounded GC with batch_limit=2 deletes at most 2 expired sessions and 2 expired revoked tokens
    del_sess, del_rev = await svc.gc_expired_records(batch_limit=2)
    assert del_sess == 2
    assert del_rev == 2

    # Second pass via CLI entrypoint cleans the remaining 1 expired session
    rc = await run_gc_sessions(service=svc, batch_limit=10)
    assert rc == 0

    async with factory() as db:
        remaining_sessions = {
            s.session_id for s in (await db.execute(select(IamSession))).scalars().all()
        }
        remaining_tokens = {
            t.token_hash for t in (await db.execute(select(IamRevokedToken))).scalars().all()
        }

    assert remaining_sessions == {"sess-revoked-unexpired", "sess-active"}
    assert remaining_tokens == {hash_token("unexp-tok")}
