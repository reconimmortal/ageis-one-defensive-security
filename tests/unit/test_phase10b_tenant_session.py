"""AEGIS ONE Phase 10.1B Gate 6 — Tenant & Session HTTP/Middleware Invariant Tests.

Covers SI-01 through SI-05, SI-08 (HTTP 429), SI-09, SI-11, and SI-13 via the
actual FastAPI application, TenantContextMiddleware, and IAMService paths against
an isolated in-memory SQLite database migrated with 0010.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from fastapi import Request
from httpx import ASGITransport, AsyncClient
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from backend.app.core.rbac import RoleName
from backend.app.core.security import create_access_token, hash_token
from backend.app.db.migrations.manager import migration_manager
from backend.app.db.models.iam_orm import (
    IamInvitation,
    IamRevokedToken,
    IamSession,
    IamTenant,
)
from backend.app.main import create_application
from backend.app.services.iam_service import iam_service

STRONG_PASS = "AegisGate6!#2026Valid"


@pytest_asyncio.fixture
async def isolated_app(monkeypatch):
    """Create an isolated FastAPI app backed by a fresh in-memory SQLite DB."""
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")

    @event.listens_for(engine.sync_engine, "connect")
    def _enable_sqlite_fk(dbapi_conn, _connection_record):
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    await migration_manager.apply_phase10b_migration(engine)
    await migration_manager.execute_migration(engine, "0024", "up")
    factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

    monkeypatch.setattr("backend.app.core.middleware.AsyncSessionLocal", factory)
    monkeypatch.setattr(iam_service, "_session_factory", factory)
    monkeypatch.setattr(iam_service, "_reset_tokens", {})

    app = create_application()

    @app.get("/api/v1/_test/tenant-context")
    async def _inspect_tenant_context(request: Request):
        tenant = getattr(request.state, "tenant", None)
        payload = getattr(request.state, "token_payload", None)
        return {
            "tenant": tenant.model_dump() if tenant is not None else None,
            "sub": payload.sub if payload is not None else None,
        }

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        try:
            yield client, factory
        finally:
            await engine.dispose()


async def _seed_tenant_and_user(
    tenant_id: str = "tenant-alpha",
    email: str = "alice@alpha.example",
    roles: list[str] | None = None,
    max_sessions_per_user: int | None = None,
):
    ok, msg, tenant = await iam_service.create_tenant(
        tenant_id=tenant_id,
        display_name=f"Tenant {tenant_id}",
        plan_tier="enterprise",
        max_sessions_per_user=max_sessions_per_user,
    )
    assert ok, msg
    assert tenant is not None

    ok, msg, user = await iam_service.register_user(
        email=email,
        password=STRONG_PASS,
        organization_id=tenant_id,
        roles=roles or [RoleName.SECURITY_ANALYST],
    )
    assert ok, msg
    assert user is not None
    return tenant, user


@pytest.mark.asyncio
async def test_si01_unknown_tenant_rejected_by_middleware_and_registration(isolated_app):
    """SI-01: Unknown tenant_id in JWT or registration is rejected."""
    client, _ = isolated_app
    _, owner = await _seed_tenant_and_user(
        tenant_id="tenant-sys-owner",
        email="owner@aegis.example",
        roles=[RoleName.PLATFORM_OWNER],
    )

    # Positive: valid active tenant succeeds
    owner_token = create_access_token(
        subject=owner.id,
        tenant_id="tenant-sys-owner",
        email=owner.email,
        roles=[RoleName.PLATFORM_OWNER],
    )
    ok_resp = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {owner_token}"},
    )
    assert ok_resp.status_code == 200

    # Negative: unknown tenant in JWT rejected by TenantContextMiddleware
    ghost_token = create_access_token(
        subject="usr-ghost",
        tenant_id="tenant-does-not-exist",
        email="ghost@unknown.example",
        roles=[RoleName.SECURITY_ANALYST],
    )
    bad_resp = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {ghost_token}"},
    )
    assert bad_resp.status_code == 401
    assert bad_resp.json()["error_code"] == "UNKNOWN_TENANT"

    # Negative: Platform Owner registering user into non-existent tenant fails
    reg_resp = await client.post(
        "/api/v1/auth/register",
        headers={"Authorization": f"Bearer {owner_token}"},
        json={
            "email": "new@unknown.example",
            "password": STRONG_PASS,
            "organization_id": "tenant-does-not-exist",
        },
    )
    assert reg_resp.status_code == 400


@pytest.mark.asyncio
async def test_si02_suspended_and_deleted_tenant_rejected(isolated_app):
    """SI-02: SUSPENDED and DELETED tenants are blocked across middleware, login, and refresh."""
    client, _ = isolated_app
    _, owner = await _seed_tenant_and_user(
        tenant_id="tenant-control",
        email="owner@control.example",
        roles=[RoleName.PLATFORM_OWNER],
    )
    _, alice = await _seed_tenant_and_user(
        tenant_id="tenant-beta",
        email="alice@beta.example",
        roles=[RoleName.SECURITY_ANALYST],
    )

    # Positive: login & /me work while ACTIVE
    login_resp = await client.post(
        "/api/v1/auth/login",
        headers={"X-AEGIS-Client": "api"},
        json={"email": "alice@beta.example", "password": STRONG_PASS},
    )
    assert login_resp.status_code == 200
    tokens = login_resp.json()

    me_ok = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert me_ok.status_code == 200

    # Suspend tenant via admin endpoint
    owner_token = create_access_token(
        subject=owner.id,
        tenant_id="tenant-control",
        email=owner.email,
        roles=[RoleName.PLATFORM_OWNER],
    )
    susp_resp = await client.patch(
        "/api/v1/admin/tenants/tenant-beta/status",
        headers={"Authorization": f"Bearer {owner_token}"},
        json={"status": "SUSPENDED"},
    )
    assert susp_resp.status_code == 200
    assert susp_resp.json()["status"] == "SUSPENDED"

    # Negative: middleware rejects existing token with 403 TENANT_SUSPENDED
    me_susp = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert me_susp.status_code == 403
    assert me_susp.json()["error_code"] == "TENANT_SUSPENDED"

    # Negative: login blocked while SUSPENDED
    login_susp = await client.post(
        "/api/v1/auth/login",
        headers={"X-AEGIS-Client": "api"},
        json={"email": "alice@beta.example", "password": STRONG_PASS},
    )
    assert login_susp.status_code == 403

    # Negative: refresh blocked while SUSPENDED
    ref_susp = await client.post(
        "/api/v1/auth/refresh",
        headers={"X-AEGIS-Client": "api"},
        json={"refresh_token": tokens["refresh_token"]},
    )
    assert ref_susp.status_code == 401

    # Negative: DELETED tenant also blocked by middleware
    del_resp = await client.patch(
        "/api/v1/admin/tenants/tenant-beta/status",
        headers={"Authorization": f"Bearer {owner_token}"},
        json={"status": "DELETED"},
    )
    assert del_resp.status_code == 200
    me_del = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert me_del.status_code == 403
    assert me_del.json()["error_code"] == "TENANT_SUSPENDED"


@pytest.mark.asyncio
async def test_si03_server_validated_tenant_context_injection(isolated_app):
    """SI-03: Middleware injects DB-validated TenantContext and rejects malformed Bearer tokens."""
    client, factory = isolated_app
    _, user = await _seed_tenant_and_user(
        tenant_id="tenant-ctx",
        email="ctx@example.com",
        max_sessions_per_user=4,
    )

    # Positive: unauthenticated request has no tenant injected
    anon = await client.get("/api/v1/_test/tenant-context")
    assert anon.status_code == 200
    assert anon.json() == {"tenant": None, "sub": None}

    token = create_access_token(
        subject=user.id,
        tenant_id="tenant-ctx",
        email=user.email,
        roles=[RoleName.SECURITY_ANALYST],
    )

    # Mutate DB tenant plan_tier after token issuance to verify server-side DB lookup
    async with factory() as db:
        t = await db.get(IamTenant, "tenant-ctx")
        assert t is not None
        t.plan_tier = "sovereign"
        await db.commit()

    resp = await client.get(
        "/api/v1/_test/tenant-context",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["sub"] == user.id
    assert data["tenant"] == {
        "tenant_id": "tenant-ctx",
        "status": "ACTIVE",
        "plan_tier": "sovereign",
        "max_sessions_per_user": 4,
    }

    # Negative: malformed / empty / invalid-signature Bearer tokens return 401
    for bad_header in ("Bearer ", "Bearer not-a-jwt"):
        bad = await client.get(
            "/api/v1/_test/tenant-context",
            headers={"Authorization": bad_header},
        )
        assert bad.status_code == 401
        assert bad.json()["error_code"] == "UNAUTHORIZED"


@pytest.mark.asyncio
async def test_si04_persistent_access_token_revocation(isolated_app):
    """SI-04: Revoked access tokens are persisted by SHA-256 hash and rejected by middleware."""
    client, factory = isolated_app
    await _seed_tenant_and_user(tenant_id="tenant-rev", email="rev@example.com")

    login_resp = await client.post(
        "/api/v1/auth/login",
        headers={"X-AEGIS-Client": "api"},
        json={"email": "rev@example.com", "password": STRONG_PASS},
    )
    assert login_resp.status_code == 200
    access_token = login_resp.json()["access_token"]

    # Positive: usable before revocation
    assert (
        await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {access_token}"},
        )
    ).status_code == 200

    # Revoke via logout
    logout_resp = await client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert logout_resp.status_code == 200

    # Verify SHA-256 hash is persisted in iam_revoked_tokens
    expected_hash = hashlib.sha256(access_token.encode("utf-8")).hexdigest()
    async with factory() as db:
        row = await db.get(IamRevokedToken, expected_hash)
        assert row is not None

    # Negative: subsequent request rejected with 401 TOKEN_REVOKED
    after_resp = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert after_resp.status_code == 401
    assert after_resp.json()["error_code"] == "TOKEN_REVOKED"


@pytest.mark.asyncio
async def test_si05_session_bound_access_token_validation(isolated_app):
    """SI-05: Tokens with session_id validate existence, revocation, expiry, and user/tenant binding."""
    client, factory = isolated_app
    _, user = await _seed_tenant_and_user(tenant_id="tenant-sess", email="sess@example.com")

    login_resp = await client.post(
        "/api/v1/auth/login",
        headers={"X-AEGIS-Client": "api"},
        json={"email": "sess@example.com", "password": STRONG_PASS},
    )
    assert login_resp.status_code == 200
    valid_token = login_resp.json()["access_token"]

    # Positive: valid session_id passes
    assert (
        await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {valid_token}"},
        )
    ).status_code == 200

    # Negative 1: non-existent session_id
    missing_sess_token = create_access_token(
        subject=user.id,
        tenant_id="tenant-sess",
        email=user.email,
        roles=[RoleName.SECURITY_ANALYST],
        session_id="sess-does-not-exist",
    )
    r_missing = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {missing_sess_token}"},
    )
    assert r_missing.status_code == 401
    assert r_missing.json()["error_code"] == "SESSION_REVOKED"

    # Negative 2: mismatched user_id for real session
    sessions = await iam_service.list_user_sessions(user.id, "tenant-sess")
    assert len(sessions) == 1
    real_sid = sessions[0].session_id

    wrong_user_token = create_access_token(
        subject="usr-impostor",
        tenant_id="tenant-sess",
        email="impostor@example.com",
        roles=[RoleName.SECURITY_ANALYST],
        session_id=real_sid,
    )
    r_wrong_user = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {wrong_user_token}"},
    )
    assert r_wrong_user.status_code == 401
    assert r_wrong_user.json()["error_code"] == "SESSION_REVOKED"

    # Negative 3: mismatched tenant_id for real session
    await iam_service.create_tenant(tenant_id="tenant-other", display_name="Other")
    wrong_tenant_token = create_access_token(
        subject=user.id,
        tenant_id="tenant-other",
        email=user.email,
        roles=[RoleName.SECURITY_ANALYST],
        session_id=real_sid,
    )
    r_wrong_tenant = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {wrong_tenant_token}"},
    )
    assert r_wrong_tenant.status_code == 401
    assert r_wrong_tenant.json()["error_code"] == "SESSION_REVOKED"

    # Negative 4: expired session
    async with factory() as db:
        s = await db.get(IamSession, real_sid)
        assert s is not None
        s.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        await db.commit()

    r_expired = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {valid_token}"},
    )
    assert r_expired.status_code == 401
    assert r_expired.json()["error_code"] == "SESSION_EXPIRED"

    # Negative 5: revoked session
    async with factory() as db:
        s = await db.get(IamSession, real_sid)
        assert s is not None
        s.expires_at = datetime.now(timezone.utc) + timedelta(days=1)
        s.is_revoked = True
        await db.commit()

    r_revoked = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {valid_token}"},
    )
    assert r_revoked.status_code == 401
    assert r_revoked.json()["error_code"] == "SESSION_REVOKED"


@pytest.mark.asyncio
async def test_si08_http_session_limit_returns_429(isolated_app):
    """SI-08 (HTTP): Exceeding tenant max_sessions_per_user returns HTTP 429."""
    client, _ = isolated_app
    await _seed_tenant_and_user(
        tenant_id="tenant-cap",
        email="cap@example.com",
        max_sessions_per_user=2,
    )

    for _ in range(2):
        r = await client.post(
            "/api/v1/auth/login",
            headers={"X-AEGIS-Client": "api"},
            json={"email": "cap@example.com", "password": STRONG_PASS},
        )
        assert r.status_code == 200

    r_over = await client.post(
        "/api/v1/auth/login",
        headers={"X-AEGIS-Client": "api"},
        json={"email": "cap@example.com", "password": STRONG_PASS},
    )
    assert r_over.status_code == 429


@pytest.mark.asyncio
async def test_si09_browser_cookie_csrf_vs_api_client_separation(isolated_app):
    """SI-09: Browser flow uses HttpOnly/SameSite=Strict cookies + CSRF; API flow uses JSON body."""
    client, _ = isolated_app
    await _seed_tenant_and_user(tenant_id="tenant-csrf", email="csrf@example.com")

    # Browser login (no X-AEGIS-Client header)
    b_login = await client.post(
        "/api/v1/auth/login",
        json={"email": "csrf@example.com", "password": STRONG_PASS},
    )
    assert b_login.status_code == 200
    body = b_login.json()
    assert body["refresh_token"] is None
    assert body["refresh_token_in_cookie"] is True

    set_cookie_headers = [v for k, v in b_login.headers.multi_items() if k.lower() == "set-cookie"]
    refresh_cookie_hdr = next(h for h in set_cookie_headers if "aegis_refresh_token=" in h)
    assert "httponly" in refresh_cookie_hdr.lower()
    assert "samesite=strict" in refresh_cookie_hdr.lower()
    assert "path=/api/v1/auth;" in refresh_cookie_hdr.lower() or "path=/api/v1/auth " in refresh_cookie_hdr.lower() or refresh_cookie_hdr.lower().endswith("path=/api/v1/auth")
    assert "max-age=" in refresh_cookie_hdr.lower()

    csrf_cookie_hdr = next(h for h in set_cookie_headers if "aegis_csrf=" in h)
    assert "httponly" not in csrf_cookie_hdr.lower()
    assert "samesite=strict" in csrf_cookie_hdr.lower()
    assert "path=/;" in csrf_cookie_hdr.lower() or csrf_cookie_hdr.lower().endswith("path=/")

    csrf_cookie = b_login.cookies.get("aegis_csrf")
    refresh_cookie = b_login.cookies.get("aegis_refresh_token")
    assert csrf_cookie and refresh_cookie

    # Negative: missing X-CSRF-Token header -> 403
    no_csrf = await client.post(
        "/api/v1/auth/refresh",
        cookies={"aegis_refresh_token": refresh_cookie, "aegis_csrf": csrf_cookie},
    )
    assert no_csrf.status_code == 403

    # Negative: mismatched X-CSRF-Token header -> 403
    bad_csrf = await client.post(
        "/api/v1/auth/refresh",
        headers={"X-CSRF-Token": "wrong-csrf-value"},
        cookies={"aegis_refresh_token": refresh_cookie, "aegis_csrf": csrf_cookie},
    )
    assert bad_csrf.status_code == 403

    # Negative: missing refresh cookie -> 401 (use cleared cookie jar)
    client.cookies.clear()
    no_cookie = await client.post(
        "/api/v1/auth/refresh",
        headers={"X-CSRF-Token": csrf_cookie},
    )
    assert no_cookie.status_code == 401

    # Positive: matching X-CSRF-Token rotates cookies
    ok_refresh = await client.post(
        "/api/v1/auth/refresh",
        headers={"X-CSRF-Token": csrf_cookie},
        cookies={"aegis_refresh_token": refresh_cookie, "aegis_csrf": csrf_cookie},
    )
    assert ok_refresh.status_code == 200
    ref_body = ok_refresh.json()
    assert ref_body["refresh_token"] is None
    assert ref_body["refresh_token_in_cookie"] is True
    assert ok_refresh.cookies.get("aegis_refresh_token") != refresh_cookie

    # API client flow
    api_login = await client.post(
        "/api/v1/auth/login",
        headers={"X-AEGIS-Client": "api"},
        json={"email": "csrf@example.com", "password": STRONG_PASS},
    )
    assert api_login.status_code == 200
    api_body = api_login.json()
    assert api_body["refresh_token_in_cookie"] is False
    assert api_body["refresh_token"] is not None
    assert "aegis_refresh_token" not in api_login.cookies

    # Negative: API refresh without body token -> 401
    api_ref_missing = await client.post(
        "/api/v1/auth/refresh",
        headers={"X-AEGIS-Client": "api"},
    )
    assert api_ref_missing.status_code == 401

    # Positive: API refresh with JSON body
    api_ref_ok = await client.post(
        "/api/v1/auth/refresh",
        headers={"X-AEGIS-Client": "api"},
        json={"refresh_token": api_body["refresh_token"]},
    )
    assert api_ref_ok.status_code == 200
    assert api_ref_ok.json()["refresh_token_in_cookie"] is False
    assert api_ref_ok.json()["refresh_token"] != api_body["refresh_token"]


@pytest.mark.asyncio
async def test_si11_logout_revokes_family_and_clears_cookies(isolated_app):
    """SI-11: Logout revokes access token and entire session family and clears cookies."""
    client, factory = isolated_app
    _, user = await _seed_tenant_and_user(tenant_id="tenant-logout", email="logout@example.com")

    login = await client.post(
        "/api/v1/auth/login",
        json={"email": "logout@example.com", "password": STRONG_PASS},
    )
    assert login.status_code == 200
    csrf = login.cookies["aegis_csrf"]
    rcook = login.cookies["aegis_refresh_token"]

    # Rotate once so family has 2 records
    rot = await client.post(
        "/api/v1/auth/refresh",
        headers={"X-CSRF-Token": csrf},
        cookies={"aegis_refresh_token": rcook, "aegis_csrf": csrf},
    )
    assert rot.status_code == 200
    new_access = rot.json()["access_token"]
    new_rcook = rot.cookies["aegis_refresh_token"]
    new_csrf = rot.cookies["aegis_csrf"]

    logout = await client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {new_access}"},
    )
    assert logout.status_code == 200
    set_cookies = [v for k, v in logout.headers.multi_items() if k.lower() == "set-cookie"]
    assert any("aegis_refresh_token=" in h for h in set_cookies)
    assert any("aegis_csrf=" in h for h in set_cookies)

    # Access token is now rejected
    me_after = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {new_access}"},
    )
    assert me_after.status_code == 401
    assert me_after.json()["error_code"] == "TOKEN_REVOKED"

    # Refresh cookie is also unusable
    ref_after = await client.post(
        "/api/v1/auth/refresh",
        headers={"X-CSRF-Token": new_csrf},
        cookies={"aegis_refresh_token": new_rcook, "aegis_csrf": new_csrf},
    )
    assert ref_after.status_code == 401

    # All sessions for user are revoked
    assert await iam_service.list_user_sessions(user.id, "tenant-logout") == []
    async with factory() as db:
        row = (await db.get(IamRevokedToken, hash_token(new_access)))
        assert row is not None


@pytest.mark.asyncio
async def test_si13_controlled_registration_and_invitation_binding_http(isolated_app):
    """SI-13 (HTTP): Registration requires users:manage or valid single-use invitation."""
    client, factory = isolated_app
    _, owner = await _seed_tenant_and_user(
        tenant_id="tenant-reg-a",
        email="owner@rega.example",
        roles=[RoleName.PLATFORM_OWNER],
    )
    ok_adm, msg_adm, admin_a = await iam_service.register_user(
        email="admin@rega.example",
        password=STRONG_PASS,
        organization_id="tenant-reg-a",
        roles=[RoleName.SECURITY_ADMIN],
    )
    assert ok_adm and admin_a is not None, msg_adm
    ok_vw, msg_vw, viewer_a = await iam_service.register_user(
        email="viewer@rega.example",
        password=STRONG_PASS,
        organization_id="tenant-reg-a",
        roles=[RoleName.READ_ONLY_VIEWER],
    )
    assert ok_vw and viewer_a is not None, msg_vw
    await iam_service.create_tenant(tenant_id="tenant-reg-b", display_name="Tenant Reg B")

    # Negative: unauthenticated without invite -> 401
    anon_reg = await client.post(
        "/api/v1/auth/register",
        json={"email": "x@rega.example", "password": STRONG_PASS, "organization_id": "tenant-reg-a"},
    )
    assert anon_reg.status_code == 401

    # Negative: viewer without users:manage -> 403
    viewer_tok = create_access_token(viewer_a.id, "tenant-reg-a", viewer_a.email, [RoleName.READ_ONLY_VIEWER])
    viewer_reg = await client.post(
        "/api/v1/auth/register",
        headers={"Authorization": f"Bearer {viewer_tok}"},
        json={"email": "x@rega.example", "password": STRONG_PASS, "organization_id": "tenant-reg-a"},
    )
    assert viewer_reg.status_code == 403

    # Tenant admin attempting cross-tenant registration is scoped to caller.tenant_id
    admin_tok = create_access_token(admin_a.id, "tenant-reg-a", admin_a.email, [RoleName.SECURITY_ADMIN])
    admin_reg = await client.post(
        "/api/v1/auth/register",
        headers={"Authorization": f"Bearer {admin_tok}"},
        json={"email": "scoped@rega.example", "password": STRONG_PASS, "organization_id": "tenant-reg-b"},
    )
    assert admin_reg.status_code == 201
    assert admin_reg.json()["tenant_id"] == "tenant-reg-a"

    # Platform Owner can register into another tenant
    owner_tok = create_access_token(owner.id, "tenant-reg-a", owner.email, [RoleName.PLATFORM_OWNER])
    owner_reg = await client.post(
        "/api/v1/auth/register",
        headers={"Authorization": f"Bearer {owner_tok}"},
        json={"email": "cross@regb.example", "password": STRONG_PASS, "organization_id": "tenant-reg-b"},
    )
    assert owner_reg.status_code == 201
    assert owner_reg.json()["tenant_id"] == "tenant-reg-b"

    # Invitation-based registration binds tenant & roles and is single-use
    raw_invite = "invite-secret-token-123"
    async with factory() as db:
        db.add(
            IamInvitation(
                id="inv-reg-1",
                token_hash=hash_token(raw_invite),
                tenant_id="tenant-reg-b",
                email="invited@regb.example",
                roles='["SOC Lead"]',
                expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
                is_used=False,
            )
        )
        await db.commit()

    # Negative: wrong email for invite -> 400
    bad_email_inv = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "other@regb.example",
            "password": STRONG_PASS,
            "invite_token": raw_invite,
        },
    )
    assert bad_email_inv.status_code == 400

    # Positive: matching email succeeds and binds tenant + roles
    ok_inv = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "invited@regb.example",
            "password": STRONG_PASS,
            "organization_id": "tenant-reg-a",  # must be overridden by invite's tenant_id
            "invite_token": raw_invite,
        },
    )
    assert ok_inv.status_code == 201
    assert ok_inv.json()["tenant_id"] == "tenant-reg-b"
    assert ok_inv.json()["roles"] == ["SOC Lead"]

    # Negative: reusing invite token -> 400
    reuse_inv = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "invited2@regb.example",
            "password": STRONG_PASS,
            "invite_token": raw_invite,
        },
    )
    assert reuse_inv.status_code == 400
