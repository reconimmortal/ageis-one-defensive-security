"""Regression tests for AEGIS ONE Permanent Login & Session Stability (Task 14R).

Covers all 10 required session lifecycle scenarios using isolated in-memory
database fixtures so real administrator sessions are never touched:
1. First login creates exactly one session.
2. Reloading / re-authenticating from the same browser does not create another session.
3. Reopening the browser with a valid persistent cookie restores the session.
4. Multiple tabs sharing cookies do not create duplicate sessions.
5. Concurrent / repeated refresh requests do not create duplicate active sessions.
6. Expired sessions require reauthentication.
7. Revoked sessions cannot refresh.
8. Logout revokes only the intended session.
9. Five active sessions reject a sixth independent session.
10. Revoking one selected session allows one new login.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from backend.app.db.migrations.manager import migration_manager
from backend.app.db.models.iam_orm import IamSession
from backend.app.main import create_application
from backend.app.services.iam_service import iam_service

TEST_EMAIL = "session-stability@aegis-one.example"
TEST_PASSWORD = "AegisSessionStability!#2026"


@pytest_asyncio.fixture
async def isolated_session_env(monkeypatch):
    """Provide an isolated FastAPI app, session factory, and test user."""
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

    ok, msg, user = await iam_service.bootstrap_admin(
        email=TEST_EMAIL,
        password=TEST_PASSWORD,
    )
    assert ok and user is not None, msg

    app = create_application()
    try:
        yield app, factory, user
    finally:
        await engine.dispose()


def _make_client(app) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver")


async def _browser_login(client: AsyncClient) -> dict:
    resp = await client.post(
        "/api/v1/auth/login",
        json={"email": TEST_EMAIL, "password": TEST_PASSWORD},
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def _extract_cookie_header(headers, cookie_name: str) -> str:
    set_cookies = [v for k, v in headers.multi_items() if k.lower() == "set-cookie"]
    return next(h for h in set_cookies if f"{cookie_name}=" in h)


@pytest.mark.asyncio
async def test_01_first_login_creates_exactly_one_session_and_valid_cookies(isolated_session_env):
    """1. First browser login creates exactly 1 session and sets persistent HttpOnly/CSRF cookies."""
    app, _, _ = isolated_session_env
    async with _make_client(app) as client:
        resp = await client.post(
            "/api/v1/auth/login",
            json={"email": TEST_EMAIL, "password": TEST_PASSWORD},
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/131.0"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["refresh_token"] is None
        assert data["refresh_token_in_cookie"] is True

        refresh_hdr = _extract_cookie_header(resp.headers, "aegis_refresh_token").lower()
        csrf_hdr = _extract_cookie_header(resp.headers, "aegis_csrf").lower()
        assert "httponly" in refresh_hdr
        assert "samesite=strict" in refresh_hdr
        assert "path=/api/v1/auth" in refresh_hdr
        assert "max-age=604800" in refresh_hdr

        assert "httponly" not in csrf_hdr
        assert "samesite=strict" in csrf_hdr
        assert "path=/" in csrf_hdr
        assert "max-age=604800" in csrf_hdr

        sess_resp = await client.get(
            "/api/v1/auth/sessions",
            headers={"Authorization": f"Bearer {data['access_token']}"},
        )
        assert sess_resp.status_code == 200
        sess_data = sess_resp.json()
        assert sess_data["total_sessions"] == 1
        assert sess_data["sessions"][0]["is_current"] is True


@pytest.mark.asyncio
async def test_02_reload_and_repeated_browser_login_reuses_session(isolated_session_env):
    """2. Reloading or re-submitting login in the same browser reuses the existing session."""
    app, _, _ = isolated_session_env
    async with _make_client(app) as client:
        await _browser_login(client)
        csrf_1 = client.cookies.get("aegis_csrf")
        assert csrf_1

        # Simulate page reload: in-memory token lost, refresh restored via cookie + CSRF
        refresh_resp = await client.post(
            "/api/v1/auth/refresh",
            headers={"X-CSRF-Token": csrf_1},
        )
        assert refresh_resp.status_code == 200
        new_access = refresh_resp.json()["access_token"]

        # Simulate accidental second login from same browser holding persistent cookie
        login2 = await _browser_login(client)
        assert login2["access_token"]

        sessions_resp = await client.get(
            "/api/v1/auth/sessions",
            headers={"Authorization": f"Bearer {login2['access_token']}"},
        )
        assert sessions_resp.status_code == 200
        assert sessions_resp.json()["total_sessions"] == 1

        # Previous access token before refresh/relogin wasn't duplicated into 2 active sessions
        me_resp = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {new_access}"},
        )
        # Old rotated session's access token is rejected once rotated by login2
        assert me_resp.status_code == 401


@pytest.mark.asyncio
async def test_03_reopening_browser_with_persistent_cookie_restores_session(isolated_session_env):
    """3. Closing and reopening browser (new client with persisted cookies) restores session cleanly."""
    app, _, _ = isolated_session_env

    # Session 1: initial browser session
    async with _make_client(app) as browser_run_1:
        await _browser_login(browser_run_1)
        persisted_refresh = browser_run_1.cookies.get("aegis_refresh_token")
        persisted_csrf = browser_run_1.cookies.get("aegis_csrf")
        assert persisted_refresh and persisted_csrf

    # Session 2: brand new browser process with zero in-memory state, only persistent cookies
    async with _make_client(app) as browser_run_2:
        browser_run_2.cookies.set("aegis_refresh_token", persisted_refresh)
        browser_run_2.cookies.set("aegis_csrf", persisted_csrf)

        restored = await browser_run_2.post(
            "/api/v1/auth/refresh",
            headers={"X-CSRF-Token": persisted_csrf},
        )
        assert restored.status_code == 200
        restored_token = restored.json()["access_token"]

        me = await browser_run_2.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {restored_token}"},
        )
        assert me.status_code == 200
        assert me.json()["email"] == TEST_EMAIL

        sessions = await browser_run_2.get(
            "/api/v1/auth/sessions",
            headers={"Authorization": f"Bearer {restored_token}"},
        )
        assert sessions.status_code == 200
        assert sessions.json()["total_sessions"] == 1


@pytest.mark.asyncio
async def test_04_and_05_multi_tab_and_sequential_refresh_no_duplicate_sessions(isolated_session_env):
    """4 & 5. Refreshing across tabs/restarts keeps active session count at 1 without duplication."""
    app, _, _ = isolated_session_env
    async with _make_client(app) as browser:
        await _browser_login(browser)

        # Tab A refreshes first (coordinated via frontend lock), updating browser cookies
        csrf_a = browser.cookies.get("aegis_csrf")
        assert csrf_a
        r1 = await browser.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf_a})
        assert r1.status_code == 200

        # Tab B refreshes later using the updated cookie jar
        csrf_b = browser.cookies.get("aegis_csrf")
        assert csrf_b
        r2 = await browser.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf_b})
        assert r2.status_code == 200
        tok2 = r2.json()["access_token"]

        sessions = await browser.get(
            "/api/v1/auth/sessions",
            headers={"Authorization": f"Bearer {tok2}"},
        )
        assert sessions.status_code == 200
        assert sessions.json()["total_sessions"] == 1


@pytest.mark.asyncio
async def test_06_expired_session_requires_reauthentication_and_clears_cookies(isolated_session_env):
    """6. Expired refresh sessions return 401, clear browser cookies, and require re-login."""
    app, factory, _ = isolated_session_env
    async with _make_client(app) as client:
        login_data = await _browser_login(client)
        csrf = client.cookies.get("aegis_csrf")
        assert csrf

        sess_list = await client.get(
            "/api/v1/auth/sessions",
            headers={"Authorization": f"Bearer {login_data['access_token']}"},
        )
        sid = sess_list.json()["sessions"][0]["session_id"]

        async with factory() as db:
            row = await db.get(IamSession, sid)
            assert row is not None
            row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
            await db.commit()

        ref_resp = await client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf})
        assert ref_resp.status_code == 401
        assert "expired" in ref_resp.json()["detail"].lower()

        set_cookies = [v for k, v in ref_resp.headers.multi_items() if k.lower() == "set-cookie"]
        assert any("aegis_refresh_token=" in h and "max-age=0" in h.lower() for h in set_cookies)
        assert any("aegis_csrf=" in h and "max-age=0" in h.lower() for h in set_cookies)

        # Fresh login succeeds now because expired session does not block login
        reauth = await _browser_login(client)
        assert reauth["access_token"]


@pytest.mark.asyncio
async def test_07_revoked_session_cannot_refresh(isolated_session_env):
    """7. A specifically revoked session cannot refresh or access protected endpoints."""
    app, _, _ = isolated_session_env
    async with _make_client(app) as client_a, _make_client(app) as client_b:
        login_a = await _browser_login(client_a)
        login_b = await _browser_login(client_b)

        sessions_b = await client_b.get(
            "/api/v1/auth/sessions",
            headers={"Authorization": f"Bearer {login_b['access_token']}"},
        )
        a_sid = next(s["session_id"] for s in sessions_b.json()["sessions"] if not s["is_current"])

        rev_resp = await client_b.delete(
            f"/api/v1/auth/sessions/{a_sid}",
            headers={"Authorization": f"Bearer {login_b['access_token']}"},
        )
        assert rev_resp.status_code == 200

        csrf_a = client_a.cookies.get("aegis_csrf")
        assert csrf_a
        ref_a = await client_a.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf_a})
        assert ref_a.status_code == 401

        me_a = await client_a.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {login_a['access_token']}"},
        )
        assert me_a.status_code == 401


@pytest.mark.asyncio
async def test_08_logout_revokes_only_intended_session(isolated_session_env):
    """8. Logout revokes only the logged-out session and leaves other active sessions intact."""
    app, _, _ = isolated_session_env
    async with _make_client(app) as browser_1, _make_client(app) as browser_2:
        login_1 = await _browser_login(browser_1)
        login_2 = await _browser_login(browser_2)

        logout_1 = await browser_1.post(
            "/api/v1/auth/logout",
            headers={"Authorization": f"Bearer {login_1['access_token']}"},
        )
        assert logout_1.status_code == 200

        # Browser 2 remains fully valid
        me_2 = await browser_2.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {login_2['access_token']}"},
        )
        assert me_2.status_code == 200

        sessions_2 = await browser_2.get(
            "/api/v1/auth/sessions",
            headers={"Authorization": f"Bearer {login_2['access_token']}"},
        )
        assert sessions_2.status_code == 200
        assert sessions_2.json()["total_sessions"] == 1


@pytest.mark.asyncio
async def test_09_and_10_five_session_cap_enforced_and_revocation_frees_one_slot(isolated_session_env):
    """9 & 10. Five active sessions reject a 6th; revoking 1 selected session allows 1 new login."""
    app, _, _ = isolated_session_env
    clients: list[AsyncClient] = []
    tokens: list[dict] = []

    try:
        for _ in range(5):
            c = _make_client(app)
            clients.append(c)
            tokens.append(await _browser_login(c))

        # 6th independent browser login is rejected with HTTP 429
        async with _make_client(app) as sixth_browser:
            r6 = await sixth_browser.post(
                "/api/v1/auth/login",
                json={"email": TEST_EMAIL, "password": TEST_PASSWORD},
            )
            assert r6.status_code == 429
            assert "5" in r6.json()["detail"]

            # Re-logging in on an EXISTING browser (with valid cookie) still works without exceeding 5!
            relogin_existing = await _browser_login(clients[0])
            assert relogin_existing["access_token"]

            # List sessions from client[1] and revoke the oldest non-current session
            sess_resp = await clients[1].get(
                "/api/v1/auth/sessions",
                headers={"Authorization": f"Bearer {tokens[1]['access_token']}"},
            )
            assert sess_resp.status_code == 200
            all_sessions = sess_resp.json()["sessions"]
            assert len(all_sessions) == 5
            target_sid = next(s["session_id"] for s in all_sessions if not s["is_current"])

            del_resp = await clients[1].delete(
                f"/api/v1/auth/sessions/{target_sid}",
                headers={"Authorization": f"Bearer {tokens[1]['access_token']}"},
            )
            assert del_resp.status_code == 200

            # Now 6th independent browser login succeeds
            r6_after = await sixth_browser.post(
                "/api/v1/auth/login",
                json={"email": TEST_EMAIL, "password": TEST_PASSWORD},
            )
            assert r6_after.status_code == 200

        # 7th independent browser is still rejected with HTTP 429
        async with _make_client(app) as seventh_browser:
            r7 = await seventh_browser.post(
                "/api/v1/auth/login",
                json={"email": TEST_EMAIL, "password": TEST_PASSWORD},
            )
            assert r7.status_code == 429
    finally:
        for c in clients:
            await c.aclose()
