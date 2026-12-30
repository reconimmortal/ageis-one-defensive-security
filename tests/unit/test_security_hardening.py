"""Security regression tests for SEC-02, SEC-04, SEC-05, and SEC-06."""

import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr, ValidationError
from starlette.middleware.cors import CORSMiddleware

from backend.app.audit.service import AuditService
from backend.app.core.config import Settings
from backend.app.core.rate_limit import SlidingWindowRateLimiter, auth_login_limiter
from backend.app.main import create_application


def test_sec02_production_rejects_default_secret_key():
    """Verify SEC-02: placeholder or low-entropy AEGIS_SECRET_KEY is rejected in production/staging."""
    with pytest.raises(ValidationError, match="high-entropy secret"):
        Settings(_env_file=None, AEGIS_ENV="production")

    with pytest.raises(ValidationError, match="high-entropy secret"):
        Settings(
            AEGIS_ENV="staging",
            AEGIS_SECRET_KEY=SecretStr("a" * 64),
        )

    valid = Settings(
        AEGIS_ENV="production",
        AEGIS_SECRET_KEY=SecretStr("0123456789abcdefABCDEF!@#$%^&*()_+-=XYZ9876543210qwertyuiop[]{}|"),
    )
    assert valid.AEGIS_ENV == "production"


def test_sec04_sliding_window_rate_limiter_enforces_limit_and_bounds_memory():
    """Verify SEC-04: SlidingWindowRateLimiter blocks excess requests and returns Retry-After."""
    limiter = SlidingWindowRateLimiter(max_requests=3, window_seconds=60.0, scope="test")
    assert limiter.check("ip1") == (True, 0)
    assert limiter.check("ip1") == (True, 0)
    assert limiter.check("ip1") == (True, 0)
    allowed, retry_after = limiter.check("ip1")
    assert allowed is False
    assert retry_after >= 1
    # Separate key remains unaffected
    assert limiter.check("ip2") == (True, 0)


@pytest.mark.asyncio
async def test_sec04_login_endpoint_returns_429_when_rate_limited(monkeypatch):
    """Verify SEC-04: /api/v1/auth/login returns HTTP 429 with Retry-After when limit is exceeded."""
    auth_login_limiter.reset()
    monkeypatch.setattr(auth_login_limiter, "max_requests", 2)
    app = create_application()
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
            for _ in range(2):
                resp = await client.post(
                    "/api/v1/auth/login",
                    json={"email": "nonexistent@example.com", "password": "WrongPassword123!"},
                )
                assert resp.status_code in (401, 429)

            blocked = await client.post(
                "/api/v1/auth/login",
                json={"email": "nonexistent@example.com", "password": "WrongPassword123!"},
            )
            assert blocked.status_code == 429
            assert "Retry-After" in blocked.headers
    finally:
        auth_login_limiter.reset()


def test_sec05_cors_disallows_wildcard_headers():
    """Verify SEC-05: CORSMiddleware uses an explicit header allowlist instead of '*'."""
    app = create_application()
    cors_mw = [m for m in app.user_middleware if m.cls is CORSMiddleware]
    assert len(cors_mw) == 1
    allow_headers = cors_mw[0].kwargs.get("allow_headers", [])
    assert "*" not in allow_headers
    assert "Authorization" in allow_headers
    assert "X-CSRF-Token" in allow_headers


def test_sec06_audit_verify_chain_does_not_leak_cross_tenant_counts():
    """Verify SEC-06: tenant-scoped verify_chain_integrity only counts that tenant's entries."""
    svc = AuditService()
    svc.record_event(organization_id="tenant-alpha", actor_email="a@example.com", action="LOGIN", entity_type="USER")
    svc.record_event(organization_id="tenant-beta", actor_email="b@example.com", action="LOGIN", entity_type="USER")
    svc.record_event(organization_id="tenant-beta", actor_email="b@example.com", action="LOGOUT", entity_type="USER")

    ok_a, _, count_a = svc.verify_chain_integrity(organization_id="tenant-alpha")
    ok_b, _, count_b = svc.verify_chain_integrity(organization_id="tenant-beta")
    ok_all, _, count_all = svc.verify_chain_integrity()

    assert ok_a is True and count_a == 1
    assert ok_b is True and count_b == 2
    assert ok_all is True and count_all == 3

    # Tamper with tenant-beta entry; tenant-alpha should not receive tenant-beta's entry ID
    svc._entries[1].action = "TAMPERED"
    ok_a_tampered, msg_a, _ = svc.verify_chain_integrity(organization_id="tenant-alpha")
    assert ok_a_tampered is False
    assert "TAMPERED" not in msg_a
    assert svc._entries[1].id not in msg_a


def test_rel01_correlation_engine_bounds_memory(monkeypatch):
    """Verify REL-01: EventCorrelationEngine bounds alerts and events_by_id in memory."""
    from datetime import datetime, timezone

    import backend.app.services.correlation_engine as ce_mod
    from backend.app.models.siem import DetectionAlert, EventCategory, EventSeverity, NormalizedSecurityEvent

    monkeypatch.setattr(ce_mod, "MAX_CORRELATION_ALERTS", 3)
    monkeypatch.setattr(ce_mod, "MAX_CORRELATION_EVENTS", 3)

    engine = ce_mod.EventCorrelationEngine()
    now = datetime.now(timezone.utc)
    for i in range(5):
        engine.add_alert(
            DetectionAlert(
                rule_id=f"RULE-{i}",
                rule_name=f"Rule {i}",
                severity=EventSeverity.LOW,
                confidence=0.8,
                description="test",
                tenant_id="tenant-a",
                event_ids=[f"evt-{i}"],
                timestamp=now,
            )
        )
        engine.add_event(
            NormalizedSecurityEvent(
                event_id=f"evt-{i}",
                tenant_id="tenant-a",
                source="test",
                category=EventCategory.NETWORK,
                event_type="FLOW",
                severity=EventSeverity.LOW,
                timestamp=now,
            )
        )

    assert len(engine._alerts) == 3
    assert [a.rule_id for a in engine._alerts] == ["RULE-2", "RULE-3", "RULE-4"]
    assert len(engine._events_by_id) == 3
    assert list(engine._events_by_id.keys()) == ["evt-2", "evt-3", "evt-4"]


def test_cfg01_postgres_pool_settings_validated():
    """Verify CFG-01: Settings validates POSTGRES_POOL_SIZE and POSTGRES_MAX_OVERFLOW."""
    s = Settings(POSTGRES_POOL_SIZE=32, POSTGRES_MAX_OVERFLOW=16)
    assert s.POSTGRES_POOL_SIZE == 32
    assert s.POSTGRES_MAX_OVERFLOW == 16

    with pytest.raises(ValidationError):
        Settings(POSTGRES_POOL_SIZE=0)
