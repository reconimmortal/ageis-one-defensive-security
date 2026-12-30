"""Unit tests for Phase 9 SSRFGuard bypass hardening and ITSM stub disclosure."""

import pytest

from backend.app.connectors.base import SSRFBlockedError, SSRFGuard
from backend.app.models.orchestration import AllowedActionType
from backend.app.services.action_registry import action_registry


@pytest.mark.parametrize(
    "blocked_url",
    [
        "https://0.0.0.0/hook",
        "https://[::]/hook",
        "https://[::ffff:127.0.0.1]/hook",
        "https://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://api.localhost/webhook",
        "ftp://example.com/file",
    ],
)
def test_ssrf_guard_blocks_bypass_vectors(blocked_url: str):
    with pytest.raises(SSRFBlockedError):
        SSRFGuard.validate_url(blocked_url)


@pytest.mark.asyncio
async def test_itsm_advisory_handler_marks_stub_and_validates_params():
    handler = action_registry.get_handler(AllowedActionType.CREATE_ITSM_ADVISORY_TICKET)
    assert handler.validate_parameters({"title": "Advisory review"}) is True
    assert handler.validate_parameters({"title": "   "}) is False

    out = await handler.execute(
        tenant_id="tenant-test",
        parameters={"title": "Advisory review", "idempotency_key": "idem-1"},
        actor_email="analyst@example.com",
    )
    assert out["is_stub"] is True
    assert out["connector_mode"] == "LOCAL_STUB_NO_EXTERNAL_ITSM"
