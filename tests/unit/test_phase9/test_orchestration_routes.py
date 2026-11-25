"""HTTP-level route-path tests verifying Phase 9 routes resolve once under /api/v1."""
import pytest
from backend.app.main import app


def test_phase9_routes_mounted_once_under_api_v1():
    paths = {getattr(r, "path", "") for r in app.routes}
    expected_routes = [
        "/api/v1/orchestration/policy",
        "/api/v1/orchestration/playbooks",
        "/api/v1/orchestration/playbooks/templates",
        "/api/v1/orchestration/triggers/manual",
        "/api/v1/orchestration/runs/dry-run",
        "/api/v1/orchestration/runs/{run_id}/execute",
        "/api/v1/orchestration/approvals",
        "/api/v1/orchestration/connectors",
        "/api/v1/orchestration/dashboard/summary",
        "/api/v1/orchestration/reports/export",
    ]
    for route in expected_routes:
        assert route in paths, f"Expected route '{route}' not registered"

    # Guard against accidental /api/v1/api/v1 prefix duplication
    duplicated = [p for p in paths if "/api/v1/api/v1" in p]
    assert duplicated == [], f"Duplicate /api/v1 prefix detected: {duplicated}"


@pytest.mark.asyncio
async def test_phase9_http_endpoints_reachable_without_404(async_client):
    # Unauthenticated requests must hit RBAC/auth (401/403), NOT 404
    for path in [
        "/api/v1/orchestration/playbooks/templates",
        "/api/v1/orchestration/dashboard/summary",
        "/api/v1/orchestration/approvals",
        "/api/v1/orchestration/runs",
        "/api/v1/orchestration/connectors",
    ]:
        resp = await async_client.get(path)
        assert resp.status_code in (401, 403), f"Expected 401/403 for {path}, got {resp.status_code}"

    # Duplicated path must return 404
    dup_resp = await async_client.get("/api/v1/api/v1/orchestration/playbooks/templates")
    assert dup_resp.status_code == 404
