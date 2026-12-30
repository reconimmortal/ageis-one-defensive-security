"""HTTP-level route-path tests verifying Phase 9 routes resolve once under /api/v1."""
import pytest

from backend.app.main import app


def _get_registered_paths(routes) -> list[str]:
    """Recursively extract registered route paths across FastAPI routers and included routers."""
    paths = []
    for r in routes:
        if hasattr(r, "path") and r.path:
            paths.append(r.path)
        # FastAPI 0.141+ uses _IncludedRouter with effective_candidates()
        if hasattr(r, "effective_candidates"):
            candidates = r.effective_candidates()
            paths.extend(_get_registered_paths(candidates))
        elif hasattr(r, "routes"):
            paths.extend(_get_registered_paths(r.routes))
    return paths


def test_phase9_routes_mounted_once_under_api_v1():
    paths = set(_get_registered_paths(app.routes))
    # Also cross-check with OpenAPI schema paths to guarantee public API exposure
    openapi_paths = set(app.openapi().get("paths", {}).keys())
    all_known_paths = paths | openapi_paths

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
        assert route in all_known_paths, f"Expected route '{route}' not registered"

    # Guard against accidental /api/v1/api/v1 prefix duplication
    duplicated = [p for p in all_known_paths if "/api/v1/api/v1" in p]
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
