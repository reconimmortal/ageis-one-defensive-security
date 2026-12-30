"""Focused tests for DOM-D API Security Posture vertical slice."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel

from backend.app.api.v1.endpoints.api_security import router as api_security_router
from backend.app.core.rbac import PermissionCode, RoleName, require_permission
from backend.app.core.security import TokenPayload, create_access_token
from backend.app.services.api_security_posture_service import analyze_api_posture
from backend.app.services.sca_posture_service import analyze_requirements_posture


class _SampleOut(BaseModel):
    ok: bool


def _build_sample_app() -> FastAPI:
    app = FastAPI()
    app.include_router(api_security_router, prefix="/api/v1/api-security")

    @app.get("/api/v1/public-health-like")
    async def open_get():
        return {"ok": True}

    @app.post("/api/v1/unprotected-write", response_model=_SampleOut)
    async def open_post() -> _SampleOut:
        return _SampleOut(ok=True)

    @app.get("/api/v1/protected-read", response_model=_SampleOut)
    async def protected_get(
        _: TokenPayload = Depends(require_permission(PermissionCode.ASSETS_READ)),
    ) -> _SampleOut:
        return _SampleOut(ok=True)

    @app.api_route("/api/v1/legacy-trace", methods=["TRACE"], response_model=_SampleOut)
    async def legacy_trace(
        _: TokenPayload = Depends(require_permission(PermissionCode.ASSETS_READ)),
    ) -> _SampleOut:
        return _SampleOut(ok=True)

    return app


def test_analyze_api_posture_detects_auth_schema_and_method_findings() -> None:
    app = _build_sample_app()
    report = analyze_api_posture(app.routes, tenant_id="tenant-a", path_prefix="/api/v1")

    rule_ids = {(f.path, f.rule_id, f.severity) for f in report.findings}
    assert ("/api/v1/public-health-like", "API-POSTURE-001", "medium") in rule_ids
    assert ("/api/v1/public-health-like", "API-POSTURE-002", "low") in rule_ids
    assert ("/api/v1/unprotected-write", "API-POSTURE-001", "high") in rule_ids
    assert ("/api/v1/legacy-trace", "API-POSTURE-003", "medium") in rule_ids
    assert report.tenant_id == "tenant-a"
    assert report.authenticated_routes >= 2
    assert report.unauthenticated_routes == 2


def test_analyze_api_posture_rejects_invalid_path_prefix() -> None:
    app = _build_sample_app()
    for bad in ("", "api/v1", "/api/../secret", "/api/v1 bad"):
        with pytest.raises(ValueError):
            analyze_api_posture(app.routes, tenant_id="tenant-a", path_prefix=bad)


def test_api_security_posture_endpoint_rbac_and_validation() -> None:
    app = _build_sample_app()
    with TestClient(app) as client:
        # Unauthenticated -> 401
        resp_unauth = client.get("/api/v1/api-security/posture")
        assert resp_unauth.status_code == 401

        # Missing POLICIES_READ (responder/viewer? viewer has POLICIES_READ, use custom role without it)
        no_perm_token = create_access_token(
            subject="user-1",
            email="user-1@example.com",
            roles=["guest"],
            tenant_id="tenant-a",
        )
        resp_forbidden = client.get(
            "/api/v1/api-security/posture",
            headers={"Authorization": f"Bearer {no_perm_token}"},
        )
        assert resp_forbidden.status_code == 403

        # Authorized (admin has POLICIES_READ)
        analyst_token = create_access_token(
            subject="analyst-1",
            email="analyst-1@example.com",
            roles=[RoleName.PLATFORM_OWNER],
            tenant_id="tenant-a",
        )
        resp_ok = client.get(
            "/api/v1/api-security/posture?path_prefix=/api/v1",
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
        assert resp_ok.status_code == 200
        body = resp_ok.json()
        assert body["tenant_id"] == "tenant-a"
        assert body["total_routes_inspected"] >= 4
        assert 0 <= body["posture_score"] <= 100

        # Invalid path_prefix -> 400
        resp_bad = client.get(
            "/api/v1/api-security/posture?path_prefix=invalid",
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
        assert resp_bad.status_code == 400


def test_sca_posture_detects_unpinned_and_duplicates(tmp_path: Path) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text("fastapi==0.112.0\nrequests>=2.0\nfastapi==0.112.0\n", encoding="utf-8")

    report = analyze_requirements_posture(req, tenant_id="tenant-a")
    assert report.total_packages == 3
    assert report.pinned_packages == 2
    assert report.unpinned_packages == 1
    rule_ids = {f.rule_id for f in report.findings}
    assert "SCA-POSTURE-001" in rule_ids
    assert "SCA-POSTURE-002" in rule_ids

    app = _build_sample_app()
    client = TestClient(app)
    owner_token = create_access_token(
        subject="owner-1",
        email="owner@example.com",
        roles=[RoleName.PLATFORM_OWNER],
        tenant_id="tenant-a",
    )
    resp = client.get(
        "/api/v1/api-security/sca-posture?manifest=requirements.lock.txt",
        headers={"Authorization": f"Bearer {owner_token}"},
    )
    assert resp.status_code == 200
    assert resp.json()["unpinned_packages"] == 0
