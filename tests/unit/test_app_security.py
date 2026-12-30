"""Unit tests for DOM-D Application & Web Security Service."""

from __future__ import annotations

import pytest
from fastapi import Depends, FastAPI
from pydantic import BaseModel

from backend.app.services.app_security_service import (
    AppSecurityAssessmentRequest,
    AppSecurityService,
    redact_secrets,
)
from backend.app.services.waf_analysis_service import WafEvent


class _DummyOut(BaseModel):
    ok: bool


def _fake_get_current_user() -> str:
    return "user"


def _build_clean_app() -> FastAPI:
    app = FastAPI()

    @app.get("/api/v1/clean", response_model=_DummyOut)
    def clean_route(_user: str = Depends(_fake_get_current_user)) -> _DummyOut:
        return _DummyOut(ok=True)

    return app


def _build_vulnerable_app() -> FastAPI:
    app = FastAPI()

    @app.post("/api/v1/unauth")
    def unauth_route() -> dict[str, bool]:
        return {"ok": True}

    return app


def test_clean_assessment_no_findings() -> None:
    svc = AppSecurityService()
    app = _build_clean_app()
    req = AppSecurityAssessmentRequest(
        path_prefix="/api/v1",
        response_headers={
            "Content-Security-Policy": "default-src 'self'",
            "Strict-Transport-Security": "max-age=31536000",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=()",
        },
        app_config={
            "debug": False,
            "cors_allow_origins": ["https://app.aegis.local"],
            "cookie_secure": True,
            "cookie_httponly": True,
        },
    )
    report = svc.run_assessment(tenant_id="tenant-a", routes=app.routes, request_data=req)
    assert report.total_findings == 0
    assert report.risk_score == 100
    assert report.findings == []


def test_missing_headers_and_unsafe_config_detected() -> None:
    svc = AppSecurityService()
    app = _build_clean_app()
    req = AppSecurityAssessmentRequest(
        path_prefix="/api/v1",
        response_headers={"X-Content-Type-Options": "allow"},
        app_config={
            "debug": True,
            "cors_allow_origins": ["*"],
            "cookie_secure": False,
            "cookie_httponly": False,
        },
    )
    report = svc.run_assessment(tenant_id="tenant-a", routes=app.routes, request_data=req)
    rule_ids = {f.rule_id for f in report.findings}
    assert {"APP-HDR-001", "APP-HDR-002", "APP-HDR-003", "APP-HDR-004", "APP-HDR-005"} <= rule_ids
    assert {"APP-CFG-001", "APP-CFG-002", "APP-CFG-003"} <= rule_ids
    assert all(f.confidence == "confirmed" for f in report.findings)
    assert report.risk_score < 100


def test_posture_and_waf_correlation_confidence_distinction() -> None:
    svc = AppSecurityService()
    app = _build_vulnerable_app()
    req = AppSecurityAssessmentRequest(
        path_prefix="/api/v1",
        waf_events=[
            WafEvent(
                source_ip="198.51.100.10",
                request_method="GET",
                request_path="/api/v1/search",
                query_string="q=1 UNION SELECT * FROM users",
                tenant_id="tenant-a",
            )
        ],
    )
    report = svc.run_assessment(tenant_id="tenant-a", routes=app.routes, request_data=req)
    confirmed = [f for f in report.findings if f.confidence == "confirmed"]
    potential = [f for f in report.findings if f.confidence == "potential"]
    assert any(f.rule_id == "API-POSTURE-001" for f in confirmed)
    assert any(f.rule_id == "WAF-SQL_INJECTION" for f in potential)


def test_secret_redaction() -> None:
    raw = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def api_key=supersecret123 Cookie: session=xyz"
    cleaned = redact_secrets(raw)
    assert "supersecret123" not in cleaned
    assert "eyJhbGciOiJIUzI1NiJ9" not in cleaned
    assert "session=xyz" not in cleaned
    assert "[REDACTED]" in cleaned


def test_invalid_inputs_rejected() -> None:
    svc = AppSecurityService()
    app = _build_clean_app()
    with pytest.raises(ValueError, match="tenant_id"):
        svc.run_assessment(
            tenant_id="   ",
            routes=app.routes,
            request_data=AppSecurityAssessmentRequest(),
        )
    with pytest.raises(ValueError, match="path_prefix"):
        svc.run_assessment(
            tenant_id="tenant-a",
            routes=app.routes,
            request_data=AppSecurityAssessmentRequest(path_prefix="no-leading-slash"),
        )


def test_tenant_isolation_and_remediation_lookup() -> None:
    svc = AppSecurityService()
    app = _build_vulnerable_app()
    report = svc.run_assessment(
        tenant_id="tenant-a",
        routes=app.routes,
        request_data=AppSecurityAssessmentRequest(path_prefix="/api/v1"),
    )
    assert report.total_findings >= 1
    fid = report.findings[0].finding_id

    assert svc.get_finding("tenant-a", fid) is not None
    assert svc.get_finding("tenant-b", fid) is None
    assert svc.list_findings("tenant-b") == []
    assert svc.list_findings("tenant-a", severity="high")
    assert svc.get_remediations("tenant-a")
    assert svc.get_remediations("tenant-b") == []

    svc.clear_store()
    assert svc.list_findings("tenant-a") == []
