"""AEGIS ONE — DOM-D API Security Posture Service.

Read-only, defensive inspection of locally registered FastAPI route metadata.
Does not probe external endpoints, modify routes, or perform autonomous actions.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Literal

from fastapi.routing import APIRoute
from pydantic import BaseModel, Field
from starlette.routing import BaseRoute

Severity = Literal["high", "medium", "low", "info"]

# Routes intentionally accessible without bearer/RBAC auth
_PUBLIC_EXEMPT_PREFIXES: tuple[str, ...] = (
    "/health",
    "/api/v1/health",
    "/docs",
    "/redoc",
    "/openapi.json",
    "/api/v1/auth/login",
    "/api/v1/auth/refresh",
    "/api/v1/auth/register",
)

_AUTH_DEP_MARKERS: tuple[str, ...] = (
    "get_current_user",
    "require_permission",
    "require_role",
    "require_tenant_id",
    "verify_adapter",
    "adapter_key",
    "oauth2",
    "httpbearer",
)


class APIPostureFinding(BaseModel):
    """Objective API security posture finding for a local route."""

    rule_id: str
    severity: Severity
    path: str
    methods: list[str]
    evidence: str
    rationale: str


class APISecurityPostureReport(BaseModel):
    """Aggregated API security posture report."""

    tenant_id: str
    total_routes_inspected: int
    authenticated_routes: int
    unauthenticated_routes: int
    posture_score: int = Field(ge=0, le=100)
    findings_by_severity: dict[str, int]
    findings: list[APIPostureFinding]


def _validate_path_prefix(path_prefix: str | None) -> str | None:
    if path_prefix is None:
        return None
    cleaned = path_prefix.strip()
    if not cleaned:
        raise ValueError("path_prefix must not be empty")
    if not cleaned.startswith("/"):
        raise ValueError("path_prefix must start with '/'")
    if ".." in cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError("path_prefix contains invalid characters")
    return cleaned


def _route_has_auth_dependency(route: APIRoute) -> bool:
    """Inspect route dependant tree for authentication/RBAC dependencies."""
    stack = list(route.dependant.dependencies)
    while stack:
        dep = stack.pop()
        call_name = getattr(dep.call, "__name__", "") or str(dep.call)
        lowered = call_name.lower()
        if any(marker in lowered for marker in _AUTH_DEP_MARKERS):
            return True
        stack.extend(dep.dependencies)
    return False


def _is_public_exempt(path: str) -> bool:
    return any(path == p or path.startswith(f"{p}/") for p in _PUBLIC_EXEMPT_PREFIXES)


def analyze_api_posture(
    routes: Sequence[BaseRoute],
    tenant_id: str,
    path_prefix: str | None = None,
) -> APISecurityPostureReport:
    """Analyze locally registered FastAPI routes for security posture."""
    validated_prefix = _validate_path_prefix(path_prefix)

    findings: list[APIPostureFinding] = []
    total_inspected = 0
    authenticated_count = 0
    unauthenticated_count = 0

    for route in routes:
        if not isinstance(route, APIRoute):
            continue
        if validated_prefix and not route.path.startswith(validated_prefix):
            continue

        total_inspected += 1
        methods = sorted(m for m in (route.methods or set()) if m not in {"HEAD", "OPTIONS"})
        has_auth = _route_has_auth_dependency(route)

        if has_auth:
            authenticated_count += 1
        elif not _is_public_exempt(route.path):
            unauthenticated_count += 1
            is_mutating = any(m in {"POST", "PUT", "PATCH", "DELETE"} for m in methods)
            findings.append(
                APIPostureFinding(
                    rule_id="API-POSTURE-001",
                    severity="high" if is_mutating else "medium",
                    path=route.path,
                    methods=methods,
                    evidence="No authentication or RBAC dependency detected on route.",
                    rationale=(
                        "Non-public API routes should enforce authentication and RBAC "
                        "to prevent unauthorized access."
                    ),
                )
            )

        if route.path.startswith("/api/") and route.response_model is None and route.status_code != 204:
            findings.append(
                APIPostureFinding(
                    rule_id="API-POSTURE-002",
                    severity="low",
                    path=route.path,
                    methods=methods,
                    evidence="Route does not declare a Pydantic response_model.",
                    rationale=(
                        "Explicit response_model schemas prevent accidental data "
                        "over-exposure and enforce output contracts."
                    ),
                )
            )

        if any(m in {"TRACE", "CONNECT"} for m in methods) or len(methods) > 4:
            findings.append(
                APIPostureFinding(
                    rule_id="API-POSTURE-003",
                    severity="medium",
                    path=route.path,
                    methods=methods,
                    evidence=f"Broad or legacy HTTP methods enabled: {', '.join(methods)}.",
                    rationale=(
                        "Restricting HTTP methods reduces attack surface and prevents "
                        "cross-site tracing or unintended verb handling."
                    ),
                )
            )

    severity_counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        severity_counts[f.severity] += 1

    penalty = severity_counts["high"] * 15 + severity_counts["medium"] * 8 + severity_counts["low"] * 2
    posture_score = max(0, 100 - penalty)

    return APISecurityPostureReport(
        tenant_id=tenant_id,
        total_routes_inspected=total_inspected,
        authenticated_routes=authenticated_count,
        unauthenticated_routes=unauthenticated_count,
        posture_score=posture_score,
        findings_by_severity=severity_counts,
        findings=findings,
    )
