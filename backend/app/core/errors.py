"""AEGIS ONE — Standardized Error Handling Module.

Implements RFC 7807 (Problem Details for HTTP APIs) to provide structured,
consistent, and secure error responses across all endpoints.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from backend.app.core.logging import logger


class AegisException(Exception):
    """Base class for all business logic exceptions in AEGIS ONE."""

    def __init__(
        self,
        title: str,
        detail: str,
        status_code: int = status.HTTP_400_BAD_REQUEST,
        error_code: str = "AEGIS_ERROR",
        extra: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(detail)
        self.title = title
        self.detail = detail
        self.status_code = status_code
        self.error_code = error_code
        self.extra = extra or {}


def create_problem_details(
    request: Request,
    title: str,
    status_code: int,
    detail: str,
    error_code: str = "INTERNAL_ERROR",
    invalid_params: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Build an RFC 7807 compliant problem details dictionary."""
    problem = {
        "type": f"https://aegis-one.local/errors/{error_code.lower()}",
        "title": title,
        "status": status_code,
        "detail": detail,
        "instance": str(request.url.path),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "error_code": error_code,
    }
    if invalid_params:
        problem["invalid_params"] = invalid_params
    return problem


async def aegis_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Handle custom application exceptions."""
    if not isinstance(exc, AegisException):
        raise exc
    logger.warning(
        f"Handled application exception: {exc.title} - {exc.detail}",
        extra={"extra_data": {"error_code": exc.error_code, "path": request.url.path}},
    )
    body = create_problem_details(
        request=request,
        title=exc.title,
        status_code=exc.status_code,
        detail=exc.detail,
        error_code=exc.error_code,
    )
    return JSONResponse(status_code=exc.status_code, content=body)


async def http_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Handle standard HTTP exceptions (401, 403, 404, etc.)."""
    if not isinstance(exc, StarletteHTTPException):
        raise exc
    error_codes = {
        401: "UNAUTHORIZED",
        403: "FORBIDDEN",
        404: "NOT_FOUND",
        405: "METHOD_NOT_ALLOWED",
        429: "RATE_LIMITED",
    }
    error_code = error_codes.get(exc.status_code, "HTTP_ERROR")
    body = create_problem_details(
        request=request,
        title=exc.detail if isinstance(exc.detail, str) else "HTTP Request Error",
        status_code=exc.status_code,
        detail=str(exc.detail),
        error_code=error_code,
    )
    return JSONResponse(status_code=exc.status_code, content=body, headers=exc.headers)


async def validation_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Handle request payload validation errors (HTTP 422)."""
    if not isinstance(exc, RequestValidationError):
        raise exc
    invalid_params = []
    for err in exc.errors():
        loc = " -> ".join([str(x) for x in err.get("loc", [])])
        invalid_params.append(
            {
                "name": loc,
                "reason": err.get("msg", "Invalid parameter"),
                "type": err.get("type", "value_error"),
            }
        )

    body = create_problem_details(
        request=request,
        title="Request Validation Failed",
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        detail="The request body or query parameters failed schema validation.",
        error_code="VALIDATION_ERROR",
        invalid_params=invalid_params,
    )
    return JSONResponse(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, content=body)


async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Handle uncaught internal server errors without leaking stack traces to clients."""
    logger.error(
        f"Unhandled exception processing {request.method} {request.url.path}: {str(exc)}",
        exc_info=True,
    )
    body = create_problem_details(
        request=request,
        title="Internal Server Error",
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail="An internal server error occurred. The incident has been recorded in the platform audit log.",
        error_code="INTERNAL_SERVER_ERROR",
    )
    return JSONResponse(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, content=body)
