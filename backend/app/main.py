"""AEGIS ONE — Main FastAPI Application Entry Point.

Configures application lifespan, security middlewares, standardized error handlers,
and registers versioned API routers.
"""

import uuid
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import BaseHTTPMiddleware

from backend.app.api.v1.endpoints.health import router as root_health_router
from backend.app.api.v1.router import api_router
from backend.app.core.config import settings
from backend.app.core.errors import (
    AegisException,
    aegis_exception_handler,
    http_exception_handler,
    unhandled_exception_handler,
    validation_exception_handler,
)
from backend.app.core.logging import logger, setup_logging
from backend.app.core.middleware import TenantContextMiddleware
from backend.app.db.session import engine


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Enforces essential defensive HTTP security headers (OWASP ASVS V14)."""

    async def dispatch(self, request: Request, call_next):
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none';"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response


class RequestContextMiddleware(BaseHTTPMiddleware):
    """Injects unique correlation IDs (X-Request-ID) into every request and log context."""

    async def dispatch(self, request: Request, call_next):
        request_id = request.headers.get("X-Request-ID", str(uuid.uuid4()))
        request.state.request_id = request_id
        response: Response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        return response


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Application lifespan context manager for startup and graceful shutdown."""
    # Startup lifecycle
    setup_logging(log_level=settings.LOG_LEVEL, log_format=settings.LOG_FORMAT)
    from backend.app.audit.service import audit_service
    from backend.app.services.endpoint_service import endpoint_service
    from backend.app.services.network_ndr_service import network_ndr_service
    from backend.app.services.security_graph_service import security_graph_service
    from backend.app.services.siem_service import siem_service
    from backend.app.services.threat_intel_service import threat_intel_service

    loaded_audit = await audit_service.aload_from_db(engine)
    await endpoint_service.aload_from_db(engine)
    await siem_service.aload_from_db(engine)
    await threat_intel_service.aload_from_db(engine)
    await security_graph_service.aload_from_db(engine)
    await network_ndr_service.aload_from_db(engine)
    logger.info(
        f"Starting {settings.AEGIS_PLATFORM_NAME} Central Management Plane",
        extra={
            "extra_data": {
                "instance_id": settings.AEGIS_INSTANCE_ID,
                "env": settings.AEGIS_ENV,
                "audit_entries_loaded": loaded_audit,
            }
        },
    )

    yield

    # Shutdown lifecycle
    logger.info(
        f"Shutting down {settings.AEGIS_PLATFORM_NAME}. Draining orchestration executor and disposing database connection pool..."
    )
    from backend.app.services.controlled_executor import controlled_executor

    await controlled_executor.shutdown_drain()
    await engine.dispose()
    logger.info("Graceful shutdown complete.")


def create_application() -> FastAPI:
    """Application factory initializing FastAPI with full defensive controls."""
    app = FastAPI(
        title=settings.AEGIS_PLATFORM_NAME,
        description="AI-First Unified Cybersecurity Protection, Detection, Response & Recovery Platform",
        version="0.1.0-alpha.3",
        docs_url=f"{settings.AEGIS_API_PREFIX}/docs" if settings.AEGIS_ENV != "production" else None,
        redoc_url=f"{settings.AEGIS_API_PREFIX}/redoc" if settings.AEGIS_ENV != "production" else None,
        openapi_url=f"{settings.AEGIS_API_PREFIX}/openapi.json" if settings.AEGIS_ENV != "production" else None,
        lifespan=lifespan,
    )

    # 1. Custom Middlewares (TenantContextMiddleware inner so SecurityHeaders/RequestContext wrap 401/403 responses)
    app.add_middleware(TenantContextMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RequestContextMiddleware)

    # 2. CORS Middleware
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.AEGIS_CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-CSRF-Token",
            "X-Request-ID",
            "X-AEGIS-Client",
            "Accept",
            "Origin",
        ],
    )

    # 3. Exception Handlers (RFC 7807 Problem Details)
    app.add_exception_handler(AegisException, aegis_exception_handler)
    app.add_exception_handler(StarletteHTTPException, http_exception_handler)
    app.add_exception_handler(RequestValidationError, validation_exception_handler)
    app.add_exception_handler(Exception, unhandled_exception_handler)

    # 4. Route Mounting
    # Root health endpoints (/healthz/liveness, /healthz/readiness)
    app.include_router(root_health_router)
    # Versioned API routes (/api/v1/...)
    app.include_router(api_router, prefix=settings.AEGIS_API_PREFIX)

    return app


app = create_application()
