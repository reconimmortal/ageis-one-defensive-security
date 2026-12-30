"""AEGIS ONE — Stage 6 Real HTTP/REST Connector Base.

Provides a hardened, tenant-isolated, SSRF-guarded HTTP/JSON connector base
with timeouts, bounded retries, secret redaction, and health checks.
"""

from __future__ import annotations

import asyncio
import http.client
import json
import socket
import ssl
import urllib.error
import urllib.request
from typing import Any, Dict, Optional

from backend.app.connectors.base import (
    BaseConnector,
    ConnectorDryRunResult,
    ConnectorExecutionResult,
    ConnectorHealthStatus,
    SSRFBlockedError,
    SSRFGuard,
    TargetValidationResult,
)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that connects directly to a pre-validated pinned IP."""

    def __init__(self, host: str, *args: Any, pinned_ip: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(host, *args, **kwargs)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        target = self._pinned_ip or self.host
        self.sock = socket.create_connection(
            (target, self.port), self.timeout, getattr(self, "source_address", None)
        )
        if getattr(self, "_tunnel_host", None):
            self._tunnel()  # type: ignore[attr-defined]


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects to a pinned IP while preserving TLS SNI/hostname."""

    def __init__(self, host: str, *args: Any, pinned_ip: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(host, *args, **kwargs)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        target = self._pinned_ip or self.host
        sock = socket.create_connection(
            (target, self.port), self.timeout, getattr(self, "source_address", None)
        )
        tunnel_host = getattr(self, "_tunnel_host", None)
        if tunnel_host:
            self.sock = sock
            self._tunnel()  # type: ignore[attr-defined]
            server_hostname = tunnel_host
        else:
            server_hostname = self.host
        ctx: ssl.SSLContext = self._context  # type: ignore[attr-defined]
        self.sock = ctx.wrap_socket(sock, server_hostname=server_hostname)


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    """HTTPHandler that resolves & pins each hop's IP via SSRFGuard."""

    def __init__(self, resolver: Any) -> None:
        super().__init__()
        self._resolver = resolver

    def http_open(self, req: urllib.request.Request) -> Any:
        pinned_ip = self._resolver(req.full_url)
        return self.do_open(
            lambda host, **kwargs: _PinnedHTTPConnection(host, pinned_ip=pinned_ip, **kwargs),
            req,
        )


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    """HTTPSHandler that resolves & pins each hop's IP while preserving TLS context."""

    def __init__(self, resolver: Any, context: Optional[ssl.SSLContext] = None) -> None:
        super().__init__(context=context)
        self._resolver = resolver
        self._ssl_context = context

    def https_open(self, req: urllib.request.Request) -> Any:
        pinned_ip = self._resolver(req.full_url)
        return self.do_open(
            lambda host, **kwargs: _PinnedHTTPSConnection(
                host, pinned_ip=pinned_ip, context=self._ssl_context, **kwargs
            ),
            req,
        )


class _SSRFSafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler that validates every redirect target against SSRFGuard."""

    def __init__(self, validator: Any, max_redirects: int = 5) -> None:
        self._validator = validator
        self._max_redirects = max_redirects
        self._redirect_count = 0

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Optional[urllib.request.Request]:
        self._redirect_count += 1
        if self._redirect_count > self._max_redirects:
            raise SSRFBlockedError(
                f"Exceeded maximum redirect count ({self._max_redirects})"
            )
        self._validator(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def redact_secrets(text: str, secrets: Optional[list[str]] = None) -> str:
    """Redact known secret values from error messages and logs."""
    redacted = text
    for sec in secrets or []:
        if sec and len(sec) >= 4:
            redacted = redacted.replace(sec, "***REDACTED***")
    return redacted


class HttpJsonConnector(BaseConnector):
    """Hardened HTTP/JSON base connector with SSRF protection, timeouts, and retries."""

    def __init__(
        self,
        *,
        connector_id: str,
        tenant_id: str,
        base_url: str,
        api_key: Optional[str] = None,
        timeout_seconds: float = 5.0,
        max_retries: int = 2,
        verify_tls: bool = True,
        allow_private_loopback_for_local_engine: bool = False,
    ) -> None:
        self.connector_id = connector_id
        self.tenant_id = tenant_id
        self.base_url = base_url.rstrip("/")
        self._api_key = api_key
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self.verify_tls = verify_tls
        self.allow_private_loopback_for_local_engine = allow_private_loopback_for_local_engine

    def _resolve_endpoint(self, url: str) -> Optional[str]:
        if self.allow_private_loopback_for_local_engine and url.startswith(
            ("http://127.0.0.1", "http://localhost")
        ):
            return None
        return SSRFGuard.resolve_and_validate(url)

    def _build_ssl_context(self) -> Optional[ssl.SSLContext]:
        if not self.base_url.startswith("https://"):
            return None
        ctx = ssl.create_default_context()
        if not self.verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def _validate_endpoint(self, url: str) -> None:
        self._resolve_endpoint(url)

    def _sync_request(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> tuple[int, Dict[str, Any]]:
        url = f"{self.base_url}{path}"
        self._validate_endpoint(url)
        headers: Dict[str, str] = {"Accept": "application/json"}
        if payload is not None:
            headers["Content-Type"] = "application/json"
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        if extra_headers:
            headers.update(extra_headers)

        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=data, headers=headers, method=method)  # noqa: S310
        ctx = self._build_ssl_context()
        redirect_handler = _SSRFSafeRedirectHandler(
            validator=self._validate_endpoint,
            max_redirects=5,
        )
        # Intentionally disable environment proxy inheritance (HTTP_PROXY/HTTPS_PROXY/ALL_PROXY)
        # so connector traffic cannot be silently redirected through an untrusted proxy.
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _PinnedHTTPHandler(self._resolve_endpoint),
            _PinnedHTTPSHandler(self._resolve_endpoint, context=ctx),
            redirect_handler,
        )
        with opener.open(req, timeout=self.timeout_seconds) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            parsed = json.loads(raw) if raw.strip() else {}
            return resp.status, parsed if isinstance(parsed, dict) else {"data": parsed}

    async def request_json(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> tuple[int, Dict[str, Any]]:
        """Execute an HTTP JSON request with bounded retries and secret redaction."""
        last_err: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            try:
                return await asyncio.to_thread(
                    self._sync_request, method, path, payload, extra_headers
                )
            except SSRFBlockedError:
                raise
            except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as exc:
                last_err = exc
                if attempt < self.max_retries:
                    await asyncio.sleep(0.1 * (2**attempt))
        msg = redact_secrets(str(last_err), [self._api_key or ""])
        raise ConnectionError(f"Connector {self.connector_id} request failed: {msg}")

    async def validate_target(self, target: Dict[str, Any]) -> TargetValidationResult:
        try:
            self._validate_endpoint(self.base_url)
            return TargetValidationResult(valid=True, reason="Endpoint passed SSRF validation.")
        except SSRFBlockedError as exc:
            return TargetValidationResult(valid=False, reason=str(exc))

    async def dry_run_step(
        self, action_type: str, parameters: Dict[str, Any]
    ) -> ConnectorDryRunResult:
        return ConnectorDryRunResult(
            is_simulated=True,
            preview_summary="Dry-run validated without external mutation.",
            would_affect={
                "connector_id": self.connector_id,
                "tenant_id": self.tenant_id,
                "action_type": action_type,
                "mode": "dry_run",
            },
        )

    async def execute_step(
        self,
        action_type: str,
        parameters: Dict[str, Any],
        idempotency_key: str = "",
    ) -> ConnectorExecutionResult:
        return ConnectorExecutionResult(
            success=False,
            error=f"Action {action_type} not supported by base HttpJsonConnector.",
        )

    async def health_check(self) -> ConnectorHealthStatus:
        try:
            status_code, _ = await self.request_json("GET", "/health")
            return ConnectorHealthStatus(
                healthy=200 <= status_code < 300,
                status="HEALTHY" if 200 <= status_code < 300 else "DEGRADED",
                detail=f"HTTP {status_code}",
            )
        except Exception as exc:
            return ConnectorHealthStatus(
                healthy=False,
                status="UNHEALTHY",
                detail=redact_secrets(str(exc), [self._api_key or ""]),
            )
