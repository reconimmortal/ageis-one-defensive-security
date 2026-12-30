"""Unit tests for SSRF redirect validation in HttpJsonConnector."""

from __future__ import annotations

import io
import socket
import urllib.request
from unittest.mock import patch

import pytest

from backend.app.connectors.adapters.http_base import (
    HttpJsonConnector,
    _SSRFSafeRedirectHandler,
)
from backend.app.connectors.base import SSRFBlockedError


class _DummyConnector(HttpJsonConnector):
    name = "dummy_ssrf"


def _make_conn() -> _DummyConnector:
    return _DummyConnector(
        connector_id="c1",
        tenant_id="t1",
        base_url="https://public.example.com",
    )


def _make_req(url: str = "https://public.example.com/api") -> urllib.request.Request:
    return urllib.request.Request(url, method="GET")  # noqa: S310


def test_redirect_handler_blocks_localhost():
    conn = _make_conn()
    handler = _SSRFSafeRedirectHandler(conn._validate_endpoint)
    with pytest.raises(SSRFBlockedError):
        handler.redirect_request(
            _make_req(), io.BytesIO(), 302, "Found", {}, "http://127.0.0.1/admin"
        )


def test_redirect_handler_blocks_private_ip():
    conn = _make_conn()
    handler = _SSRFSafeRedirectHandler(conn._validate_endpoint)
    with pytest.raises(SSRFBlockedError):
        handler.redirect_request(
            _make_req(), io.BytesIO(), 302, "Found", {}, "https://10.0.0.1/secret"
        )


def test_redirect_handler_blocks_cloud_metadata():
    conn = _make_conn()
    handler = _SSRFSafeRedirectHandler(conn._validate_endpoint)
    with pytest.raises(SSRFBlockedError):
        handler.redirect_request(
            _make_req(),
            io.BytesIO(),
            302,
            "Found",
            {},
            "http://169.254.169.254/latest/meta-data/",
        )


def test_redirect_handler_blocks_unsupported_scheme():
    conn = _make_conn()
    handler = _SSRFSafeRedirectHandler(conn._validate_endpoint)
    with pytest.raises(SSRFBlockedError):
        handler.redirect_request(
            _make_req(), io.BytesIO(), 302, "Found", {}, "file:///etc/passwd"
        )


def test_redirect_handler_enforces_max_redirects_loop():
    conn = _make_conn()
    handler = _SSRFSafeRedirectHandler(conn._validate_endpoint, max_redirects=3)
    with patch(
        "backend.app.connectors.base.socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    ):
        for i in range(3):
            req = handler.redirect_request(
                _make_req(),
                io.BytesIO(),
                302,
                "Found",
                {},
                f"https://public.example.com/step-{i}",
            )
            assert req is not None
        with pytest.raises(SSRFBlockedError, match="Exceeded maximum redirect count"):
            handler.redirect_request(
                _make_req(),
                io.BytesIO(),
                302,
                "Found",
                {},
                "https://public.example.com/step-4",
            )


def test_redirect_handler_allows_public_to_public_redirect():
    conn = _make_conn()
    handler = _SSRFSafeRedirectHandler(conn._validate_endpoint)
    with patch(
        "backend.app.connectors.base.socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    ):
        req = handler.redirect_request(
            _make_req(),
            io.BytesIO(),
            302,
            "Found",
            {},
            "https://cdn.example.com/resource",
        )
        assert req is not None
        assert req.full_url == "https://cdn.example.com/resource"


def test_redirect_handler_invokes_ssrf_guard_on_dns_failure():
    conn = _make_conn()
    handler = _SSRFSafeRedirectHandler(conn._validate_endpoint)
    with patch(
        "backend.app.connectors.base.SSRFGuard.validate_url",
        side_effect=SSRFBlockedError("DNS resolution failed"),
    ):
        with pytest.raises(SSRFBlockedError, match="DNS resolution failed"):
            handler.redirect_request(
                _make_req(),
                io.BytesIO(),
                302,
                "Found",
                {},
                "https://nonexistent.invalid/resource",
            )
