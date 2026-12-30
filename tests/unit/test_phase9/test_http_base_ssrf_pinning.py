"""Deterministic unit tests for DNS rebinding pinning, TLS SNI, and proxy-bypass prevention."""

from __future__ import annotations

import socket
import ssl
from unittest.mock import MagicMock, patch

import pytest

from backend.app.connectors.adapters.http_base import (
    HttpJsonConnector,
    _PinnedHTTPConnection,
    _PinnedHTTPSConnection,
)
from backend.app.connectors.base import SSRFBlockedError, SSRFGuard


class _DummyConnector(HttpJsonConnector):
    name = "dummy_pinning"


def _make_conn(base_url: str = "https://public.example.com") -> _DummyConnector:
    return _DummyConnector(connector_id="c1", tenant_id="t1", base_url=base_url)


def test_resolve_and_validate_rejects_mixed_public_and_private_a_aaaa():
    mixed = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fe80::1", 0, 0, 0)),
    ]
    with patch("backend.app.connectors.base.socket.getaddrinfo", return_value=mixed):
        with pytest.raises(SSRFBlockedError):
            SSRFGuard.resolve_and_validate("https://mixed.example.com/api")


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/a",
        "http://10.0.0.1/a",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/a",
        "http://[fc00::1]/a",
        "http://[fe80::1]/a",
        "http://[::ffff:127.0.0.1]/a",
        "http://[::ffff:169.254.169.254]/a",
    ],
)
def test_resolve_and_validate_blocks_ipv4_ipv6_and_mapped_ranges(url: str):
    with pytest.raises(SSRFBlockedError):
        SSRFGuard.resolve_and_validate(url)


def test_resolve_and_validate_fails_closed_on_dns_error():
    with patch(
        "backend.app.connectors.base.socket.getaddrinfo",
        side_effect=socket.gaierror("DNS failure"),
    ):
        with pytest.raises(SSRFBlockedError, match="DNS resolution failed"):
            SSRFGuard.resolve_and_validate("https://missing.example.com/api")


def test_pinned_http_connection_connects_to_pinned_ip_without_second_dns_lookup():
    conn = _PinnedHTTPConnection("public.example.com", port=80, pinned_ip="93.184.216.34", timeout=5)
    with patch("backend.app.connectors.adapters.http_base.socket.create_connection") as mock_cc:
        conn.connect()
        mock_cc.assert_called_once_with(("93.184.216.34", 80), 5, None)
        assert conn.host == "public.example.com"


def test_pinned_https_connection_preserves_tls_sni_and_cert_verification():
    ctx = ssl.create_default_context()
    conn = _PinnedHTTPSConnection(
        "public.example.com",
        port=443,
        pinned_ip="93.184.216.34",
        context=ctx,
        timeout=5,
    )
    fake_sock = MagicMock()
    with (
        patch("backend.app.connectors.adapters.http_base.socket.create_connection", return_value=fake_sock) as mock_cc,
        patch.object(ctx, "wrap_socket", return_value=fake_sock) as mock_wrap,
    ):
        conn.connect()
        mock_cc.assert_called_once_with(("93.184.216.34", 443), 5, None)
        mock_wrap.assert_called_once_with(fake_sock, server_hostname="public.example.com")
        assert ctx.check_hostname is True
        assert ctx.verify_mode == ssl.CERT_REQUIRED


def test_dns_rebinding_between_requests_cannot_reach_private_ip_on_connect():
    conn = _make_conn("https://rebind.example.com")
    # First DNS call returns public IP, second returns private IP (rebinding)
    with patch(
        "backend.app.connectors.base.socket.getaddrinfo",
        side_effect=[
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
        ],
    ):
        # _sync_request validates before opening; even if a second hop/request happens,
        # SSRFGuard.resolve_and_validate blocks the rebound IP before socket.create_connection.
        assert conn._resolve_endpoint("https://rebind.example.com/1") == "93.184.216.34"
        with pytest.raises(SSRFBlockedError):
            conn._resolve_endpoint("https://rebind.example.com/2")


def test_env_proxy_variables_do_not_bypass_destination_validation(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:8888")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:8888")
    monkeypatch.setenv("ALL_PROXY", "http://127.0.0.1:8888")
    conn = _make_conn("http://169.254.169.254")
    with pytest.raises(SSRFBlockedError):
        conn._sync_request("GET", "/latest/meta-data/")
