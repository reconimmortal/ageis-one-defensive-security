"""Live local TLS certificate rejection and lowercase/conflicting proxy tests."""

from __future__ import annotations

import datetime
import ssl
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from backend.app.connectors.adapters.http_base import (
    HttpJsonConnector,
    _PinnedHTTPSConnection,
)
from backend.app.connectors.base import SSRFBlockedError


def _write_self_signed_cert(tmp_path: Path, cn: str) -> tuple[Path, Path]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / f"{cn}.crt"
    key_path = tmp_path / f"{cn}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


class _OkHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"ok":true}')

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def _start_tls_server(cert_path: Path, key_path: Path) -> tuple[HTTPServer, int, threading.Thread]:
    server = HTTPServer(("127.0.0.1", 0), _OkHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server, port, t


def test_live_tls_valid_cert_and_sni_succeeds_with_pinned_ip(tmp_path: Path):
    cert_path, key_path = _write_self_signed_cert(tmp_path, "public.example.com")
    server, port, thread = _start_tls_server(cert_path, key_path)
    try:
        ctx = ssl.create_default_context(cafile=str(cert_path))
        conn = _PinnedHTTPSConnection(
            "public.example.com",
            port=port,
            pinned_ip="127.0.0.1",
            context=ctx,
            timeout=5,
        )
        conn.request("GET", "/health")
        resp = conn.getresponse()
        assert resp.status == 200
        conn.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_live_tls_self_signed_cert_rejected_without_ca(tmp_path: Path):
    cert_path, key_path = _write_self_signed_cert(tmp_path, "public.example.com")
    server, port, thread = _start_tls_server(cert_path, key_path)
    try:
        ctx = ssl.create_default_context()
        conn = _PinnedHTTPSConnection(
            "public.example.com",
            port=port,
            pinned_ip="127.0.0.1",
            context=ctx,
            timeout=5,
        )
        with pytest.raises(ssl.SSLCertVerificationError):
            conn.request("GET", "/health")
        conn.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_live_tls_wrong_hostname_cert_rejected(tmp_path: Path):
    cert_path, key_path = _write_self_signed_cert(tmp_path, "wrong.example.com")
    server, port, thread = _start_tls_server(cert_path, key_path)
    try:
        ctx = ssl.create_default_context(cafile=str(cert_path))
        conn = _PinnedHTTPSConnection(
            "public.example.com",
            port=port,
            pinned_ip="127.0.0.1",
            context=ctx,
            timeout=5,
        )
        with pytest.raises(ssl.SSLCertVerificationError):
            conn.request("GET", "/health")
        conn.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


class _DummyConnector(HttpJsonConnector):
    name = "dummy_proxy"


@pytest.mark.parametrize(
    "env_vars",
    [
        {"http_proxy": "http://127.0.0.1:8888", "https_proxy": "http://127.0.0.1:8888", "all_proxy": "http://127.0.0.1:8888"},
        {"HTTP_PROXY": "http://127.0.0.1:8888", "http_proxy": "http://127.0.0.1:9999", "HTTPS_PROXY": "http://127.0.0.1:8888", "https_proxy": "http://127.0.0.1:9999"},
    ],
)
def test_lowercase_and_conflicting_proxy_env_vars_do_not_bypass(monkeypatch, env_vars: dict[str, str]):
    for k, v in env_vars.items():
        monkeypatch.setenv(k, v)
    conn = _DummyConnector(connector_id="c1", tenant_id="t1", base_url="http://169.254.169.254")
    with pytest.raises(SSRFBlockedError):
        conn._sync_request("GET", "/latest/meta-data/")
