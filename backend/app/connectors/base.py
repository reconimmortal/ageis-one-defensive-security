"""
AEGIS ONE — Phase 9 Connector Base & SSRF Guard
Defines the abstract connector contract and SSRF protection for URL targets.
"""

from __future__ import annotations

import ipaddress
import socket
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse


class SSRFBlockedError(ValueError):
    """Raised when a connector target URL resolves to a blocked internal/link-local/loopback range."""


class SSRFGuard:
    """Validates URLs against RFC1918, loopback, and link-local (IMDS) ranges."""

    BLOCKED_NETWORKS = [
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("169.254.0.0/16"),  # AWS/Cloud IMDS link-local
        ipaddress.ip_network("100.64.0.0/10"),  # CGNAT
        ipaddress.ip_network("::1/128"),
        ipaddress.ip_network("fe80::/10"),
        ipaddress.ip_network("fc00::/7"),
    ]

    @classmethod
    def resolve_and_validate(cls, url: str) -> str:
        """Resolve hostname once, validate all returned IPs, and return pinned IP."""
        parsed = urlparse(url)
        if parsed.scheme not in ("https", "http"):
            raise SSRFBlockedError(f"Unsupported URL scheme: '{parsed.scheme}'")

        hostname = parsed.hostname
        if not hostname:
            raise SSRFBlockedError("URL missing hostname")

        if hostname.lower() in ("localhost", "localhost.localdomain") or hostname.lower().endswith(".localhost"):
            raise SSRFBlockedError(f"SSRF blocked: loopback hostname '{hostname}'")

        try:
            ip = ipaddress.ip_address(hostname)
            cls._check_ip(ip, hostname)
            return str(ip)
        except ValueError:
            pass

        try:
            infos = socket.getaddrinfo(hostname, None)
        except socket.gaierror as exc:
            raise SSRFBlockedError(
                f"SSRF blocked: DNS resolution failed for '{hostname}'"
            ) from exc

        if not infos:
            raise SSRFBlockedError(f"SSRF blocked: no DNS records for '{hostname}'")

        validated_ips: list[str] = []
        for info in infos:
            ip_str = info[4][0].split("%")[0]
            ip = ipaddress.ip_address(ip_str)
            cls._check_ip(ip, hostname)
            validated_ips.append(ip_str)

        return validated_ips[0]

    @classmethod
    def validate_url(cls, url: str) -> None:
        """Raise SSRFBlockedError if URL scheme is unsafe or host is in a blocked range."""
        if not url:
            return
        parsed = urlparse(url)
        if parsed.scheme not in ("https", "http"):
            raise SSRFBlockedError(f"Unsupported URL scheme: '{parsed.scheme}'")

        hostname = parsed.hostname
        if not hostname:
            raise SSRFBlockedError("URL missing hostname")

        if hostname.lower() in ("localhost", "localhost.localdomain") or hostname.lower().endswith(".localhost"):
            raise SSRFBlockedError(f"SSRF blocked: loopback hostname '{hostname}'")

        # Direct IP literal check
        try:
            ip = ipaddress.ip_address(hostname)
            cls._check_ip(ip, hostname)
            return
        except ValueError:
            pass

        # DNS resolution check (if resolvable, ensure none of the resolved IPs are internal)
        try:
            infos = socket.getaddrinfo(hostname, None)
            for info in infos:
                ip_str = info[4][0].split("%")[0]
                ip = ipaddress.ip_address(ip_str)
                cls._check_ip(ip, hostname)
        except socket.gaierror:
            # Unresolvable hostnames in test/offline mode: still reject obvious internal patterns
            if hostname.endswith(".internal") or hostname.endswith(".local"):
                raise SSRFBlockedError(f"SSRF blocked: internal hostname '{hostname}'") from None

    @classmethod
    def _check_ip(cls, ip: ipaddress._BaseAddress, raw_host: str) -> None:
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            cls._check_ip(ip.ipv4_mapped, raw_host)
        if (
            ip.is_loopback
            or ip.is_link_local
            or ip.is_private
            or ip.is_reserved
            or ip.is_multicast
            or ip.is_unspecified
        ):
            raise SSRFBlockedError(f"SSRF blocked: '{raw_host}' resolves to restricted IP {ip}")
        for net in cls.BLOCKED_NETWORKS:
            if ip in net:
                raise SSRFBlockedError(f"SSRF blocked: '{raw_host}' in blocked range {net}")


@dataclass
class ConnectorCapabilities:
    supports_dry_run: bool = True
    supports_idempotency: bool = True
    is_stub: bool = True
    supported_actions: List[str] = field(default_factory=list)


@dataclass
class TargetValidationResult:
    valid: bool
    reason: Optional[str] = None


@dataclass
class ConnectorDryRunResult:
    is_simulated: bool = True
    preview_summary: str = ""
    would_affect: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ConnectorExecutionResult:
    success: bool
    is_stub: bool = True
    output: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None


@dataclass
class ConnectorHealthStatus:
    healthy: bool
    status: str = "HEALTHY"
    detail: Optional[str] = None


class BaseConnector(ABC):
    """Abstract connector contract."""

    capabilities: ConnectorCapabilities

    @abstractmethod
    async def validate_target(self, target: Dict[str, Any]) -> TargetValidationResult:
        pass

    @abstractmethod
    async def dry_run_step(self, action_type: str, parameters: Dict[str, Any]) -> ConnectorDryRunResult:
        pass

    @abstractmethod
    async def execute_step(
        self,
        action_type: str,
        parameters: Dict[str, Any],
        idempotency_key: str = "",
    ) -> ConnectorExecutionResult:
        pass

    @abstractmethod
    async def health_check(self) -> ConnectorHealthStatus:
        pass
