"""AEGIS ONE Phase 5 — Endpoint & FIM Data Models.

In-memory data models for endpoint inventory and FIM event storage.
Phase 5 uses in-memory storage consistent with Phase 3/4 patterns.
"""

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


class EndpointRecord:
    """Represents a registered endpoint sensor."""

    def __init__(
        self,
        device_id: str,
        hostname: str,
        platform_name: str,
        platform_version: str,
        sensor_version: str,
        registered_at: str,
        tenant_id: str = "default-tenant",
        last_seen_at: Optional[str] = None,
        status: str = "active",
        registered_by: str = "sensor",
    ):
        self.id: str = str(uuid.uuid4())
        self.device_id = device_id
        self.tenant_id = tenant_id
        self.hostname = hostname
        self.platform_name = platform_name
        self.platform_version = platform_version
        self.sensor_version = sensor_version
        self.registered_at = registered_at
        self.last_seen_at = last_seen_at or datetime.now(timezone.utc).isoformat()
        self.status = status
        self.registered_by = registered_by

    def touch(self) -> None:
        """Update last_seen_at to now."""
        self.last_seen_at = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "device_id": self.device_id,
            "tenant_id": self.tenant_id,
            "hostname": self.hostname,
            "platform_name": self.platform_name,
            "platform_version": self.platform_version,
            "sensor_version": self.sensor_version,
            "registered_at": self.registered_at,
            "last_seen_at": self.last_seen_at,
            "status": self.status,
            "registered_by": self.registered_by,
        }


class FIMEventRecord:
    """Represents a stored FIM security event from an endpoint."""

    def __init__(
        self,
        event_id: str,
        schema_version: str,
        event_type: str,
        severity: str,
        timestamp: str,
        device_id: str,
        hostname: str,
        tenant_id: str = "default-tenant",
        path: Optional[str] = None,
        old_path: Optional[str] = None,
        sha256_before: Optional[str] = None,
        sha256_after: Optional[str] = None,
        sha256_baseline: Optional[str] = None,
        file_size_bytes: Optional[int] = None,
        file_mtime: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        received_at: Optional[str] = None,
    ):
        self.event_id = event_id
        self.schema_version = schema_version
        self.event_type = event_type
        self.severity = severity
        self.timestamp = timestamp
        self.device_id = device_id
        self.hostname = hostname
        self.tenant_id = tenant_id
        self.path = path
        self.old_path = old_path
        self.sha256_before = sha256_before
        self.sha256_after = sha256_after
        self.sha256_baseline = sha256_baseline
        self.file_size_bytes = file_size_bytes
        self.file_mtime = file_mtime
        self.details = details or {}
        self.received_at = received_at or datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "schema_version": self.schema_version,
            "event_type": self.event_type,
            "severity": self.severity,
            "timestamp": self.timestamp,
            "device_id": self.device_id,
            "hostname": self.hostname,
            "tenant_id": self.tenant_id,
            "path": self.path,
            "old_path": self.old_path,
            "sha256_before": self.sha256_before,
            "sha256_after": self.sha256_after,
            "sha256_baseline": self.sha256_baseline,
            "file_size_bytes": self.file_size_bytes,
            "file_mtime": self.file_mtime,
            "details": self.details,
            "received_at": self.received_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any], tenant_id: str = "default-tenant") -> "FIMEventRecord":
        return cls(
            event_id=data.get("event_id", str(uuid.uuid4())),
            schema_version=data.get("schema_version", "1.0"),
            event_type=data["event_type"],
            severity=data.get("severity", "INFO"),
            timestamp=data["timestamp"],
            device_id=data["device_id"],
            hostname=data["hostname"],
            tenant_id=data.get("tenant_id", tenant_id),
            path=data.get("path"),
            old_path=data.get("old_path"),
            sha256_before=data.get("sha256_before"),
            sha256_after=data.get("sha256_after"),
            sha256_baseline=data.get("sha256_baseline"),
            file_size_bytes=data.get("file_size_bytes"),
            file_mtime=data.get("file_mtime"),
            details=data.get("details", {}),
        )
