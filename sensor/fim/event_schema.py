"""AEGIS ONE Phase 5 — FIM Security Event Schema.

Defines structured, versioned security events emitted by the FIM subsystem.
Events are immutable value objects with ISO-8601 timestamps and device identity.
"""

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Optional


class FIMEventType(str, Enum):
    """Enumeration of all FIM event types."""

    FILE_CREATED = "FILE_CREATED"
    FILE_MODIFIED = "FILE_MODIFIED"
    FILE_DELETED = "FILE_DELETED"
    FILE_RENAMED = "FILE_RENAMED"
    INTEGRITY_VIOLATION = "INTEGRITY_VIOLATION"
    BASELINE_ESTABLISHED = "BASELINE_ESTABLISHED"
    BASELINE_TAMPERED = "BASELINE_TAMPERED"
    SENSOR_STARTED = "SENSOR_STARTED"
    SENSOR_STOPPED = "SENSOR_STOPPED"
    SENSOR_HEALTH = "SENSOR_HEALTH"
    ENDPOINT_REGISTERED = "ENDPOINT_REGISTERED"
    PERMISSION_DENIED = "PERMISSION_DENIED"
    SYMLINK_DETECTED = "SYMLINK_DETECTED"


class FIMEventSeverity(str, Enum):
    """Severity levels aligned with SIEM conventions."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


# Severity mapping for event types
_EVENT_SEVERITY_MAP: Dict[FIMEventType, FIMEventSeverity] = {
    FIMEventType.FILE_CREATED: FIMEventSeverity.LOW,
    FIMEventType.FILE_MODIFIED: FIMEventSeverity.MEDIUM,
    FIMEventType.FILE_DELETED: FIMEventSeverity.MEDIUM,
    FIMEventType.FILE_RENAMED: FIMEventSeverity.LOW,
    FIMEventType.INTEGRITY_VIOLATION: FIMEventSeverity.HIGH,
    FIMEventType.BASELINE_ESTABLISHED: FIMEventSeverity.INFO,
    FIMEventType.BASELINE_TAMPERED: FIMEventSeverity.CRITICAL,
    FIMEventType.SENSOR_STARTED: FIMEventSeverity.INFO,
    FIMEventType.SENSOR_STOPPED: FIMEventSeverity.INFO,
    FIMEventType.SENSOR_HEALTH: FIMEventSeverity.INFO,
    FIMEventType.ENDPOINT_REGISTERED: FIMEventSeverity.INFO,
    FIMEventType.PERMISSION_DENIED: FIMEventSeverity.MEDIUM,
    FIMEventType.SYMLINK_DETECTED: FIMEventSeverity.LOW,
}


class FIMEvent:
    """Immutable structured security event from the FIM subsystem.

    Schema version: 1.0
    All timestamps are UTC ISO-8601.
    """

    SCHEMA_VERSION = "1.0"

    def __init__(
        self,
        event_type: FIMEventType,
        device_id: str,
        hostname: str,
        path: Optional[str] = None,
        old_path: Optional[str] = None,
        sha256_before: Optional[str] = None,
        sha256_after: Optional[str] = None,
        sha256_baseline: Optional[str] = None,
        file_size_bytes: Optional[int] = None,
        file_mtime: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        severity: Optional[FIMEventSeverity] = None,
    ):
        self.event_id: str = str(uuid.uuid4())
        self.schema_version: str = self.SCHEMA_VERSION
        self.event_type: FIMEventType = event_type
        self.severity: FIMEventSeverity = severity or _EVENT_SEVERITY_MAP.get(
            event_type, FIMEventSeverity.INFO
        )
        self.timestamp: str = datetime.now(timezone.utc).isoformat()
        self.device_id: str = device_id
        self.hostname: str = hostname
        self.path: Optional[str] = path
        self.old_path: Optional[str] = old_path
        self.sha256_before: Optional[str] = sha256_before
        self.sha256_after: Optional[str] = sha256_after
        self.sha256_baseline: Optional[str] = sha256_baseline
        self.file_size_bytes: Optional[int] = file_size_bytes
        self.file_mtime: Optional[str] = file_mtime
        self.details: Dict[str, Any] = details or {}

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the event to a dictionary for transport and storage."""
        return {
            "event_id": self.event_id,
            "schema_version": self.schema_version,
            "event_type": self.event_type.value,
            "severity": self.severity.value,
            "timestamp": self.timestamp,
            "device_id": self.device_id,
            "hostname": self.hostname,
            "path": self.path,
            "old_path": self.old_path,
            "sha256_before": self.sha256_before,
            "sha256_after": self.sha256_after,
            "sha256_baseline": self.sha256_baseline,
            "file_size_bytes": self.file_size_bytes,
            "file_mtime": self.file_mtime,
            "details": self.details,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "FIMEvent":
        """Deserialize a FIMEvent from a dictionary."""
        event = cls(
            event_type=FIMEventType(data["event_type"]),
            device_id=data["device_id"],
            hostname=data["hostname"],
            path=data.get("path"),
            old_path=data.get("old_path"),
            sha256_before=data.get("sha256_before"),
            sha256_after=data.get("sha256_after"),
            sha256_baseline=data.get("sha256_baseline"),
            file_size_bytes=data.get("file_size_bytes"),
            file_mtime=data.get("file_mtime"),
            details=data.get("details", {}),
            severity=FIMEventSeverity(data["severity"]) if "severity" in data else None,
        )
        # Restore original IDs if deserializing from storage
        event.event_id = data.get("event_id", event.event_id)
        event.timestamp = data.get("timestamp", event.timestamp)
        return event

    def __repr__(self) -> str:
        return (
            f"FIMEvent(type={self.event_type.value}, "
            f"path={self.path!r}, "
            f"severity={self.severity.value}, "
            f"id={self.event_id})"
        )
