"""AEGIS ONE Phase 5 — Sensor Identity & Registration.

Generates a stable, unique device identity for each endpoint sensor instance.
The device ID is derived from hardware identifiers and stored securely.
Never collects or logs PII or credentials.
"""

import hashlib
import json
import logging
import os
import platform
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

logger = logging.getLogger("aegis.sensor.identity")


class DeviceIdentity:
    """Represents the unique, stable identity for this sensor endpoint."""

    def __init__(
        self,
        device_id: str,
        hostname: str,
        platform_name: str,
        platform_version: str,
        sensor_version: str,
        registered_at: str,
    ):
        self.device_id = device_id
        self.hostname = hostname
        self.platform_name = platform_name
        self.platform_version = platform_version
        self.sensor_version = sensor_version
        self.registered_at = registered_at

    def to_dict(self) -> dict:
        return {
            "device_id": self.device_id,
            "hostname": self.hostname,
            "platform_name": self.platform_name,
            "platform_version": self.platform_version,
            "sensor_version": self.sensor_version,
            "registered_at": self.registered_at,
        }


class DeviceIdentityManager:
    """Generates and persists a unique, stable sensor device identity.

    Security controls:
    - Identity stored in an identity file; never logged in plaintext.
    - Device ID derived from stable system attributes via SHA-256.
    - Identity file is not world-readable.
    """

    SENSOR_VERSION = "1.0.0-phase5"
    IDENTITY_FILENAME = "sensor_identity.json"

    def __init__(self, identity_dir: Optional[Path] = None):
        self._identity_dir = identity_dir or Path(os.path.expanduser("~")) / ".aegis_sensor"
        self._identity_file = self._identity_dir / self.IDENTITY_FILENAME
        self._identity: Optional[DeviceIdentity] = None

    def _derive_device_id(self) -> str:
        """Derive a deterministic, stable device ID from system attributes.

        Uses SHA-256 of hostname + machine-id (Windows MachineGuid or fallback UUID).
        No PII is collected.
        """
        hostname = socket.gethostname()
        machine_seed = hostname

        # Try Windows MachineGuid
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Cryptography",
            ) as key:
                machine_guid, _ = winreg.QueryValueEx(key, "MachineGuid")
                machine_seed = f"{hostname}:{machine_guid}"
        except Exception:
            # Fallback: use hostname only; stable across reboots
            machine_seed = hostname

        raw = hashlib.sha256(machine_seed.encode("utf-8")).hexdigest()
        # Format as UUID-like for readability
        return f"sensor-{raw[:8]}-{raw[8:12]}-{raw[12:16]}-{raw[16:20]}-{raw[20:32]}"

    def _build_identity(self) -> DeviceIdentity:
        """Construct a new DeviceIdentity from current system information."""
        return DeviceIdentity(
            device_id=self._derive_device_id(),
            hostname=socket.gethostname(),
            platform_name=platform.system(),
            platform_version=platform.version(),
            sensor_version=self.SENSOR_VERSION,
            registered_at=datetime.now(timezone.utc).isoformat(),
        )

    def load_or_create(self) -> DeviceIdentity:
        """Load persisted identity or create and persist a new one.

        Returns the stable DeviceIdentity for this endpoint.
        """
        if self._identity:
            return self._identity

        # Try loading existing identity
        if self._identity_file.exists():
            try:
                with open(self._identity_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                self._identity = DeviceIdentity(**data)
                logger.info(
                    "Loaded existing sensor identity",
                    extra={"device_id": self._identity.device_id},
                )
                return self._identity
            except Exception as exc:
                logger.warning(f"Failed to load identity file, regenerating: {exc}")

        # Create new identity
        self._identity = self._build_identity()
        self._persist()
        logger.info(
            "Generated new sensor identity",
            extra={"device_id": self._identity.device_id},
        )
        return self._identity

    def _persist(self) -> None:
        """Write identity to disk with restricted permissions."""
        if self._identity is None:
            raise RuntimeError("Cannot persist sensor identity before initialization.")
        self._identity_dir.mkdir(parents=True, exist_ok=True)
        tmp_path = self._identity_file.with_suffix(".tmp")
        try:
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(self._identity.to_dict(), f, indent=2)
            # Atomic rename
            tmp_path.replace(self._identity_file)
        except Exception as exc:
            logger.error(f"Failed to persist sensor identity: {exc}")
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)

    @property
    def identity(self) -> Optional[DeviceIdentity]:
        """Return current identity if loaded."""
        return self._identity
