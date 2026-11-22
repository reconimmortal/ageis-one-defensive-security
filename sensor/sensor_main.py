"""AEGIS ONE Phase 5 — Sensor Main Entry Point.

Coordinates sensor lifecycle:
1. Load configuration
2. Establish device identity
3. Register with central platform
4. Load/verify FIM baselines
5. Start FIM monitor
6. Start health reporter
7. Process event queue -> push to backend
8. Graceful shutdown on signal

Security:
- Runs without administrator privileges by default.
- Credentials are never logged.
- Sensor token loaded from environment only.
"""

import logging
import os
import queue
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Optional

from sensor.core.identity import DeviceIdentityManager
from sensor.core.sensor_config import SensorConfig
from sensor.core.health import SensorHealthReporter
from sensor.comms.client import SensorCommsClient
from sensor.fim.baseline import BaselineManager
from sensor.fim.monitor import FIMMonitor
from sensor.fim.event_schema import FIMEvent, FIMEventType, FIMEventSeverity

logger = logging.getLogger("aegis.sensor.main")


class AegisSensor:
    """Top-level sensor orchestrator.

    Coordinates all sensor subsystems with lifecycle management and
    graceful shutdown on SIGTERM/SIGINT.

    Does NOT require administrator/SYSTEM privileges for basic operation.
    """

    # Batch size for event uploads
    EVENT_BATCH_SIZE = 50
    # Event dispatcher interval in seconds
    DISPATCH_INTERVAL = 5.0

    def __init__(
        self,
        config: Optional[SensorConfig] = None,
        identity_dir: Optional[Path] = None,
    ):
        self._config = config or SensorConfig.from_env()
        self._identity_dir = identity_dir

        # Build identity
        self._identity_mgr = DeviceIdentityManager(identity_dir=identity_dir)
        self._identity = self._identity_mgr.load_or_create()

        # Bounded event queue
        self._event_queue: queue.Queue = queue.Queue(
            maxsize=self._config.max_queue_depth
        )

        # Comms client
        self._comms = SensorCommsClient(
            backend_url=self._config.backend_url,
            api_prefix=self._config.api_prefix,
            sensor_token=self._config.sensor_token,
        )

        # Baseline manager
        baseline_dir = self._config.baseline_dir or (
            Path(os.path.expanduser("~")) / ".aegis_sensor" / "baselines"
        )
        signing_secret = os.environ.get(
            "AEGIS_SENSOR_BASELINE_SECRET",
            "default-dev-baseline-signing-secret-change-in-prod",
        )
        self._baseline_mgr = BaselineManager(
            baseline_dir=baseline_dir,
            signing_secret=signing_secret,
        )

        # FIM monitor
        self._fim = FIMMonitor(
            device_id=self._identity.device_id,
            hostname=self._identity.hostname,
            watch_paths=self._config.watch_paths,
            event_queue=self._event_queue,
            baseline_manager=self._baseline_mgr,
            debounce_ms=self._config.event_debounce_ms,
            max_queue_depth=self._config.max_queue_depth,
        )

        # Health reporter
        self._health = SensorHealthReporter(
            device_id=self._identity.device_id,
            hostname=self._identity.hostname,
            event_queue=self._event_queue,
            interval_seconds=self._config.health_interval_seconds,
            queue_max=self._config.max_queue_depth,
        )

        self._shutdown_event = threading.Event()
        self._dispatcher_thread: Optional[threading.Thread] = None

    def _emit_lifecycle_event(self, event_type: FIMEventType, details: dict = None) -> None:
        event = FIMEvent(
            event_type=event_type,
            device_id=self._identity.device_id,
            hostname=self._identity.hostname,
            details=details or {},
        )
        try:
            self._event_queue.put_nowait(event)
        except queue.Full:
            pass

    def _register_with_backend(self) -> bool:
        """Attempt to register this endpoint. Non-fatal if backend unavailable."""
        success, msg = self._comms.register_endpoint(self._identity.to_dict())
        if success:
            logger.info(f"Endpoint registration: {msg}")
        else:
            logger.warning(f"Endpoint registration failed (non-fatal): {msg}")
        return success

    def _dispatch_loop(self) -> None:
        """Background thread: drain event queue and push batches to backend."""
        while not self._shutdown_event.is_set():
            batch = []
            # Drain up to EVENT_BATCH_SIZE events
            deadline = time.monotonic() + self.DISPATCH_INTERVAL
            while time.monotonic() < deadline and len(batch) < self.EVENT_BATCH_SIZE:
                try:
                    event: FIMEvent = self._event_queue.get(timeout=0.1)
                    batch.append(event.to_dict())
                except queue.Empty:
                    break

            if batch:
                success, msg = self._comms.push_events(batch)
                if not success:
                    logger.warning(f"Event push failed: {msg}")
                else:
                    logger.debug(f"Pushed {len(batch)} events to backend")

        # Final drain on shutdown
        remaining = []
        while True:
            try:
                event: FIMEvent = self._event_queue.get_nowait()
                remaining.append(event.to_dict())
            except queue.Empty:
                break
        if remaining:
            self._comms.push_events(remaining)

    def start(self) -> None:
        """Start all sensor subsystems."""
        logger.info(
            f"AEGIS ONE Sensor starting — device_id={self._identity.device_id}"
        )

        # 1. Register with backend
        self._register_with_backend()

        # 2. Emit startup event
        self._emit_lifecycle_event(
            FIMEventType.SENSOR_STARTED,
            details={
                "sensor_version": self._identity.sensor_version,
                "platform": self._identity.platform_name,
                "watch_paths": [str(p) for p in self._config.watch_paths],
            },
        )

        # 3. Start FIM monitor
        self._fim.start()
        self._health.set_fim_status("running")

        # 4. Start health reporter
        self._health.start()

        # 5. Start dispatch loop
        self._dispatcher_thread = threading.Thread(
            target=self._dispatch_loop,
            name="aegis-sensor-dispatcher",
            daemon=True,
        )
        self._dispatcher_thread.start()

        logger.info("AEGIS ONE Sensor fully started")

    def stop(self) -> None:
        """Gracefully stop all sensor subsystems."""
        logger.info("AEGIS ONE Sensor shutting down...")

        self._emit_lifecycle_event(FIMEventType.SENSOR_STOPPED)
        self._health.set_fim_status("stopped")

        self._fim.stop()
        self._health.stop()
        self._shutdown_event.set()

        if self._dispatcher_thread and self._dispatcher_thread.is_alive():
            self._dispatcher_thread.join(timeout=15)

        logger.info("AEGIS ONE Sensor stopped cleanly")

    def establish_baseline(self, watch_path: Optional[Path] = None) -> None:
        """Establish or refresh baselines. Establishes all configured paths if none specified."""
        targets = [watch_path] if watch_path else self._config.watch_paths
        for wp in targets:
            count = self._fim.establish_baseline(wp)
            logger.info(f"Baseline established for {wp}: {count} files")

    @property
    def device_id(self) -> str:
        return self._identity.device_id

    @property
    def event_queue(self) -> queue.Queue:
        return self._event_queue

    @property
    def fim_monitor(self) -> FIMMonitor:
        return self._fim

    @property
    def baseline_manager(self) -> BaselineManager:
        return self._baseline_mgr


def run_sensor():
    """Entry point for running the sensor as a standalone process."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    sensor = AegisSensor()

    def _shutdown_handler(signum, frame):
        sensor.stop()
        sys.exit(0)

    signal.signal(signal.SIGTERM, _shutdown_handler)
    signal.signal(signal.SIGINT, _shutdown_handler)

    sensor.start()

    # Block main thread
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        sensor.stop()


if __name__ == "__main__":
    run_sensor()
