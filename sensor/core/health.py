"""AEGIS ONE Phase 5 — Sensor Health Reporter.

Collects and emits periodic sensor health metrics.
Never exposes credentials, tokens, or sensitive paths in health payloads.
"""

import logging
import os
import platform
import queue
import socket
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from sensor.fim.event_schema import FIMEvent, FIMEventSeverity, FIMEventType

logger = logging.getLogger("aegis.sensor.health")


class SensorHealthReporter:
    """Emits periodic sensor health events to the event queue.

    Collects:
    - Queue depth (current backlog)
    - Queue capacity
    - Platform info (non-sensitive)
    - Uptime seconds
    - FIM status
    """

    def __init__(
        self,
        device_id: str,
        hostname: str,
        event_queue: queue.Queue,
        interval_seconds: int = 60,
        queue_max: int = 10_000,
    ):
        self._device_id = device_id
        self._hostname = hostname
        self._queue = event_queue
        self._interval = interval_seconds
        self._queue_max = queue_max
        self._start_time = time.monotonic()
        self._running = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._fim_status: str = "stopped"

    def set_fim_status(self, status: str) -> None:
        self._fim_status = status

    def _collect_metrics(self) -> Dict[str, Any]:
        """Collect non-sensitive health metrics."""
        queue_depth = self._queue.qsize()
        uptime = int(time.monotonic() - self._start_time)
        return {
            "uptime_seconds": uptime,
            "queue_depth": queue_depth,
            "queue_capacity": self._queue_max,
            "queue_utilization_pct": round(100 * queue_depth / max(self._queue_max, 1), 2),
            "fim_status": self._fim_status,
            "platform": platform.system(),
            "python_version": platform.python_version(),
        }

    def _emit_health_event(self) -> None:
        metrics = self._collect_metrics()
        severity = FIMEventSeverity.INFO
        # Warn if queue is more than 80% full
        if metrics["queue_utilization_pct"] > 80:
            severity = FIMEventSeverity.MEDIUM
            logger.warning(f"Event queue high utilization: {metrics['queue_utilization_pct']}%")

        event = FIMEvent(
            event_type=FIMEventType.SENSOR_HEALTH,
            device_id=self._device_id,
            hostname=self._hostname,
            severity=severity,
            details=metrics,
        )
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            logger.warning("Cannot enqueue health event: queue full")

    def start(self) -> None:
        """Start periodic health reporting in a background thread."""
        if self._running.is_set():
            return
        self._running.set()
        self._thread = threading.Thread(
            target=self._loop,
            name="aegis-sensor-health",
            daemon=True,
        )
        self._thread.start()
        logger.info(f"Health reporter started (interval={self._interval}s)")

    def _loop(self) -> None:
        while self._running.is_set():
            try:
                self._emit_health_event()
            except Exception as exc:
                logger.error(f"Health reporter error: {exc}")
            # Sleep in short intervals to respond quickly to stop()
            for _ in range(self._interval * 10):
                if not self._running.is_set():
                    break
                time.sleep(0.1)

    def stop(self) -> None:
        """Stop health reporting."""
        self._running.clear()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)
        logger.info("Health reporter stopped")

    def collect_once(self) -> Dict[str, Any]:
        """Collect metrics once without threading (for testing/on-demand)."""
        return self._collect_metrics()
