"""AEGIS ONE Phase 5 — File Integrity Monitor (Watchdog Engine).

Monitors configured directories for file system events using the watchdog
library. Events are deduplicated, rate-limited, and placed on a bounded
queue for downstream processing.

Security controls:
- Monitored paths are pre-validated by SensorConfig.
- Symlinks and reparse points are detected and flagged, not silently followed.
- Event queue is bounded (backpressure prevents memory exhaustion).
- Duplicate events within the debounce window are discarded.
- File contents are never collected.

Performance controls:
- Debounce timer suppresses rapid-fire duplicate events.
- Bounded queue with configurable depth.
- Background thread for watchdog; non-blocking queue puts.
"""

import logging
import os
import queue
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from sensor.fim.baseline import BaselineManager, compute_sha256
from sensor.fim.event_schema import FIMEvent, FIMEventSeverity, FIMEventType

logger = logging.getLogger("aegis.sensor.fim.monitor")


class _FIMEventHandler:
    """Internal handler that receives raw FS notifications and queues FIM events."""

    def __init__(
        self,
        device_id: str,
        hostname: str,
        event_queue: queue.Queue,
        baseline_manager: Optional[BaselineManager],
        baselines: Dict[str, dict],  # watch_path_str -> {normalized_path: BaselineEntry}
        debounce_ms: int = 500,
        max_queue_depth: int = 10_000,
    ):
        self._device_id = device_id
        self._hostname = hostname
        self._queue = event_queue
        self._baseline_manager = baseline_manager
        self._baselines = baselines
        self._debounce_ms = debounce_ms / 1000.0  # convert to seconds
        self._max_queue_depth = max_queue_depth
        self._last_seen: Dict[str, float] = {}  # path -> timestamp of last emitted event
        self._lock = threading.Lock()

    def _is_duplicate(self, path: str, event_type: FIMEventType) -> bool:
        """Return True if this event was recently emitted (within debounce window)."""
        key = f"{event_type.value}:{path}"
        now = time.monotonic()
        with self._lock:
            last = self._last_seen.get(key, 0.0)
            if now - last < self._debounce_ms:
                return True
            self._last_seen[key] = now
        return False

    def _get_file_metadata(self, path: Path):
        """Return (size_bytes, mtime_str, sha256) safely."""
        try:
            st = path.lstat()
            size = st.st_size
            mtime = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat()
        except OSError:
            size, mtime = 0, datetime.now(timezone.utc).isoformat()
        sha256 = compute_sha256(path) if path.is_file() and not path.is_symlink() else None
        return size, mtime, sha256

    def _find_watch_path_for(self, file_path: str) -> Optional[str]:
        """Find which watch_path covers this file."""
        for wp in self._baselines:
            try:
                Path(file_path).relative_to(Path(wp))
                return wp
            except ValueError:
                continue
        return None

    def _enqueue(self, event: FIMEvent) -> None:
        """Place event on bounded queue; drop if full (backpressure)."""
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            logger.warning(
                "FIM event queue full — dropping event to prevent memory exhaustion",
                extra={"event_type": event.event_type.value, "path": event.path},
            )

    def on_created(self, path: str) -> None:
        if self._is_duplicate(path, FIMEventType.FILE_CREATED):
            return
        p = Path(path)
        is_symlink = p.is_symlink()
        size, mtime, sha256 = self._get_file_metadata(p)
        event_type = FIMEventType.SYMLINK_DETECTED if is_symlink else FIMEventType.FILE_CREATED
        event = FIMEvent(
            event_type=event_type,
            device_id=self._device_id,
            hostname=self._hostname,
            path=path,
            sha256_after=sha256,
            file_size_bytes=size,
            file_mtime=mtime,
            details={"is_symlink": is_symlink},
        )
        self._enqueue(event)

        # Check baseline for new file
        wp_str = self._find_watch_path_for(path)
        if wp_str and self._baseline_manager and not is_symlink:
            baseline = self._baselines.get(wp_str, {})
            normalized = str(p.resolve())
            if normalized not in baseline:
                # New file not in baseline — flag as potential integrity violation
                violation = FIMEvent(
                    event_type=FIMEventType.INTEGRITY_VIOLATION,
                    device_id=self._device_id,
                    hostname=self._hostname,
                    path=path,
                    sha256_after=sha256,
                    sha256_baseline=None,
                    details={"reason": "file_not_in_baseline"},
                )
                self._enqueue(violation)

    def on_modified(self, path: str) -> None:
        if self._is_duplicate(path, FIMEventType.FILE_MODIFIED):
            return
        p = Path(path)
        if not p.is_file():
            return
        is_symlink = p.is_symlink()
        size, mtime, sha256_after = self._get_file_metadata(p)

        # Compare against baseline
        wp_str = self._find_watch_path_for(path)
        sha256_baseline: Optional[str] = None
        integrity_violated = False

        if wp_str and self._baseline_manager:
            baseline = self._baselines.get(wp_str, {})
            normalized = str(p.resolve())
            entry = baseline.get(normalized)
            if entry:
                sha256_baseline = entry.sha256
                if sha256_after and sha256_after != sha256_baseline:
                    integrity_violated = True

        event = FIMEvent(
            event_type=FIMEventType.FILE_MODIFIED,
            device_id=self._device_id,
            hostname=self._hostname,
            path=path,
            sha256_after=sha256_after,
            sha256_baseline=sha256_baseline,
            file_size_bytes=size,
            file_mtime=mtime,
            details={"is_symlink": is_symlink},
        )
        self._enqueue(event)

        if integrity_violated:
            violation = FIMEvent(
                event_type=FIMEventType.INTEGRITY_VIOLATION,
                device_id=self._device_id,
                hostname=self._hostname,
                path=path,
                sha256_after=sha256_after,
                sha256_baseline=sha256_baseline,
                file_size_bytes=size,
                file_mtime=mtime,
                severity=FIMEventSeverity.HIGH,
                details={"reason": "hash_mismatch"},
            )
            self._enqueue(violation)

    def on_deleted(self, path: str) -> None:
        if self._is_duplicate(path, FIMEventType.FILE_DELETED):
            return
        event = FIMEvent(
            event_type=FIMEventType.FILE_DELETED,
            device_id=self._device_id,
            hostname=self._hostname,
            path=path,
        )
        self._enqueue(event)

        # File was in baseline — flag as integrity violation
        wp_str = self._find_watch_path_for(path)
        if wp_str:
            baseline = self._baselines.get(wp_str, {})
            normalized = str(Path(path).resolve()) if Path(path).exists() else path
            # Try exact match or any key ending with the path
            in_baseline = normalized in baseline or any(
                k == path or k.endswith(os.sep + Path(path).name) for k in baseline
            )
            if in_baseline:
                violation = FIMEvent(
                    event_type=FIMEventType.INTEGRITY_VIOLATION,
                    device_id=self._device_id,
                    hostname=self._hostname,
                    path=path,
                    details={"reason": "baseline_file_deleted"},
                    severity=FIMEventSeverity.HIGH,
                )
                self._enqueue(violation)

    def on_renamed(self, src_path: str, dest_path: str) -> None:
        key = f"{src_path}->{dest_path}"
        if self._is_duplicate(key, FIMEventType.FILE_RENAMED):
            return
        event = FIMEvent(
            event_type=FIMEventType.FILE_RENAMED,
            device_id=self._device_id,
            hostname=self._hostname,
            path=dest_path,
            old_path=src_path,
        )
        self._enqueue(event)


class FIMMonitor:
    """High-level File Integrity Monitor coordinating watchdog and baseline verification.

    Usage:
        monitor = FIMMonitor(config, identity, baseline_manager)
        monitor.start()
        # ... sensor runs ...
        monitor.stop()

    Thread safety:
        start() and stop() are safe to call from any thread.
        Events are delivered via the event_queue.
    """

    def __init__(
        self,
        device_id: str,
        hostname: str,
        watch_paths: List[Path],
        event_queue: queue.Queue,
        baseline_manager: Optional[BaselineManager] = None,
        debounce_ms: int = 500,
        max_queue_depth: int = 10_000,
    ):
        self._device_id = device_id
        self._hostname = hostname
        self._watch_paths = watch_paths
        self._event_queue = event_queue
        self._baseline_manager = baseline_manager
        self._debounce_ms = debounce_ms
        self._max_queue_depth = max_queue_depth
        self._baselines: Dict[str, dict] = {}
        self._running = threading.Event()
        self._observer_thread: Optional[threading.Thread] = None
        self._poll_interval = 1.0  # seconds

    def _load_baselines(self) -> None:
        """Load all configured baselines; flag tampered baselines as events."""
        if not self._baseline_manager:
            return
        for wp in self._watch_paths:
            entries, tampered = self._baseline_manager.load_baseline(wp)
            if tampered:
                event = FIMEvent(
                    event_type=FIMEventType.BASELINE_TAMPERED,
                    device_id=self._device_id,
                    hostname=self._hostname,
                    path=str(wp),
                    severity=FIMEventSeverity.CRITICAL,
                    details={"reason": "hmac_mismatch"},
                )
                self._event_queue.put_nowait(event)
                logger.critical(f"BASELINE TAMPERED for watch path: {wp}")
            elif entries is not None:
                self._baselines[str(wp)] = entries
            # If entries is None and not tampered: no baseline yet — normal

    def _make_handler(self) -> _FIMEventHandler:
        return _FIMEventHandler(
            device_id=self._device_id,
            hostname=self._hostname,
            event_queue=self._event_queue,
            baseline_manager=self._baseline_manager,
            baselines=self._baselines,
            debounce_ms=self._debounce_ms,
            max_queue_depth=self._max_queue_depth,
        )

    def start(self) -> None:
        """Start the FIM monitoring loop using polling (watchdog-compatible)."""
        if self._running.is_set():
            logger.warning("FIMMonitor.start() called while already running")
            return

        self._load_baselines()
        self._running.set()

        try:
            from watchdog.events import FileSystemEventHandler
            from watchdog.observers import Observer

            class _WatchdogBridge(FileSystemEventHandler):
                """Bridge watchdog events to our internal handler."""

                def __init__(self, handler: _FIMEventHandler):
                    super().__init__()
                    self._h = handler

                def on_created(self, event):
                    if not event.is_directory:
                        self._h.on_created(event.src_path)

                def on_modified(self, event):
                    if not event.is_directory:
                        self._h.on_modified(event.src_path)

                def on_deleted(self, event):
                    if not event.is_directory:
                        self._h.on_deleted(event.src_path)

                def on_moved(self, event):
                    if not event.is_directory:
                        self._h.on_renamed(event.src_path, event.dest_path)

            self._observer = Observer()
            handler = self._make_handler()
            bridge = _WatchdogBridge(handler)

            for wp in self._watch_paths:
                if wp.exists():
                    self._observer.schedule(bridge, str(wp), recursive=True)
                    logger.info(f"FIM watching: {wp}")
                else:
                    logger.warning(f"Watch path does not exist, skipping: {wp}")

            self._observer.start()
            logger.info("FIMMonitor started (watchdog observer)")

        except ImportError:
            # Watchdog not available — fall back to polling
            logger.warning("watchdog library not available; using polling fallback")
            self._start_polling_fallback()

    def _start_polling_fallback(self) -> None:
        """Simple polling-based file system monitor fallback."""
        handler = self._make_handler()
        last_state: Dict[str, Dict[str, float]] = {}

        def poll_loop():
            nonlocal last_state
            while self._running.is_set():
                for wp in self._watch_paths:
                    current: Dict[str, float] = {}
                    if wp.exists():
                        try:
                            for root, _, files in os.walk(str(wp), followlinks=False):
                                for fname in files:
                                    fpath = os.path.join(root, fname)
                                    try:
                                        st = os.lstat(fpath)
                                        current[fpath] = st.st_mtime
                                    except OSError:
                                        pass
                        except PermissionError:
                            pass

                    prev = last_state.get(str(wp), {})
                    # Detect created
                    for fpath in current:
                        if fpath not in prev:
                            handler.on_created(fpath)
                        elif current[fpath] != prev[fpath]:
                            handler.on_modified(fpath)
                    # Detect deleted
                    for fpath in prev:
                        if fpath not in current:
                            handler.on_deleted(fpath)

                    last_state[str(wp)] = current

                time.sleep(self._poll_interval)

        self._observer_thread = threading.Thread(target=poll_loop, name="aegis-fim-poller", daemon=True)
        self._observer_thread.start()
        logger.info("FIMMonitor started (polling fallback)")

    def stop(self) -> None:
        """Gracefully stop the FIM monitor."""
        self._running.clear()
        if hasattr(self, "_observer") and self._observer:
            try:
                self._observer.stop()
                self._observer.join(timeout=5)
            except Exception as exc:
                logger.debug(f"Observer stop cleanup warning: {exc}")
        if self._observer_thread and self._observer_thread.is_alive():
            self._observer_thread.join(timeout=5)
        logger.info("FIMMonitor stopped")

    @property
    def is_running(self) -> bool:
        return self._running.is_set()

    def establish_baseline(self, watch_path: Path) -> int:
        """Build and persist a fresh baseline for a single watch path.

        Returns count of files baselined.
        Emits BASELINE_ESTABLISHED event.
        """
        if not self._baseline_manager:
            raise RuntimeError("No BaselineManager configured")

        entries = self._baseline_manager.build_baseline(watch_path)
        self._baseline_manager.save_baseline(watch_path, entries)
        self._baselines[str(watch_path)] = entries

        event = FIMEvent(
            event_type=FIMEventType.BASELINE_ESTABLISHED,
            device_id=self._device_id,
            hostname=self._hostname,
            path=str(watch_path),
            details={"file_count": len(entries)},
        )
        try:
            self._event_queue.put_nowait(event)
        except queue.Full:
            pass

        logger.info(f"Baseline established for {watch_path}: {len(entries)} files")
        return len(entries)
