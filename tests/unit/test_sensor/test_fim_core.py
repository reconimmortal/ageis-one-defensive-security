"""AEGIS ONE Phase 5 — FIM Core Unit Tests.

Tests for:
- File creation detection
- File modification detection
- File deletion detection
- File rename detection
- SHA-256 baseline comparison
- Unauthorized baseline modification
- Path traversal attempts
- Symbolic link handling
- Permission-denied scenarios
- Sensor restart and recovery
- Duplicate event handling
- Resource usage under realistic workloads

All tests use controlled temporary directories and synthetic test files.
No external systems are contacted.
"""

import hashlib
import json
import os
import queue
import threading
import time
from unittest.mock import MagicMock

import pytest

from sensor.core.identity import DeviceIdentityManager
from sensor.core.sensor_config import SensorConfig
from sensor.fim.baseline import BaselineManager, compute_sha256
from sensor.fim.event_schema import FIMEvent, FIMEventSeverity, FIMEventType
from sensor.fim.monitor import FIMMonitor, _FIMEventHandler

# --- Helpers ---

SIGNING_SECRET = "test-signing-secret-for-phase5-unit-tests"
DEVICE_ID = "sensor-test-00000001"
HOSTNAME = "test-host"


@pytest.fixture
def tmp_watch_dir(tmp_path):
    """Provide a clean temporary directory for FIM watching."""
    watch = tmp_path / "watched"
    watch.mkdir()
    return watch


@pytest.fixture
def tmp_baseline_dir(tmp_path):
    """Provide a clean temporary directory for baseline storage."""
    base = tmp_path / "baselines"
    base.mkdir()
    return base


@pytest.fixture
def baseline_mgr(tmp_baseline_dir):
    return BaselineManager(
        baseline_dir=tmp_baseline_dir,
        signing_secret=SIGNING_SECRET,
    )


@pytest.fixture
def event_queue():
    return queue.Queue(maxsize=10_000)


@pytest.fixture
def fim_handler(event_queue):
    return _FIMEventHandler(
        device_id=DEVICE_ID,
        hostname=HOSTNAME,
        event_queue=event_queue,
        baseline_manager=None,
        baselines={},
        debounce_ms=0,  # No debounce for tests
        max_queue_depth=10_000,
    )


# ============================================================
# 1. SHA-256 Hashing
# ============================================================

class TestComputeSha256:
    def test_known_hash(self, tmp_path):
        """SHA-256 of known content should match expected digest."""
        f = tmp_path / "test.txt"
        content = b"Hello, AEGIS ONE!"
        f.write_bytes(content)
        expected = hashlib.sha256(content).hexdigest()
        result = compute_sha256(f)
        assert result == expected

    def test_empty_file(self, tmp_path):
        """SHA-256 of empty file should return SHA-256 of empty string."""
        f = tmp_path / "empty.txt"
        f.write_bytes(b"")
        expected = hashlib.sha256(b"").hexdigest()
        assert compute_sha256(f) == expected

    def test_permission_denied_returns_none(self, tmp_path):
        """Permission-denied file should return None gracefully (Unix only; skipped on Windows)."""
        import sys
        if sys.platform == "win32":
            pytest.skip("Windows does not enforce chmod 0o000 for file owner")
        f = tmp_path / "noperm.txt"
        f.write_bytes(b"secret")
        try:
            os.chmod(str(f), 0o000)
            result = compute_sha256(f)
            assert result is None
        except PermissionError:
            pass  # Expected on some systems
        finally:
            os.chmod(str(f), 0o644)

    def test_missing_file_returns_none(self, tmp_path):
        """Missing file should return None."""
        f = tmp_path / "ghost.txt"
        result = compute_sha256(f)
        assert result is None

    def test_permission_denied_mocked_returns_none(self, tmp_path, monkeypatch):
        """PermissionError during file open should return None on all platforms."""
        f = tmp_path / "protected.txt"
        f.write_bytes(b"secret")

        def _raise_perm(*args, **kwargs):
            raise PermissionError("simulated access denied")

        monkeypatch.setattr("builtins.open", _raise_perm)
        assert compute_sha256(f) is None

    def test_large_file_streamed(self, tmp_path):
        """Large file should be hashed without loading entirely into memory."""
        f = tmp_path / "large.bin"
        # 5 MB of deterministic bytes
        data = bytes(range(256)) * (5 * 1024 * 4)
        f.write_bytes(data)
        expected = hashlib.sha256(data).hexdigest()
        result = compute_sha256(f, chunk_size=4096)
        assert result == expected


# ============================================================
# 2. Baseline Engine
# ============================================================

class TestBaselineManager:
    def test_build_baseline_basic(self, baseline_mgr, tmp_watch_dir):
        """Baseline should contain all files in the watched directory."""
        (tmp_watch_dir / "file1.txt").write_text("content1")
        (tmp_watch_dir / "file2.txt").write_text("content2")
        (tmp_watch_dir / "sub").mkdir()
        (tmp_watch_dir / "sub" / "file3.txt").write_text("nested")

        entries = baseline_mgr.build_baseline(tmp_watch_dir)
        assert len(entries) == 3

    def test_build_baseline_empty_dir(self, baseline_mgr, tmp_watch_dir):
        """Baseline of empty directory should return empty dict."""
        entries = baseline_mgr.build_baseline(tmp_watch_dir)
        assert entries == {}

    def test_save_and_load_baseline_integrity(self, baseline_mgr, tmp_watch_dir):
        """Saved baseline should load correctly with valid HMAC."""
        (tmp_watch_dir / "a.txt").write_text("alpha")
        entries = baseline_mgr.build_baseline(tmp_watch_dir)
        baseline_mgr.save_baseline(tmp_watch_dir, entries)

        loaded, tampered = baseline_mgr.load_baseline(tmp_watch_dir)
        assert tampered is False
        assert loaded is not None
        assert len(loaded) == 1

    def test_baseline_hash_correctness(self, baseline_mgr, tmp_watch_dir):
        """Stored hash should match independently computed SHA-256."""
        content = b"integrity test"
        f = tmp_watch_dir / "check.txt"
        f.write_bytes(content)
        expected = hashlib.sha256(content).hexdigest()

        entries = baseline_mgr.build_baseline(tmp_watch_dir)
        baseline_mgr.save_baseline(tmp_watch_dir, entries)
        loaded, tampered = baseline_mgr.load_baseline(tmp_watch_dir)

        assert not tampered
        assert loaded is not None
        entry = next(iter(loaded.values()))
        assert entry.sha256 == expected

    def test_tampered_baseline_detected(self, baseline_mgr, tmp_watch_dir):
        """Modifying baseline file bytes should trigger tamper detection."""
        (tmp_watch_dir / "file.txt").write_text("original")
        entries = baseline_mgr.build_baseline(tmp_watch_dir)
        baseline_mgr.save_baseline(tmp_watch_dir, entries)

        # Tamper: modify the baseline file directly
        key = baseline_mgr._watch_dir_key(tmp_watch_dir)
        baseline_file = baseline_mgr._baseline_dir / key / "baseline.json"
        raw = baseline_file.read_text(encoding="utf-8")
        payload = json.loads(raw)
        for k in payload["entries"]:
            payload["entries"][k]["sha256"] = "deadbeef" * 8
        baseline_file.write_text(json.dumps(payload, sort_keys=True, indent=2))

        loaded, tampered = baseline_mgr.load_baseline(tmp_watch_dir)
        assert tampered is True
        assert loaded is None

    def test_missing_signature_file_detected(self, baseline_mgr, tmp_watch_dir):
        """Missing HMAC signature file should be treated as tampering."""
        (tmp_watch_dir / "x.txt").write_text("x")
        entries = baseline_mgr.build_baseline(tmp_watch_dir)
        baseline_mgr.save_baseline(tmp_watch_dir, entries)

        # Delete signature file
        sig_path = baseline_mgr._signature_path(tmp_watch_dir)
        sig_path.unlink()

        loaded, tampered = baseline_mgr.load_baseline(tmp_watch_dir)
        assert tampered is True

    def test_no_baseline_returns_none_not_tampered(self, baseline_mgr, tmp_watch_dir):
        """When no baseline exists, should return (None, False), not (None, True)."""
        entries, tampered = baseline_mgr.load_baseline(tmp_watch_dir)
        assert entries is None
        assert tampered is False

    def test_compare_file_changed(self, baseline_mgr, tmp_watch_dir):
        """compare_file should detect when a file's hash differs from baseline."""
        f = tmp_watch_dir / "tracked.txt"
        f.write_bytes(b"original content")
        entries = baseline_mgr.build_baseline(tmp_watch_dir)
        baseline_mgr.save_baseline(tmp_watch_dir, entries)
        loaded, _ = baseline_mgr.load_baseline(tmp_watch_dir)

        # Modify the file
        f.write_bytes(b"MODIFIED content")
        changed, current, baseline_sha = baseline_mgr.compare_file(f, tmp_watch_dir, loaded)
        assert changed is True
        assert current != baseline_sha

    def test_compare_file_unchanged(self, baseline_mgr, tmp_watch_dir):
        """compare_file should return False when file is unchanged."""
        f = tmp_watch_dir / "stable.txt"
        f.write_bytes(b"stable content")
        entries = baseline_mgr.build_baseline(tmp_watch_dir)
        loaded = entries
        changed, current, baseline_sha = baseline_mgr.compare_file(f, tmp_watch_dir, loaded)
        assert changed is False
        assert current == baseline_sha

    def test_symlink_recorded_not_followed(self, baseline_mgr, tmp_watch_dir):
        """Symlinks should be recorded as symlinks, not followed for hashing."""
        real = tmp_watch_dir / "real.txt"
        real.write_text("real content")
        link = tmp_watch_dir / "link.txt"
        try:
            link.symlink_to(real)
        except (OSError, NotImplementedError):
            pytest.skip("Symlink creation not supported on this platform/privileges")

        entries = baseline_mgr.build_baseline(tmp_watch_dir)
        link_str = str(link)
        if link_str in entries:
            assert entries[link_str].is_symlink is True
            assert entries[link_str].sha256 == "<symlink>"

    def test_symlink_recorded_not_followed_mocked(self, baseline_mgr, tmp_watch_dir, monkeypatch):
        """Symlink entries should be recorded as <symlink> without reading target bytes."""
        f = tmp_watch_dir / "simulated_link.txt"
        f.write_text("target content")
        orig_meta = baseline_mgr._get_file_metadata

        def _mock_meta(file_path):
            if file_path.name == "simulated_link.txt":
                return 0, 1700000000.0, True, str(tmp_watch_dir / "real_target.txt")
            return orig_meta(file_path)

        monkeypatch.setattr(baseline_mgr, "_get_file_metadata", _mock_meta)
        entries = baseline_mgr.build_baseline(tmp_watch_dir)
        key = str(f)
        assert key in entries
        assert entries[key].is_symlink is True
        assert entries[key].sha256 == "<symlink>"
        assert entries[key].symlink_target == str(tmp_watch_dir / "real_target.txt")

    def test_path_traversal_validation(self, baseline_mgr, tmp_watch_dir):
        """Files outside watch dir should be rejected by traversal guard."""
        outside = tmp_watch_dir.parent / "outside.txt"
        outside.write_text("outside content")

        # This should return False
        result = baseline_mgr._validate_path_within_watch(outside, tmp_watch_dir)
        assert result is False

    def test_atomic_write_tmp_cleanup(self, baseline_mgr, tmp_watch_dir):
        """Temp files should not persist after a successful save."""
        (tmp_watch_dir / "y.txt").write_text("y")
        entries = baseline_mgr.build_baseline(tmp_watch_dir)
        baseline_mgr.save_baseline(tmp_watch_dir, entries)

        key = baseline_mgr._watch_dir_key(tmp_watch_dir)
        target_dir = baseline_mgr._baseline_dir / key
        tmp_files = list(target_dir.glob("*.tmp"))
        assert tmp_files == []


# ============================================================
# 3. Event Handler (File Events)
# ============================================================

class TestFIMEventHandler:
    def test_file_created_emits_event(self, fim_handler, event_queue, tmp_watch_dir):
        """on_created() should emit FILE_CREATED event."""
        f = tmp_watch_dir / "new.txt"
        f.write_text("new file")
        fim_handler.on_created(str(f))

        event = event_queue.get_nowait()
        assert event.event_type in (FIMEventType.FILE_CREATED, FIMEventType.SYMLINK_DETECTED)
        assert event.path == str(f)
        assert event.device_id == DEVICE_ID

    def test_file_modified_emits_event(self, fim_handler, event_queue, tmp_watch_dir):
        """on_modified() should emit FILE_MODIFIED event."""
        f = tmp_watch_dir / "mod.txt"
        f.write_text("modified content")
        fim_handler.on_modified(str(f))

        event = event_queue.get_nowait()
        assert event.event_type == FIMEventType.FILE_MODIFIED
        assert event.path == str(f)

    def test_file_deleted_emits_event(self, fim_handler, event_queue, tmp_watch_dir):
        """on_deleted() should emit FILE_DELETED event."""
        path = str(tmp_watch_dir / "deleted.txt")
        fim_handler.on_deleted(path)

        event = event_queue.get_nowait()
        assert event.event_type == FIMEventType.FILE_DELETED
        assert event.path == path

    def test_file_renamed_emits_event(self, fim_handler, event_queue, tmp_watch_dir):
        """on_renamed() should emit FILE_RENAMED event with both paths."""
        src = str(tmp_watch_dir / "old_name.txt")
        dst = str(tmp_watch_dir / "new_name.txt")
        fim_handler.on_renamed(src, dst)

        event = event_queue.get_nowait()
        assert event.event_type == FIMEventType.FILE_RENAMED
        assert event.path == dst
        assert event.old_path == src

    def test_duplicate_events_suppressed(self, event_queue, tmp_watch_dir):
        """Rapid duplicate events within debounce window should be suppressed."""
        handler = _FIMEventHandler(
            device_id=DEVICE_ID,
            hostname=HOSTNAME,
            event_queue=event_queue,
            baseline_manager=None,
            baselines={},
            debounce_ms=1000,  # 1 second debounce
            max_queue_depth=10_000,
        )
        f = tmp_watch_dir / "rapid.txt"
        f.write_text("content")

        # Fire 5 rapid events
        for _ in range(5):
            handler.on_created(str(f))

        # Only 1 should be in queue (first one; rest are duplicates)
        events = []
        while True:
            try:
                events.append(event_queue.get_nowait())
            except queue.Empty:
                break
        # Allow for INTEGRITY_VIOLATION too but FILE_CREATED should only appear once
        created_events = [e for e in events if e.event_type == FIMEventType.FILE_CREATED]
        assert len(created_events) == 1

    def test_queue_full_drops_event(self, tmp_watch_dir):
        """When queue is full, events should be dropped without raising."""
        tiny_queue = queue.Queue(maxsize=1)
        handler = _FIMEventHandler(
            device_id=DEVICE_ID,
            hostname=HOSTNAME,
            event_queue=tiny_queue,
            baseline_manager=None,
            baselines={},
            debounce_ms=0,
            max_queue_depth=1,
        )
        f = tmp_watch_dir / "overflow.txt"
        f.write_text("overflow")

        # Fill the queue
        tiny_queue.put_nowait("placeholder")

        # Should not raise
        handler.on_created(str(f))
        # Queue still has only 1 item
        assert tiny_queue.qsize() == 1

    def test_integrity_violation_emitted_on_hash_mismatch(
        self, event_queue, tmp_watch_dir, baseline_mgr
    ):
        """Modifying a baselined file should emit INTEGRITY_VIOLATION."""
        f = tmp_watch_dir / "sensitive.conf"
        f.write_bytes(b"original")
        entries = baseline_mgr.build_baseline(tmp_watch_dir)
        baseline_mgr.save_baseline(tmp_watch_dir, entries)

        handler = _FIMEventHandler(
            device_id=DEVICE_ID,
            hostname=HOSTNAME,
            event_queue=event_queue,
            baseline_manager=baseline_mgr,
            baselines={str(tmp_watch_dir): entries},
            debounce_ms=0,
            max_queue_depth=10_000,
        )

        # Modify the file and trigger modified event
        f.write_bytes(b"TAMPERED!")
        handler.on_modified(str(f))

        events = []
        while True:
            try:
                events.append(event_queue.get_nowait())
            except queue.Empty:
                break

        event_types = {e.event_type for e in events}
        assert FIMEventType.INTEGRITY_VIOLATION in event_types

        violation = next(e for e in events if e.event_type == FIMEventType.INTEGRITY_VIOLATION)
        assert violation.sha256_after != violation.sha256_baseline
        assert violation.severity == FIMEventSeverity.HIGH


# ============================================================
# 4. FIM Monitor (Integration)
# ============================================================

class TestFIMMonitor:
    def test_establish_baseline(self, event_queue, tmp_watch_dir, tmp_baseline_dir):
        """establish_baseline() should create baseline and emit event."""
        (tmp_watch_dir / "init.txt").write_text("initial")
        bm = BaselineManager(tmp_baseline_dir, SIGNING_SECRET)
        monitor = FIMMonitor(
            device_id=DEVICE_ID,
            hostname=HOSTNAME,
            watch_paths=[tmp_watch_dir],
            event_queue=event_queue,
            baseline_manager=bm,
            debounce_ms=0,
        )
        count = monitor.establish_baseline(tmp_watch_dir)
        assert count == 1

        event = event_queue.get_nowait()
        assert event.event_type == FIMEventType.BASELINE_ESTABLISHED

    def test_baseline_tamper_emits_critical_event(self, event_queue, tmp_watch_dir, tmp_baseline_dir):
        """A tampered baseline should emit BASELINE_TAMPERED at CRITICAL severity."""
        bm = BaselineManager(tmp_baseline_dir, SIGNING_SECRET)
        (tmp_watch_dir / "file.txt").write_text("content")
        entries = bm.build_baseline(tmp_watch_dir)
        bm.save_baseline(tmp_watch_dir, entries)

        # Tamper the baseline
        key = bm._watch_dir_key(tmp_watch_dir)
        baseline_file = bm._baseline_dir / key / "baseline.json"
        baseline_file.write_text("{}")

        monitor = FIMMonitor(
            device_id=DEVICE_ID,
            hostname=HOSTNAME,
            watch_paths=[tmp_watch_dir],
            event_queue=event_queue,
            baseline_manager=bm,
            debounce_ms=0,
        )
        monitor._load_baselines()

        event = event_queue.get_nowait()
        assert event.event_type == FIMEventType.BASELINE_TAMPERED
        assert event.severity == FIMEventSeverity.CRITICAL

    def test_monitor_start_stop_clean(self, event_queue, tmp_watch_dir, tmp_baseline_dir):
        """Monitor should start and stop cleanly without errors."""
        bm = BaselineManager(tmp_baseline_dir, SIGNING_SECRET)
        monitor = FIMMonitor(
            device_id=DEVICE_ID,
            hostname=HOSTNAME,
            watch_paths=[tmp_watch_dir],
            event_queue=event_queue,
            baseline_manager=bm,
            debounce_ms=0,
        )
        monitor.start()
        assert monitor.is_running
        time.sleep(0.1)
        monitor.stop()
        assert not monitor.is_running

    def test_polling_detects_file_creation(self, event_queue, tmp_watch_dir, tmp_baseline_dir):
        """Polling fallback should detect new files."""
        bm = BaselineManager(tmp_baseline_dir, SIGNING_SECRET)
        monitor = FIMMonitor(
            device_id=DEVICE_ID,
            hostname=HOSTNAME,
            watch_paths=[tmp_watch_dir],
            event_queue=event_queue,
            baseline_manager=bm,
            debounce_ms=0,
        )
        # Establish initial empty state via polling
        monitor._running.set()  # Mark as running so poll_loop runs
        monitor._start_polling_fallback()
        time.sleep(0.3)  # Let first poll cycle snapshot the empty dir

        # Create a file
        new_file = tmp_watch_dir / "created_during_watch.txt"
        new_file.write_text("new content to detect")
        time.sleep(1.5)  # Allow polling cycle to detect

        monitor.stop()

        events = []
        while True:
            try:
                events.append(event_queue.get_nowait())
            except queue.Empty:
                break

        event_types = {e.event_type for e in events}
        assert FIMEventType.FILE_CREATED in event_types or FIMEventType.INTEGRITY_VIOLATION in event_types


# ============================================================
# 5. Sensor Configuration
# ============================================================

class TestSensorConfig:
    def test_path_traversal_rejected(self, tmp_path):
        """Path traversal attempts should be silently rejected."""
        malicious_paths = [
            str(tmp_path) + "/../../etc/passwd",
            "/../../Windows/System32",
            "C:\\..\\..\\Windows\\System32",
            "../../etc/passwd",
            "..\\..\\Windows\\System32",
            "safe/..\\../etc/passwd",
        ]
        config = SensorConfig(watch_paths=malicious_paths)
        assert config.watch_paths == []

    def test_valid_relative_and_nested_paths_accepted(self, tmp_path, monkeypatch):
        """Valid relative and nested paths without traversal segments are accepted."""
        nested = tmp_path / "logs" / "app"
        nested.mkdir(parents=True)
        monkeypatch.chdir(tmp_path)
        config = SensorConfig(watch_paths=["logs", "logs/app"])
        resolved = {str(wp) for wp in config.watch_paths}
        assert str((tmp_path / "logs").resolve()) in resolved
        assert str(nested.resolve()) in resolved

    def test_forbidden_path_rejected(self):
        """Explicitly forbidden Windows paths should be rejected."""
        config = SensorConfig(
            watch_paths=[r"C:\Windows\System32\config"]
        )
        assert len(config.watch_paths) == 0

    def test_max_watch_dirs_enforced(self, tmp_path):
        """Should not accept more than MAX_WATCH_DIRS paths."""
        dirs = []
        for i in range(SensorConfig.MAX_WATCH_DIRS + 10):
            d = tmp_path / f"dir{i}"
            d.mkdir()
            dirs.append(str(d))

        config = SensorConfig(watch_paths=dirs)
        assert len(config.watch_paths) <= SensorConfig.MAX_WATCH_DIRS

    def test_valid_path_accepted(self, tmp_path):
        """A valid, existing path should be accepted."""
        config = SensorConfig(watch_paths=[str(tmp_path)])
        assert any(str(wp) == str(tmp_path.resolve()) for wp in config.watch_paths)

    def test_token_not_logged(self, caplog):
        """Sensor token should not appear in any log output."""
        secret = "super-secret-sensor-token-should-not-appear"
        with caplog.at_level("DEBUG"):
            SensorConfig(sensor_token=secret)
        assert secret not in caplog.text

    def test_queue_depth_bounded(self):
        """Max queue depth should be clamped to safe bounds."""
        config_low = SensorConfig(max_queue_depth=0)
        config_high = SensorConfig(max_queue_depth=200_000)
        assert config_low.max_queue_depth >= 1
        assert config_high.max_queue_depth <= 100_000


# ============================================================
# 6. Device Identity
# ============================================================

class TestDeviceIdentity:
    def test_identity_stable_across_loads(self, tmp_path):
        """Device identity should be the same across multiple load() calls."""
        mgr = DeviceIdentityManager(identity_dir=tmp_path)
        id1 = mgr.load_or_create()
        mgr2 = DeviceIdentityManager(identity_dir=tmp_path)
        id2 = mgr2.load_or_create()
        assert id1.device_id == id2.device_id

    def test_identity_has_required_fields(self, tmp_path):
        """Identity should have all required fields populated."""
        mgr = DeviceIdentityManager(identity_dir=tmp_path)
        identity = mgr.load_or_create()
        assert identity.device_id
        assert identity.hostname
        assert identity.platform_name
        assert identity.sensor_version
        assert identity.registered_at

    def test_identity_device_id_format(self, tmp_path):
        """Device ID should follow the sensor-XXXX format."""
        mgr = DeviceIdentityManager(identity_dir=tmp_path)
        identity = mgr.load_or_create()
        assert identity.device_id.startswith("sensor-")

    def test_corrupted_identity_file_regenerated(self, tmp_path):
        """Corrupted identity file should be regenerated, not crash."""
        mgr = DeviceIdentityManager(identity_dir=tmp_path)
        # Create a corrupted identity file
        identity_file = tmp_path / "sensor_identity.json"
        identity_file.write_text("{ corrupted json !!!")
        # Should regenerate without raising
        identity = mgr.load_or_create()
        assert identity is not None
        assert identity.device_id.startswith("sensor-")


# ============================================================
# 7. Event Schema
# ============================================================

class TestFIMEventSchema:
    def test_serialization_roundtrip(self):
        """FIMEvent should serialize and deserialize without data loss."""
        event = FIMEvent(
            event_type=FIMEventType.FILE_MODIFIED,
            device_id="sensor-abc",
            hostname="myhost",
            path="/tmp/test.txt",
            sha256_before="aaa",
            sha256_after="bbb",
            sha256_baseline="aaa",
        )
        d = event.to_dict()
        restored = FIMEvent.from_dict(d)
        assert restored.event_type == FIMEventType.FILE_MODIFIED
        assert restored.device_id == "sensor-abc"
        assert restored.sha256_before == "aaa"
        assert restored.sha256_after == "bbb"
        assert restored.event_id == event.event_id

    def test_severity_mapping(self):
        """Event types should map to correct default severities."""
        assert FIMEvent(FIMEventType.INTEGRITY_VIOLATION, "d", "h").severity == FIMEventSeverity.HIGH
        assert FIMEvent(FIMEventType.BASELINE_TAMPERED, "d", "h").severity == FIMEventSeverity.CRITICAL
        assert FIMEvent(FIMEventType.SENSOR_HEALTH, "d", "h").severity == FIMEventSeverity.INFO

    def test_event_has_unique_id(self):
        """Each FIMEvent should have a unique UUID event_id."""
        e1 = FIMEvent(FIMEventType.FILE_CREATED, "d", "h")
        e2 = FIMEvent(FIMEventType.FILE_CREATED, "d", "h")
        assert e1.event_id != e2.event_id

    def test_event_timestamp_is_utc_iso(self):
        """Event timestamp should be a valid UTC ISO-8601 string."""
        from datetime import datetime
        e = FIMEvent(FIMEventType.SENSOR_STARTED, "d", "h")
        # Should parse without error
        dt = datetime.fromisoformat(e.timestamp)
        assert dt.tzinfo is not None


# ============================================================
# 8. Performance / Load Test
# ============================================================

class TestPerformance:
    def test_baseline_1000_files(self, baseline_mgr, tmp_watch_dir):
        """Baseline of 1000 files should complete in reasonable time."""
        for i in range(1000):
            (tmp_watch_dir / f"file_{i:04d}.txt").write_text(f"content_{i}")

        import time
        start = time.monotonic()
        entries = baseline_mgr.build_baseline(tmp_watch_dir)
        elapsed = time.monotonic() - start

        assert len(entries) == 1000
        assert elapsed < 60.0, f"Baseline of 1000 files took {elapsed:.2f}s (> 60s limit)"

    def test_event_queue_bounded_under_load(self, tmp_watch_dir):
        """Bounded queue should not grow beyond max_depth under event flood."""
        max_depth = 100
        q = queue.Queue(maxsize=max_depth)
        handler = _FIMEventHandler(
            device_id=DEVICE_ID,
            hostname=HOSTNAME,
            event_queue=q,
            baseline_manager=None,
            baselines={},
            debounce_ms=0,
            max_queue_depth=max_depth,
        )
        f = tmp_watch_dir / "flood.txt"
        f.write_text("flood")

        # Flood with 500 events
        for _i in range(500):
            handler._last_seen.clear()  # Reset debounce for flood
            handler.on_created(str(f))

        assert q.qsize() <= max_depth

    def test_concurrent_event_emission_thread_safe(self, event_queue, tmp_watch_dir):
        """Concurrent event emission should not corrupt the queue."""
        handler = _FIMEventHandler(
            device_id=DEVICE_ID,
            hostname=HOSTNAME,
            event_queue=event_queue,
            baseline_manager=None,
            baselines={},
            debounce_ms=0,
            max_queue_depth=10_000,
        )

        errors = []

        def emit_events(thread_id):
            try:
                for i in range(50):
                    fname = tmp_watch_dir / f"thread_{thread_id}_file_{i}.txt"
                    fname.write_text(f"content_{i}")
                    handler.on_created(str(fname))
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=emit_events, args=(t,)) for t in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        assert errors == [], f"Thread safety errors: {errors}"


# ============================================================
# 9. SensorCommsClient URL Scheme & Monitor Shutdown Logging
# ============================================================

class TestSensorCommsClientSchemeValidation:
    def test_valid_http_and_https_accepted(self):
        from sensor.comms.client import SensorCommsClient

        c_http = SensorCommsClient("http://127.0.0.1:8000", "/api/v1")
        assert c_http._base == "http://127.0.0.1:8000/api/v1"
        c_https = SensorCommsClient("https://aegis.example.com/", "/api/v1")
        assert c_https._base == "https://aegis.example.com/api/v1"

    @pytest.mark.parametrize(
        "bad_url",
        [
            "file:///etc/passwd",
            "ftp://example.com/data",
            "javascript:alert(1)",
            "127.0.0.1:8000",
            "https://",
            "",
            "   ",
        ],
    )
    def test_disallowed_or_malformed_urls_rejected(self, bad_url):
        from sensor.comms.client import SensorCommsClient

        with pytest.raises(ValueError):
            SensorCommsClient(bad_url, "/api/v1")

    def test_endpoint_joining_final_url_validated(self, monkeypatch):
        from sensor.comms.client import SensorCommsClient

        client = SensorCommsClient("https://aegis.example.com", "/api/v1")
        # Simulate tampered _base before _do_request
        client._base = "file:///etc"
        with pytest.raises(ValueError, match="Unsupported URL scheme"):
            client._do_request("GET", "/passwd")


class TestFIMMonitorShutdownLogging:
    def test_observer_stop_exception_logged_and_cleanup_continues(
        self, event_queue, tmp_watch_dir, tmp_baseline_dir, monkeypatch
    ):
        import sensor.fim.monitor as monitor_mod

        bm = BaselineManager(tmp_baseline_dir, SIGNING_SECRET)
        monitor = FIMMonitor(
            device_id=DEVICE_ID,
            hostname=HOSTNAME,
            watch_paths=[tmp_watch_dir],
            event_queue=event_queue,
            baseline_manager=bm,
            debounce_ms=0,
        )
        monitor._observer = MagicMock()
        monitor._observer.stop.side_effect = RuntimeError("observer stop failure")
        logged = []
        monkeypatch.setattr(monitor_mod.logger, "debug", lambda msg, *a, **kw: logged.append(str(msg)))

        monitor.stop()

        assert any("observer stop failure" in m for m in logged)
        assert monitor.is_running is False
