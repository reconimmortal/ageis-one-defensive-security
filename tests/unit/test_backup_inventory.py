"""Offline unit tests for read-only Backup & Recovery Inventory API."""

from __future__ import annotations

import hashlib
from pathlib import Path

from backend.app.api.v1.endpoints.backup import list_backup_archives


def test_backup_inventory_valid_sidecar(tmp_path: Path) -> None:
    dump = tmp_path / "sample_backup.dump"
    data = b"aegis-synthetic-backup-bytes"
    dump.write_bytes(data)
    expected = hashlib.sha256(data).hexdigest().upper()
    (tmp_path / "sample_backup.dump.sha256").write_text(f"{expected}  sample_backup.dump\n", encoding="utf-8")

    items = list_backup_archives(tmp_path)
    assert len(items) == 1
    assert items[0].filename == "sample_backup.dump"
    assert items[0].size_bytes == len(data)
    assert items[0].sha256_sidecar_present is True
    assert items[0].sha256_verified is True


def test_backup_inventory_detects_corrupted_sidecar(tmp_path: Path) -> None:
    dump = tmp_path / "tampered.dump"
    dump.write_bytes(b"original-bytes")
    (tmp_path / "tampered.dump.sha256").write_text(f"{'0' * 64}  tampered.dump\n", encoding="utf-8")

    items = list_backup_archives(tmp_path)
    assert len(items) == 1
    assert items[0].sha256_sidecar_present is True
    assert items[0].sha256_verified is False


def test_backup_inventory_missing_directory(tmp_path: Path) -> None:
    assert list_backup_archives(tmp_path / "does_not_exist") == []
