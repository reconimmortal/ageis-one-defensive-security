"""AEGIS ONE — Read-Only Backup & Recovery Inventory API.

Strictly read-only: inspects backup archive metadata and SHA-256 sidecars
inside the configured backups directory.
- NEVER executes docker exec or shell commands.
- NEVER performs restore or deletion operations over HTTP.
- Protected by RBAC (PermissionCode.AUDIT_READ) and path-traversal guards.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from backend.app.core.rbac import PermissionCode, require_permission, require_tenant_id
from backend.app.core.security import TokenPayload

router = APIRouter()

_BACKUPS_DIR = (Path(__file__).resolve().parents[4] / "backups").resolve()


class BackupArchiveInfo(BaseModel):
    filename: str
    size_bytes: int
    modified_at: str
    sha256_sidecar_present: bool
    sha256_verified: Optional[bool] = None
    expected_sha256: Optional[str] = None
    actual_sha256: Optional[str] = None


class BackupInventoryResponse(BaseModel):
    tenant_id: str
    mode: str = "read_only_inventory"
    restore_policy: str = "human_approved_sidecar_only"
    archives: List[BackupArchiveInfo]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def list_backup_archives(base_dir: Path = _BACKUPS_DIR) -> List[BackupArchiveInfo]:
    """Enumerate .dump archives inside base_dir safely without exposing absolute paths."""
    resolved_base = base_dir.resolve()
    if not resolved_base.is_dir():
        return []

    results: List[BackupArchiveInfo] = []
    for entry in sorted(resolved_base.glob("*.dump"), key=lambda p: p.name, reverse=True):
        try:
            resolved_entry = entry.resolve()
            resolved_entry.relative_to(resolved_base)
        except (ValueError, OSError):
            continue
        if not resolved_entry.is_file():
            continue

        stat = resolved_entry.stat()
        sidecar = resolved_base / f"{resolved_entry.name}.sha256"
        sidecar_present = sidecar.is_file()
        expected: Optional[str] = None
        actual: Optional[str] = None
        verified: Optional[bool] = None

        if sidecar_present:
            raw_sidecar = sidecar.read_text(encoding="utf-8", errors="replace").strip()
            expected = raw_sidecar.split()[0].upper() if raw_sidecar else None
            actual = _sha256_file(resolved_entry)
            verified = bool(expected and actual == expected)

        results.append(
            BackupArchiveInfo(
                filename=resolved_entry.name,
                size_bytes=stat.st_size,
                modified_at=datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
                sha256_sidecar_present=sidecar_present,
                sha256_verified=verified,
                expected_sha256=expected,
                actual_sha256=actual,
            )
        )
    return results


@router.get(
    "/inventory",
    response_model=BackupInventoryResponse,
    summary="Read-only backup archive inventory and SHA-256 verification",
)
async def get_backup_inventory(
    current_user: TokenPayload = Depends(require_permission(PermissionCode.AUDIT_READ)),
) -> BackupInventoryResponse:
    tenant_id = require_tenant_id(current_user)
    return BackupInventoryResponse(
        tenant_id=tenant_id,
        archives=list_backup_archives(),
    )
