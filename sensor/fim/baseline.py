"""AEGIS ONE Phase 5 — SHA-256 Baseline Engine.

Generates, stores, and verifies cryptographic SHA-256 baselines for
monitored files and directories. The baseline is HMAC-signed to detect
unauthorized baseline tampering.

Security controls:
- HMAC-SHA256 baseline integrity signature using a derived key.
- Atomic baseline writes (write-then-rename).
- Path traversal prevention on all baseline operations.
- Symlink detection and safe handling.
- Never stores file contents, only hashes and metadata.
"""

import hashlib
import hmac
import json
import logging
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional, Tuple

logger = logging.getLogger("aegis.sensor.fim.baseline")


class BaselineEntry:
    """Represents a single file's baseline record."""

    def __init__(
        self,
        path: str,
        sha256: str,
        size_bytes: int,
        mtime_utc: str,
        is_symlink: bool = False,
        symlink_target: Optional[str] = None,
    ):
        self.path = path
        self.sha256 = sha256
        self.size_bytes = size_bytes
        self.mtime_utc = mtime_utc
        self.is_symlink = is_symlink
        self.symlink_target = symlink_target

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "mtime_utc": self.mtime_utc,
            "is_symlink": self.is_symlink,
            "symlink_target": self.symlink_target,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "BaselineEntry":
        return cls(
            path=data["path"],
            sha256=data["sha256"],
            size_bytes=data["size_bytes"],
            mtime_utc=data["mtime_utc"],
            is_symlink=data.get("is_symlink", False),
            symlink_target=data.get("symlink_target"),
        )


def compute_sha256(file_path: Path, chunk_size: int = 65536) -> Optional[str]:
    """Compute SHA-256 digest of a file in streaming chunks.

    Returns None on permission error or file access failure.
    Never reads unbounded data into memory.
    """
    hasher = hashlib.sha256()
    try:
        with open(file_path, "rb") as fh:
            while True:
                chunk = fh.read(chunk_size)
                if not chunk:
                    break
                hasher.update(chunk)
        return hasher.hexdigest()
    except PermissionError:
        logger.warning(f"Permission denied reading file for hashing: {file_path}")
        return None
    except OSError as exc:
        logger.warning(f"OS error hashing file '{file_path}': {exc}")
        return None


class BaselineManager:
    """Manages SHA-256 FIM baselines with tamper-evident HMAC signing.

    Storage:
      {baseline_dir}/{watch_dir_hash}/baseline.json
      {baseline_dir}/{watch_dir_hash}/baseline.sig  (HMAC-SHA256)

    Security:
      - Baselines are signed; unsigned or tampered baselines are rejected.
      - Atomic writes prevent partial corruption.
      - Symlinks are recorded but not followed for hashing.
    """

    BASELINE_FILENAME = "baseline.json"
    SIGNATURE_FILENAME = "baseline.sig"
    HMAC_KEY_SUFFIX = ":fim_baseline_v1"

    def __init__(self, baseline_dir: Path, signing_secret: str):
        self._baseline_dir = baseline_dir
        self._baseline_dir.mkdir(parents=True, exist_ok=True)
        # Derive a dedicated HMAC key
        self._hmac_key: bytes = hashlib.sha256(
            (signing_secret + self.HMAC_KEY_SUFFIX).encode("utf-8")
        ).digest()

    def _watch_dir_key(self, watch_path: Path) -> str:
        """Derive a filesystem-safe key for a monitored directory."""
        return hashlib.sha256(str(watch_path).encode("utf-8")).hexdigest()[:16]

    def _baseline_path(self, watch_path: Path) -> Path:
        key = self._watch_dir_key(watch_path)
        return self._baseline_dir / key / self.BASELINE_FILENAME

    def _signature_path(self, watch_path: Path) -> Path:
        key = self._watch_dir_key(watch_path)
        return self._baseline_dir / key / self.SIGNATURE_FILENAME

    def _compute_hmac(self, data: bytes) -> str:
        return hmac.new(self._hmac_key, data, hashlib.sha256).hexdigest()

    def _validate_path_within_watch(self, file_path: Path, watch_path: Path) -> bool:
        """Prevent path traversal: ensure file_path is within watch_path."""
        try:
            file_path.resolve().relative_to(watch_path.resolve())
            return True
        except ValueError:
            return False

    def _get_file_metadata(self, file_path: Path) -> Tuple[int, str, bool, Optional[str]]:
        """Get file size, mtime, symlink status and target.

        Returns (size_bytes, mtime_utc, is_symlink, symlink_target).
        Uses lstat() to detect symlinks without following them.
        """
        try:
            st = file_path.lstat()
            size = st.st_size
            mtime = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat()
            is_symlink = stat.S_ISLNK(st.st_mode)
            symlink_target: Optional[str] = None
            if is_symlink:
                try:
                    symlink_target = str(os.readlink(file_path))
                except OSError:
                    symlink_target = "<unreadable>"
            return size, mtime, is_symlink, symlink_target
        except OSError:
            return 0, datetime.now(timezone.utc).isoformat(), False, None

    def build_baseline(self, watch_path: Path) -> Dict[str, BaselineEntry]:
        """Walk watch_path and compute SHA-256 for all regular files.

        Symlinks are recorded but not followed for hashing.
        Returns dict mapping normalized path string -> BaselineEntry.
        """
        entries: Dict[str, BaselineEntry] = {}
        watch_resolved = watch_path.resolve()

        if not watch_resolved.exists():
            logger.warning(f"Watch path does not exist, baseline will be empty: {watch_path}")
            return entries

        for root, dirs, files in os.walk(watch_resolved, followlinks=False):
            root_path = Path(root)

            # Sort for determinism
            dirs.sort()
            files.sort()

            for fname in files:
                file_path = root_path / fname

                # Path traversal guard
                if not self._validate_path_within_watch(file_path, watch_resolved):
                    logger.warning(f"Skipping out-of-tree path: {file_path}")
                    continue

                size, mtime, is_symlink, symlink_target = self._get_file_metadata(file_path)
                normalized = str(file_path)

                if is_symlink:
                    # Record symlink without following it for hashing
                    logger.debug(f"Symlink detected during baseline: {file_path} -> {symlink_target}")
                    entries[normalized] = BaselineEntry(
                        path=normalized,
                        sha256="<symlink>",
                        size_bytes=size,
                        mtime_utc=mtime,
                        is_symlink=True,
                        symlink_target=symlink_target,
                    )
                else:
                    sha256 = compute_sha256(file_path)
                    if sha256 is None:
                        logger.warning(f"Skipping unreadable file: {file_path}")
                        continue
                    entries[normalized] = BaselineEntry(
                        path=normalized,
                        sha256=sha256,
                        size_bytes=size,
                        mtime_utc=mtime,
                    )

        logger.info(f"Baseline built for {watch_path}: {len(entries)} files")
        return entries

    def save_baseline(self, watch_path: Path, entries: Dict[str, BaselineEntry]) -> None:
        """Persist baseline to disk with HMAC signature.

        Uses atomic write (temp file + rename) to prevent partial writes.
        """
        key = self._watch_dir_key(watch_path)
        target_dir = self._baseline_dir / key
        target_dir.mkdir(parents=True, exist_ok=True)

        payload = {
            "watch_path": str(watch_path),
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "entry_count": len(entries),
            "entries": {k: v.to_dict() for k, v in entries.items()},
        }
        raw_bytes = json.dumps(payload, sort_keys=True, indent=2).encode("utf-8")
        signature = self._compute_hmac(raw_bytes)

        baseline_path = self._baseline_path(watch_path)
        signature_path = self._signature_path(watch_path)
        tmp_baseline = baseline_path.parent / "baseline.json.tmp"
        tmp_signature = baseline_path.parent / "baseline.sig.tmp"

        try:
            with open(tmp_baseline, "wb") as f:
                f.write(raw_bytes)
            with open(tmp_signature, "w", encoding="utf-8") as f:
                f.write(signature)
            # Atomic rename (os.replace is atomic on NTFS)
            os.replace(str(tmp_baseline), str(baseline_path))
            os.replace(str(tmp_signature), str(signature_path))
            logger.info(f"Baseline saved for {watch_path} ({len(entries)} entries)")
        except Exception as exc:
            logger.error(f"Failed to save baseline for {watch_path}: {exc}")
            for tmp in [tmp_baseline, tmp_signature]:
                try:
                    if tmp.exists():
                        tmp.unlink()
                except OSError:
                    pass
            raise

    def load_baseline(self, watch_path: Path) -> Tuple[Optional[Dict[str, BaselineEntry]], bool]:
        """Load and verify a persisted baseline.

        Returns (entries, tampered).
        tampered=True means the HMAC signature did not match.
        Returns (None, False) if no baseline exists yet.
        """
        baseline_path = self._baseline_path(watch_path)
        signature_path = self._signature_path(watch_path)

        if not baseline_path.exists():
            return None, False

        try:
            with open(baseline_path, "rb") as f:
                raw_bytes = f.read()
        except OSError as exc:
            logger.error(f"Failed to read baseline file: {exc}")
            return None, False

        # Verify HMAC signature
        if not signature_path.exists():
            logger.critical(f"Baseline signature missing — baseline may be tampered: {watch_path}")
            return None, True

        try:
            with open(signature_path, "r", encoding="utf-8") as f:
                stored_signature = f.read().strip()
        except OSError as exc:
            logger.error(f"Failed to read baseline signature: {exc}")
            return None, True

        expected = self._compute_hmac(raw_bytes)
        if not hmac.compare_digest(stored_signature, expected):
            logger.critical(
                f"BASELINE TAMPERED: HMAC signature mismatch for {watch_path}. "
                "Rejecting baseline — a new baseline must be established."
            )
            return None, True

        # Parse entries
        try:
            payload = json.loads(raw_bytes.decode("utf-8"))
            entries: Dict[str, BaselineEntry] = {
                k: BaselineEntry.from_dict(v)
                for k, v in payload.get("entries", {}).items()
            }
            logger.info(f"Baseline loaded for {watch_path}: {len(entries)} entries (HMAC OK)")
            return entries, False
        except (json.JSONDecodeError, KeyError) as exc:
            logger.error(f"Baseline parse error for {watch_path}: {exc}")
            return None, True

    def compare_file(
        self,
        file_path: Path,
        watch_path: Path,
        entries: Dict[str, BaselineEntry],
    ) -> Tuple[bool, Optional[str], Optional[str]]:
        """Compare a file's current hash against the trusted baseline.

        Returns (changed, current_sha256, baseline_sha256).
        changed=True means integrity violation detected.
        """
        normalized = str(file_path.resolve())
        baseline_entry = entries.get(normalized)

        if baseline_entry is None:
            # New file — not in baseline
            current = compute_sha256(file_path)
            return True, current, None

        if baseline_entry.is_symlink:
            # Symlinks: verify symlink target hasn't changed
            _, _, is_symlink, current_target = self._get_file_metadata(file_path)
            if not is_symlink or current_target != baseline_entry.symlink_target:
                return True, f"symlink:{current_target}", f"symlink:{baseline_entry.symlink_target}"
            return False, f"symlink:{current_target}", f"symlink:{baseline_entry.symlink_target}"

        current = compute_sha256(file_path)
        if current is None:
            return False, None, baseline_entry.sha256  # Cannot determine — skip

        changed = current != baseline_entry.sha256
        return changed, current, baseline_entry.sha256
