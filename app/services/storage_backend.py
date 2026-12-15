from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime, timezone
import hashlib
import mimetypes
import os
from pathlib import Path
import shutil
from typing import Any


BASE_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = BASE_DIR / "data"

VALID_ARTIFACT_TYPES = {
    "raw_upload",
    "processed_data",
    "quarantine_data",
    "job_input",
    "remediation_staging",
    "remediation_archive",
    "temporary_artifact",
}


class StorageSecurityError(Exception):
    """Raised when an artifact path violates root containment, traversal, or symlink safety."""


class StorageConflictError(Exception):
    """Raised when an archive or move target already exists."""


class StorageBackend(ABC):
    """Abstract storage backend interface enabling future backend extensions cleanly."""

    @abstractmethod
    def save_artifact(self, target_path: Path, payload: bytes) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def open_artifact(self, path: Path, mode: str = "rb"):
        raise NotImplementedError

    @abstractmethod
    def get_artifact_metadata(self, path: Path) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def calculate_checksum(self, path: Path) -> str:
        raise NotImplementedError

    @abstractmethod
    def move_artifact(self, src_path: Path, dst_path: Path) -> Path:
        raise NotImplementedError

    @abstractmethod
    def archive_artifact(self, src_path: Path, dst_path: Path) -> Path:
        raise NotImplementedError

    @abstractmethod
    def delete_artifact(self, path: Path) -> bool:
        raise NotImplementedError

    @abstractmethod
    def artifact_exists(self, path: Path) -> bool:
        raise NotImplementedError


def default_storage_roots(base_dir: Path | None = None) -> dict[str, Path]:
    """Explicitly approved project artifact roots ONLY (never scans repo root or .env)."""
    env_dir = (os.getenv("DATAPILOT_DATA_DIR") or "").strip()
    root = (base_dir or (Path(env_dir) if env_dir else DATA_DIR)).resolve()
    return {
        "raw_upload": root / "uploads",
        "raw_baseline": root / "raw",
        "processed_data": root / "processed",
        "quarantine_data": root / "quarantine",
        "job_input": root / "job_artifacts",
        "remediation_staging": root / "remediation_staging",
        "remediation_archive": root / "remediation_archive",
        "temporary_artifact": root / "temp",
    }


def category_to_artifact_type(category_key: str) -> str:
    return "raw_upload" if category_key == "raw_baseline" else category_key


class LocalFilesystemStorageBackend(StorageBackend):
    """Controlled local filesystem implementation enforcing strict root/symlink boundaries."""

    def __init__(self, allowed_roots: list[Path] | tuple[Path, ...] | None = None) -> None:
        roots = allowed_roots if allowed_roots is not None else list(default_storage_roots().values())
        self.allowed_roots = [Path(r).resolve() for r in roots]

    def validate_contained_path(self, candidate: Path | str, *, must_exist: bool = False) -> Path:
        raw = Path(candidate)
        if ".." in raw.parts:
            raise StorageSecurityError("Path traversal segments are not permitted.")
        if raw.is_symlink():
            raise StorageSecurityError("Symbolic links are prohibited for artifacts.")

        resolved = raw.resolve()
        matching_root = next(
            (root for root in self.allowed_roots if resolved == root or resolved.is_relative_to(root)),
            None,
        )
        if matching_root is None:
            raise StorageSecurityError("Artifact path resides outside approved storage roots.")

        # Walk ancestor segments inside root to reject intermediate directory symlinks
        cur = raw if raw.is_absolute() else resolved
        root_res = matching_root.resolve()
        while cur != cur.parent:
            if cur.exists() and cur.is_symlink():
                raise StorageSecurityError("Symbolic links in ancestor directories are prohibited.")
            if cur.resolve() == root_res:
                break
            cur = cur.parent

        if must_exist and (not resolved.exists() or not resolved.is_file()):
            raise FileNotFoundError(f"Artifact does not exist on disk: {resolved.name}")
        return resolved

    def save_artifact(self, target_path: Path, payload: bytes) -> dict[str, Any]:
        resolved = self.validate_contained_path(target_path, must_exist=False)
        resolved.parent.mkdir(parents=True, exist_ok=True)
        resolved.write_bytes(payload)
        return self.get_artifact_metadata(resolved)

    def open_artifact(self, path: Path, mode: str = "rb"):
        resolved = self.validate_contained_path(path, must_exist="r" in mode)
        return resolved.open(mode)

    def get_artifact_metadata(self, path: Path) -> dict[str, Any]:
        resolved = self.validate_contained_path(path, must_exist=False)
        exists = resolved.exists() and resolved.is_file()
        if not exists:
            return {
                "exists": False,
                "file_size_bytes": None,
                "modified_at": None,
                "mime_type": mimetypes.guess_type(resolved.name)[0],
                "extension": resolved.suffix.lower() or None,
            }
        st = resolved.stat()
        return {
            "exists": True,
            "file_size_bytes": int(st.st_size),
            "modified_at": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc),
            "mime_type": mimetypes.guess_type(resolved.name)[0],
            "extension": resolved.suffix.lower() or None,
        }

    def calculate_checksum(self, path: Path) -> str:
        """Streaming SHA-256 computation (64KB chunks; safe for large datasets)."""
        resolved = self.validate_contained_path(path, must_exist=True)
        hasher = hashlib.sha256()
        with resolved.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                hasher.update(chunk)
        return hasher.hexdigest()

    def move_artifact(self, src_path: Path, dst_path: Path) -> Path:
        src_res = self.validate_contained_path(src_path, must_exist=True)
        dst_res = self.validate_contained_path(dst_path, must_exist=False)
        if dst_res.exists():
            raise StorageConflictError(f"Destination artifact already exists: {dst_res.name}")
        dst_res.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src_res), str(dst_res))
        return dst_res

    def archive_artifact(self, src_path: Path, dst_path: Path) -> Path:
        """Archive with strict no-overwrite protection."""
        src_res = self.validate_contained_path(src_path, must_exist=True)
        dst_res = self.validate_contained_path(dst_path, must_exist=False)
        if dst_res.exists():
            raise StorageConflictError(
                f"Archive already exists; refusing to overwrite: {dst_res.name}"
            )
        dst_res.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(str(src_res), str(dst_res))
        return dst_res

    def delete_artifact(self, path: Path) -> bool:
        resolved = self.validate_contained_path(path, must_exist=False)
        if not resolved.exists():
            return False
        if not resolved.is_file():
            raise StorageSecurityError("Refusing to delete non-file storage target.")
        resolved.unlink(missing_ok=True)
        return True

    def artifact_exists(self, path: Path) -> bool:
        try:
            resolved = self.validate_contained_path(path, must_exist=False)
            return resolved.exists() and resolved.is_file()
        except StorageSecurityError:
            return False
