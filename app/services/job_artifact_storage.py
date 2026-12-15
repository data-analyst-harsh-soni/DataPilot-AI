from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import os
from pathlib import Path
import re
import shutil
from typing import Any
from uuid import uuid4

from app.models import BackgroundJob, ScheduledJob
from app.services.file_loader import SUPPORTED_FORMATS


BASE_DIR = Path(__file__).resolve().parents[2]
DEFAULT_JOB_ARTIFACT_ROOT = BASE_DIR / "data" / "job_artifacts"
FORBIDDEN_ARTIFACT_ROOTS = (
    BASE_DIR / "data" / "raw",
    BASE_DIR / "data" / "uploads",
    BASE_DIR / "data" / "remediation_staging",
    BASE_DIR / "data" / "remediation_archive",
)
MAX_JOB_ARTIFACT_BYTES = 25 * 1024 * 1024
DEFAULT_ARTIFACT_RETENTION_HOURS = 24


class JobArtifactSecurityError(Exception):
    """Raised when an artifact filename or path violates traversal/symlink/format rules."""


class JobArtifactIntegrityError(Exception):
    """Raised when an artifact is missing or fails SHA-256 verification."""


def get_job_artifact_root(override: Path | None = None) -> Path:
    root = (override or DEFAULT_JOB_ARTIFACT_ROOT).resolve()
    for forbidden in FORBIDDEN_ARTIFACT_ROOTS:
        f_res = forbidden.resolve()
        if root == f_res or root.is_relative_to(f_res):
            raise JobArtifactSecurityError(
                "Job artifact directory cannot reside inside raw, upload, staging, or archive directories."
            )
    root.mkdir(parents=True, exist_ok=True)
    return root


def sanitize_artifact_filename(filename: str | None) -> str:
    if not filename or not isinstance(filename, str):
        raise JobArtifactSecurityError("Filename is required.")
    normalized = filename.replace("\\", "/")
    parts = [p for p in normalized.split("/") if p]
    if ".." in parts:
        raise JobArtifactSecurityError("Path traversal segments are not permitted in filename.")
    name = Path(normalized).name.strip()
    if not name or name in {".", ".."} or "\x00" in name:
        raise JobArtifactSecurityError("Invalid filename.")
    clean = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")
    ext = Path(name).suffix.lower()
    if ext not in SUPPORTED_FORMATS:
        raise JobArtifactSecurityError(
            "Unsupported file format. Supported formats: CSV, XLSX, JSON"
        )
    if not clean.lower().endswith(ext):
        clean = f"{clean or 'dataset'}{ext}"
    return clean[:120]


def calculate_sha256_bytes_and_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _assert_no_symlinks(path: Path, stop_at: Path) -> None:
    current = path
    stop_res = stop_at.resolve()
    while True:
        if current.exists() and current.is_symlink():
            raise JobArtifactSecurityError("Symbolic links are prohibited in job artifacts.")
        if current.resolve() == stop_res:
            break
        if current == current.parent:
            raise JobArtifactSecurityError("Artifact path escaped controlled storage root.")
        current = current.parent


def store_job_artifact_bytes(
    *,
    owner_scope: str,
    original_filename: str | None,
    payload: bytes,
    artifact_root: Path | None = None,
    max_bytes: int = MAX_JOB_ARTIFACT_BYTES,
) -> dict[str, Any]:
    """Validate and store job input bytes in a controlled isolated artifact directory."""
    safe_original = sanitize_artifact_filename(original_filename)
    if not isinstance(payload, (bytes, bytearray)) or len(payload) == 0:
        raise JobArtifactSecurityError("Uploaded file is empty.")
    if len(payload) > max_bytes:
        raise JobArtifactSecurityError("File exceeds 25 MB limit.")

    root = get_job_artifact_root(artifact_root)
    if ".." in Path(owner_scope).parts or Path(owner_scope).is_absolute():
        raise JobArtifactSecurityError("Invalid artifact scope.")

    job_dir = root / owner_scope
    job_dir.mkdir(parents=True, exist_ok=True)
    _assert_no_symlinks(job_dir, root)

    ext = Path(safe_original).suffix.lower()
    target = job_dir / f"input_{uuid4().hex[:12]}{ext}"
    if target.is_symlink():
        raise JobArtifactSecurityError("Target artifact path cannot be a symlink.")

    target.write_bytes(bytes(payload))
    sha256 = calculate_sha256_bytes_and_file(target)

    return {
        "original_filename": safe_original,
        "artifact_path": str(target.resolve()),
        "sha256": sha256,
        "size_bytes": len(payload),
    }


def resolve_and_verify_job_artifact(
    *,
    artifact_path: str,
    expected_sha256: str,
    artifact_root: Path | None = None,
    allowed_extra_roots: tuple[Path, ...] = (),
    max_bytes: int = MAX_JOB_ARTIFACT_BYTES,
) -> Path:
    """Resolve and verify job artifact path integrity, symlink safety, and SHA-256."""
    if not isinstance(artifact_path, str) or not artifact_path.strip():
        raise JobArtifactIntegrityError("Job artifact path is missing.")

    raw_candidate = Path(artifact_path.strip())
    if ".." in raw_candidate.parts:
        raise JobArtifactSecurityError("Path traversal segments are not permitted.")

    primary_root = get_job_artifact_root(artifact_root)
    allowed_roots = [primary_root, *(r.resolve() for r in allowed_extra_roots)]

    if raw_candidate.is_symlink():
        raise JobArtifactSecurityError("Artifact file cannot be a symbolic link.")

    resolved = raw_candidate.resolve()
    matching_root = next(
        (root for root in allowed_roots if resolved.is_relative_to(root)),
        None,
    )
    if matching_root is None:
        raise JobArtifactSecurityError(
            "Artifact path resides outside approved job artifact directories."
        )

    _assert_no_symlinks(raw_candidate if raw_candidate.is_absolute() else resolved, matching_root)

    if not resolved.exists() or not resolved.is_file():
        raise JobArtifactIntegrityError("Job input artifact does not exist on disk.")

    if resolved.suffix.lower() not in SUPPORTED_FORMATS:
        raise JobArtifactSecurityError("Unsupported job artifact extension.")

    size = resolved.stat().st_size
    if size <= 0:
        raise JobArtifactIntegrityError("Job input artifact file is empty.")
    if size > max_bytes:
        raise JobArtifactSecurityError("Job input artifact exceeds maximum size limit.")

    live_sha256 = calculate_sha256_bytes_and_file(resolved)
    if not hmac.compare_digest(live_sha256.lower(), str(expected_sha256 or "").lower()):
        raise JobArtifactIntegrityError(
            "Artifact SHA-256 checksum mismatch; refusing to execute unverified input."
        )

    return resolved


def cleanup_expired_job_artifacts(
    db,
    *,
    retention_hours: float | None = None,
    artifact_root: Path | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Delete expired terminal job artifacts while protecting queued/running/retryable/scheduled files."""
    if retention_hours is None:
        try:
            retention_hours = max(
                0.0,
                float(os.getenv("JOB_ARTIFACT_RETENTION_HOURS", str(DEFAULT_ARTIFACT_RETENTION_HOURS))),
            )
        except ValueError:
            retention_hours = float(DEFAULT_ARTIFACT_RETENTION_HOURS)

    current_time = now_utc or datetime.now(timezone.utc)
    cutoff = current_time - timedelta(hours=retention_hours)
    root = get_job_artifact_root(artifact_root)

    # Paths actively needed by non-terminal jobs or any schedule definition MUST NEVER be removed
    protected_paths: set[str] = set()
    active_jobs = (
        db.query(BackgroundJob.input_artifact_path)
        .filter(BackgroundJob.job_status.in_(("queued", "scheduled", "running", "retry_wait")))
        .all()
    )
    for (p,) in active_jobs:
        if p:
            protected_paths.add(str(Path(p).resolve()))

    active_schedules = db.query(ScheduledJob.input_artifact_path).all()
    for (p,) in active_schedules:
        if p:
            protected_paths.add(str(Path(p).resolve()))

    terminal_jobs = (
        db.query(BackgroundJob)
        .filter(
            BackgroundJob.job_status.in_(("completed", "failed", "cancelled")),
            BackgroundJob.artifact_cleaned_at.is_(None),
        )
        .all()
    )

    cleaned_job_ids: list[str] = []
    skipped_protected = 0

    for job in terminal_jobs:
        terminal_ts = job.completed_at or job.cancelled_at or job.created_at
        if terminal_ts and terminal_ts.tzinfo is None:
            terminal_ts = terminal_ts.replace(tzinfo=timezone.utc)
        if terminal_ts and terminal_ts > cutoff:
            continue

        candidate = Path(job.input_artifact_path)
        try:
            resolved = candidate.resolve()
        except Exception:
            continue

        if str(resolved) in protected_paths:
            skipped_protected += 1
            continue

        if not resolved.is_relative_to(root):
            skipped_protected += 1
            continue

        if candidate.is_symlink():
            skipped_protected += 1
            continue

        if resolved.exists() and resolved.is_file():
            resolved.unlink(missing_ok=True)
            parent = resolved.parent
            if parent != root and parent.is_dir() and parent.is_relative_to(root):
                try:
                    if not any(parent.iterdir()):
                        shutil.rmtree(parent, ignore_errors=True)
                except OSError:
                    pass

        job.artifact_cleaned_at = current_time
        cleaned_job_ids.append(job.job_id)

    db.commit()
    return {
        "cleaned_count": len(cleaned_job_ids),
        "cleaned_job_ids": cleaned_job_ids,
        "skipped_protected": skipped_protected,
        "retention_hours": retention_hours,
    }
