from __future__ import annotations

from datetime import datetime, timezone
import mimetypes
from pathlib import Path
from typing import Any
from uuid import uuid4

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.database import engine
from app.models import (
    ArtifactRegistry,
    ArtifactRetentionPolicy,
    ArtifactStorageAuditLog,
    BackgroundJob,
    DataOpsRun,
    RemediationExecution,
)
from app.services.storage_backend import (
    BASE_DIR,
    VALID_ARTIFACT_TYPES,
)


SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)

VALID_ARTIFACT_STATUSES = {
    "active",
    "retained",
    "eligible_for_cleanup",
    "archived",
    "deleted",
    "missing",
    "corrupted",
    "manual_review_required",
}

VALID_INTEGRITY_STATUSES = {
    "verified",
    "unverified",
    "missing",
    "corrupted",
    "manual_review_required",
}

ALLOWED_ARTIFACT_TRANSITIONS: dict[str, set[str]] = {
    "active": {"retained", "eligible_for_cleanup", "archived", "missing", "corrupted", "manual_review_required"},
    "retained": {"eligible_for_cleanup", "archived", "missing", "corrupted", "manual_review_required"},
    "eligible_for_cleanup": {"deleted", "retained", "archived", "missing", "corrupted", "manual_review_required"},
    "archived": {"deleted", "missing", "corrupted", "manual_review_required"},
    "missing": {"manual_review_required", "deleted"},
    "corrupted": {"manual_review_required"},
    "manual_review_required": {"retained", "eligible_for_cleanup", "deleted"},
    "deleted": set(),
}


class ArtifactRegistryNotFoundError(Exception):
    """Raised when a registry entry does not exist."""


class ArtifactTransitionConflictError(Exception):
    """Raised when an invalid artifact lifecycle transition is attempted."""


def _to_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _iso_utc(dt: datetime | None) -> str | None:
    utc_dt = _to_utc(dt)
    return utc_dt.isoformat() if utc_dt is not None else None


def normalize_storage_path(raw_path: str | Path, *, base_dir: Path | None = None) -> str:
    """Return a clean POSIX path relative to base_dir when inside project, else resolved POSIX."""
    s = str(raw_path)
    # Fast-path already-normalized relative project paths without symlinks/traversal/backslashes
    if (
        "\\" not in s
        and ".." not in s
        and not s.startswith("/")
        and ":" not in s
        and s.startswith("data/")
    ):
        return s
    root = (base_dir or BASE_DIR).resolve()
    p = Path(s)
    try:
        res = p.resolve() if p.is_absolute() else (root / p).resolve()
        if res.is_relative_to(root):
            return res.relative_to(root).as_posix()
        return res.as_posix()
    except Exception:
        return s.replace("\\", "/")


def resolve_stored_path(storage_path: str, *, base_dir: Path | None = None) -> Path:
    root = (base_dir or BASE_DIR).resolve()
    p = Path(storage_path)
    return p if p.is_absolute() else (root / p)


def validate_artifact_transition(current_status: str, target_status: str) -> None:
    if current_status not in VALID_ARTIFACT_STATUSES or target_status not in VALID_ARTIFACT_STATUSES:
        raise ArtifactTransitionConflictError(
            f"Unsupported artifact lifecycle status: {current_status} -> {target_status}"
        )
    if current_status == target_status:
        return
    if target_status not in ALLOWED_ARTIFACT_TRANSITIONS.get(current_status, set()):
        raise ArtifactTransitionConflictError(
            f"Artifact transition '{current_status}' -> '{target_status}' is not permitted."
        )


def serialize_artifact(record: ArtifactRegistry) -> dict[str, Any]:
    return {
        "artifact_id": record.artifact_id,
        "artifact_name": record.artifact_name,
        "artifact_type": record.artifact_type,
        "storage_backend": record.storage_backend,
        "storage_path": normalize_storage_path(record.storage_path),
        "original_filename": record.original_filename,
        "file_extension": record.file_extension,
        "mime_type": record.mime_type,
        "file_size_bytes": record.file_size_bytes,
        "sha256_checksum": record.sha256_checksum,
        "artifact_status": record.artifact_status,
        "retention_hold": record.retention_hold,
        "source_module": record.source_module,
        "source_reference_id": record.source_reference_id,
        "related_run_id": record.related_run_id,
        "related_job_id": record.related_job_id,
        "related_execution_id": record.related_execution_id,
        "created_by": record.created_by,
        "created_at": _iso_utc(record.created_at),
        "last_accessed_at": _iso_utc(record.last_accessed_at),
        "last_verified_at": _iso_utc(record.last_verified_at),
        "retention_policy_id": record.retention_policy_id,
        "retention_expires_at": _iso_utc(record.retention_expires_at),
        "archived_at": _iso_utc(record.archived_at),
        "deleted_at": _iso_utc(record.deleted_at),
        "integrity_status": record.integrity_status,
        "metadata_json": record.metadata_json or {},
    }


def record_storage_audit(
    db,
    *,
    action: str,
    actor_id: str,
    actor_role: str | None = None,
    artifact_id: str | None = None,
    policy_id: str | None = None,
    previous_status: str | None = None,
    new_status: str | None = None,
    details: str | None = None,
    created_at: datetime | None = None,
) -> ArtifactStorageAuditLog:
    row = ArtifactStorageAuditLog(
        audit_id=f"saud-{uuid4().hex[:16]}",
        artifact_id=artifact_id,
        policy_id=policy_id,
        action=action,
        actor_id=actor_id,
        actor_role=actor_role,
        previous_status=previous_status,
        new_status=new_status,
        details=details,
        created_at=created_at or datetime.now(timezone.utc),
    )
    db.add(row)
    return row


def register_artifact(
    db,
    *,
    storage_path: str | Path,
    artifact_type: str,
    artifact_name: str | None = None,
    original_filename: str | None = None,
    file_size_bytes: int | None = None,
    sha256_checksum: str | None = None,
    artifact_status: str = "active",
    integrity_status: str = "unverified",
    source_module: str | None = None,
    source_reference_id: str | None = None,
    related_run_id: str | None = None,
    related_job_id: str | None = None,
    related_execution_id: str | None = None,
    created_by: str | None = None,
    retention_policy_id: str | None = None,
    retention_expires_at: datetime | None = None,
    archived_at: datetime | None = None,
    deleted_at: datetime | None = None,
    metadata_json: dict[str, Any] | None = None,
    base_dir: Path | None = None,
) -> ArtifactRegistry:
    """Idempotently register an artifact by normalized storage_path without moving physical files."""
    if artifact_type not in VALID_ARTIFACT_TYPES:
        raise ValueError(f"Unsupported artifact_type: {artifact_type}")
    if artifact_status not in VALID_ARTIFACT_STATUSES:
        raise ValueError(f"Unsupported artifact_status: {artifact_status}")
    if integrity_status not in VALID_INTEGRITY_STATUSES:
        raise ValueError(f"Unsupported integrity_status: {integrity_status}")

    norm_path = normalize_storage_path(storage_path, base_dir=base_dir)
    existing = (
        db.query(ArtifactRegistry)
        .filter(ArtifactRegistry.storage_path == norm_path)
        .first()
    )
    if existing is not None:
        return existing

    name = artifact_name or Path(norm_path).name
    ext = Path(name).suffix.lower() or None
    mime = mimetypes.guess_type(name)[0]

    # Guard FK links cleanly against existing DB rows
    valid_run = (
        related_run_id
        if related_run_id and db.query(DataOpsRun.run_id).filter(DataOpsRun.run_id == related_run_id).first()
        else None
    )
    valid_job = (
        related_job_id
        if related_job_id and db.query(BackgroundJob.job_id).filter(BackgroundJob.job_id == related_job_id).first()
        else None
    )
    valid_exec = (
        related_execution_id
        if related_execution_id
        and db.query(RemediationExecution.execution_id)
        .filter(RemediationExecution.execution_id == related_execution_id)
        .first()
        else None
    )
    valid_policy = (
        retention_policy_id
        if retention_policy_id
        and db.query(ArtifactRetentionPolicy.policy_id)
        .filter(ArtifactRetentionPolicy.policy_id == retention_policy_id)
        .first()
        else None
    )

    now_utc = datetime.now(timezone.utc)
    rec = ArtifactRegistry(
        artifact_id=f"art-{uuid4().hex[:16]}",
        artifact_name=name[:255],
        artifact_type=artifact_type,
        storage_backend="local_filesystem",
        storage_path=norm_path,
        original_filename=(original_filename or name)[:255],
        file_extension=ext[:20] if ext else None,
        mime_type=mime,
        file_size_bytes=file_size_bytes,
        sha256_checksum=sha256_checksum,
        artifact_status=artifact_status,
        source_module=source_module,
        source_reference_id=source_reference_id,
        related_run_id=valid_run,
        related_job_id=valid_job,
        related_execution_id=valid_exec,
        created_by=created_by,
        created_at=now_utc,
        last_verified_at=now_utc if integrity_status == "verified" else None,
        retention_policy_id=valid_policy,
        retention_expires_at=_to_utc(retention_expires_at),
        archived_at=_to_utc(archived_at),
        deleted_at=_to_utc(deleted_at),
        integrity_status=integrity_status,
        metadata_json=metadata_json or {},
    )
    db.add(rec)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        found = (
            db.query(ArtifactRegistry)
            .filter(ArtifactRegistry.storage_path == norm_path)
            .first()
        )
        if found is not None:
            return found
        raise
    return rec
