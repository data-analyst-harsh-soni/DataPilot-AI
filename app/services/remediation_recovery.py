from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hmac
import os
from pathlib import Path
import shutil
from typing import Any
from uuid import uuid4

from app.models import (
    DataOpsRun,
    RemediationArtifactLifecycleAuditLog,
    RemediationExecution,
    RemediationExecutionAuditLog,
)
from sqlalchemy import inspect as sa_inspect
from app.services import remediation_executor, remediation_preview
from app.services.file_loader import SUPPORTED_FORMATS, load_dataset


# When None, delegates to remediation_executor.SessionLocal so Phase 8.5/8.6 test fixtures share sessions cleanly.
SessionLocal: Any = None

BASE_DIR = Path(__file__).resolve().parents[2]
DEFAULT_STAGING_ROOT = BASE_DIR / "data" / "remediation_staging"
DEFAULT_ARCHIVE_ROOT = BASE_DIR / "data" / "remediation_archive"
FORBIDDEN_DIRS = (
    BASE_DIR / "data" / "raw",
    BASE_DIR / "data" / "uploads",
)

VALID_LIFECYCLE_STATUSES = {
    "available",
    "archived",
    "discarded",
    "missing",
    "corrupted",
    "manual_review_required",
}
DEFAULT_STAGING_RETENTION_DAYS = 14
DEFAULT_ARCHIVE_RETENTION_DAYS = 90
DEFAULT_MAX_ARTIFACT_SIZE_MB = 50.0
DEFAULT_RUNNING_STALE_SECONDS = 300


class RecoveryNotFoundError(Exception):
    """Raised when the requested execution record does not exist."""


class ArtifactPathError(Exception):
    """Raised when an artifact path fails directory, ownership, or traversal validation."""


class ArtifactIntegrityError(Exception):
    """Raised when an artifact file is missing or fails SHA-256 verification."""


class LifecycleConflictError(Exception):
    """Raised when a lifecycle transition or archive target conflicts with existing state."""


def _get_db_session():
    factory = SessionLocal if SessionLocal is not None else remediation_executor.SessionLocal
    return factory()


def _staging_root(override: Path | None = None) -> Path:
    root = (override or remediation_executor.DEFAULT_STAGING_ROOT).resolve()
    for forbidden in FORBIDDEN_DIRS:
        f_res = forbidden.resolve()
        if root == f_res or root.is_relative_to(f_res):
            raise ArtifactPathError("Staging root cannot reside inside raw or upload directories.")
    return root


def _archive_root(override: Path | None = None) -> Path:
    root = (override or DEFAULT_ARCHIVE_ROOT).resolve()
    for forbidden in FORBIDDEN_DIRS:
        f_res = forbidden.resolve()
        if root == f_res or root.is_relative_to(f_res):
            raise ArtifactPathError("Archive root cannot reside inside raw or upload directories.")
    return root


def _get_retention_config() -> dict[str, Any]:
    def _pos_int(env_key: str, default: int) -> int:
        try:
            return max(1, int(os.getenv(env_key, str(default))))
        except ValueError:
            return default

    def _pos_float(env_key: str, default: float) -> float:
        try:
            val = float(os.getenv(env_key, str(default)))
            return val if val > 0 else default
        except ValueError:
            return default

    return {
        "staging_retention_days": _pos_int(
            "REMEDIATION_STAGING_RETENTION_DAYS", DEFAULT_STAGING_RETENTION_DAYS
        ),
        "archive_retention_days": _pos_int(
            "REMEDIATION_ARCHIVE_RETENTION_DAYS", DEFAULT_ARCHIVE_RETENTION_DAYS
        ),
        "max_artifact_size_mb": _pos_float(
            "REMEDIATION_MAX_ARTIFACT_SIZE_MB", DEFAULT_MAX_ARTIFACT_SIZE_MB
        ),
    }


def _resolve_owned_artifact_path(
    stored_path: str | None,
    *,
    execution_id: str,
    allowed_root: Path,
) -> Path:
    if not isinstance(stored_path, str) or not stored_path.strip():
        raise ArtifactPathError("Artifact path metadata is empty or unavailable.")

    candidate = Path(stored_path.strip())
    if ".." in candidate.parts:
        raise ArtifactPathError("Path traversal segments are not permitted in artifact paths.")

    resolved = (BASE_DIR / candidate).resolve() if not candidate.is_absolute() else candidate.resolve()
    root_resolved = allowed_root.resolve()

    if not resolved.is_relative_to(root_resolved):
        raise ArtifactPathError("Resolved artifact path is outside the authorized root directory.")

    for forbidden in FORBIDDEN_DIRS:
        f_res = forbidden.resolve()
        if resolved == f_res or resolved.is_relative_to(f_res):
            raise ArtifactPathError("Artifact path cannot target raw or upload directories.")

    if not resolved.name.startswith(f"{execution_id}_"):
        raise ArtifactPathError(
            "Artifact ownership verification failed: filename does not belong to execution."
        )

    if resolved.suffix.lower() not in SUPPORTED_FORMATS:
        raise ArtifactPathError(f"Unsupported artifact extension: {resolved.suffix.lower()}")

    return resolved


def _format_stored_path(path: Path) -> str:
    resolved = path.resolve()
    base_resolved = BASE_DIR.resolve()
    if resolved.is_relative_to(base_resolved):
        return resolved.relative_to(base_resolved).as_posix()
    return str(resolved)


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _serialize_lifecycle_audit(entry: RemediationArtifactLifecycleAuditLog) -> dict[str, Any]:
    return {
        "audit_id": entry.audit_id,
        "execution_id": entry.execution_id,
        "action": entry.action,
        "actor_id": entry.actor_id,
        "actor_role": entry.actor_role,
        "previous_lifecycle_status": entry.previous_lifecycle_status,
        "new_lifecycle_status": entry.new_lifecycle_status,
        "recovery_status": entry.recovery_status,
        "artifact_path": entry.artifact_path,
        "artifact_sha256": entry.artifact_sha256,
        "details": entry.details,
        "created_at": entry.created_at.isoformat() if entry.created_at else None,
    }


def verify_artifact_integrity(
    file_path: Path,
    expected_sha256: str | None,
    *,
    execution_id: str,
    allowed_root: Path,
) -> dict[str, Any]:
    """Verify path boundary, ownership, size limit, existence, and SHA-256 checksum."""
    resolved = _resolve_owned_artifact_path(
        str(file_path),
        execution_id=execution_id,
        allowed_root=allowed_root,
    )
    if not resolved.exists() or not resolved.is_file():
        return {
            "valid": False,
            "status": "missing",
            "path": resolved,
            "actual_sha256": None,
            "reason": "Artifact file does not exist on disk.",
        }

    max_mb = _get_retention_config()["max_artifact_size_mb"]
    max_bytes = int(max_mb * 1024 * 1024)
    if resolved.stat().st_size > max_bytes:
        return {
            "valid": False,
            "status": "corrupted",
            "path": resolved,
            "actual_sha256": None,
            "reason": f"Artifact exceeds maximum allowed size ({max_mb} MB).",
        }

    actual_sha = remediation_executor.calculate_artifact_sha256(resolved)
    if not expected_sha256 or not hmac.compare_digest(actual_sha, expected_sha256.strip().lower()):
        return {
            "valid": False,
            "status": "corrupted",
            "path": resolved,
            "actual_sha256": actual_sha,
            "reason": "Artifact SHA-256 checksum does not match recorded execution metadata.",
        }

    return {
        "valid": True,
        "status": "verified",
        "path": resolved,
        "actual_sha256": actual_sha,
        "reason": None,
    }


def _find_temp_files_for_execution(staging_root: Path, execution_id: str) -> list[Path]:
    if not staging_root.exists():
        return []
    matches: list[Path] = []
    prefix = f".tmp_{execution_id}"
    for entry in sorted(staging_root.iterdir()):
        if entry.is_file() and entry.name.startswith(prefix):
            matches.append(entry.resolve())
    return matches


def _find_published_files_for_execution(directory: Path, execution_id: str) -> list[Path]:
    if not directory.exists():
        return []
    matches: list[Path] = []
    prefix = f"{execution_id}_"
    for entry in sorted(directory.iterdir()):
        if entry.is_file() and entry.name.startswith(prefix):
            matches.append(entry.resolve())
    return matches


def inspect_execution_artifact(
    execution_id: str,
    *,
    staging_root: Path | None = None,
    archive_root: Path | None = None,
) -> dict[str, Any]:
    """Read-only inspection of a Phase 8.5 execution artifact on disk and in DB."""
    stg_dir = _staging_root(staging_root)
    arc_dir = _archive_root(archive_root)

    db = _get_db_session()
    try:
        record = (
            db.query(RemediationExecution)
            .filter(RemediationExecution.execution_id == execution_id)
            .first()
        )
        if not record:
            raise RecoveryNotFoundError(f"Execution record not found: {execution_id}")

        stored_staging = record.staging_artifact_path
        stored_archive = record.archived_artifact_path
        lifecycle = record.artifact_lifecycle_status or (
            "available" if record.execution_status == "completed" and stored_staging else None
        )

        staging_check = None
        if stored_staging and lifecycle not in {"discarded", "archived"}:
            staging_check = verify_artifact_integrity(
                Path(stored_staging),
                record.staging_sha256,
                execution_id=execution_id,
                allowed_root=stg_dir,
            )

        archive_check = None
        if stored_archive:
            archive_check = verify_artifact_integrity(
                Path(stored_archive),
                record.archived_sha256,
                execution_id=execution_id,
                allowed_root=arc_dir,
            )

        return {
            "execution": remediation_executor._serialize_execution(record),
            "effective_lifecycle_status": lifecycle,
            "staging_check": (
                {
                    "valid": staging_check["valid"],
                    "status": staging_check["status"],
                    "actual_sha256": staging_check["actual_sha256"],
                    "reason": staging_check["reason"],
                }
                if staging_check
                else None
            ),
            "archive_check": (
                {
                    "valid": archive_check["valid"],
                    "status": archive_check["status"],
                    "actual_sha256": archive_check["actual_sha256"],
                    "reason": archive_check["reason"],
                }
                if archive_check
                else None
            ),
            "temp_files_present": [p.name for p in _find_temp_files_for_execution(stg_dir, execution_id)],
        }
    finally:
        db.close()


def compare_source_and_staging(
    execution_id: str,
    *,
    max_changed_rows: int = 50,
    max_changed_cells: int = 200,
    allowed_data_dirs: tuple[Path, ...] | None = None,
    staging_root: Path | None = None,
    archive_root: Path | None = None,
) -> dict[str, Any]:
    """Read-only comparison of original source artifact vs completed staging/archived artifact."""
    stg_dir = _staging_root(staging_root)
    arc_dir = _archive_root(archive_root)
    effective_allowed_dirs = (
        remediation_preview.DEFAULT_ALLOWED_DATA_DIRS
        if allowed_data_dirs is None
        else allowed_data_dirs
    )

    db = _get_db_session()
    try:
        record = (
            db.query(RemediationExecution)
            .filter(RemediationExecution.execution_id == execution_id)
            .first()
        )
        if not record:
            raise RecoveryNotFoundError(f"Execution record not found: {execution_id}")

        if record.execution_status != "completed":
            raise LifecycleConflictError(
                f"Cannot compare artifacts for execution '{execution_id}' in status '{record.execution_status}'."
            )

        lifecycle = record.artifact_lifecycle_status or "available"
        if lifecycle == "discarded":
            raise ArtifactIntegrityError(
                f"Staging artifact for execution '{execution_id}' has been discarded."
            )

        # Select active target artifact: staging copy if available, else verified archived copy
        if lifecycle == "archived" and record.archived_artifact_path:
            target_check = verify_artifact_integrity(
                Path(record.archived_artifact_path),
                record.archived_sha256,
                execution_id=execution_id,
                allowed_root=arc_dir,
            )
            artifact_location = "archive"
        else:
            if not record.staging_artifact_path:
                raise ArtifactIntegrityError("Staging artifact path is missing.")
            target_check = verify_artifact_integrity(
                Path(record.staging_artifact_path),
                record.staging_sha256,
                execution_id=execution_id,
                allowed_root=stg_dir,
            )
            artifact_location = "staging"

        if not target_check["valid"]:
            raise ArtifactIntegrityError(
                target_check["reason"] or "Target staging/archived artifact failed integrity verification."
            )

        run_row = db.query(DataOpsRun.result).filter(DataOpsRun.run_id == record.run_id).first()
        run_result = run_row[0] if run_row else None
        exec_meta = {
            "execution_id": record.execution_id,
            "approval_id": record.approval_id,
            "run_id": record.run_id,
            "dataset": record.dataset,
            "schema_name": record.schema_name,
            "source_sha256": record.source_sha256,
            "recorded_target_sha256": (
                record.archived_sha256 if artifact_location == "archive" else record.staging_sha256
            ),
        }
    finally:
        db.close()

    try:
        src_path, err_status, err_msg = remediation_preview._resolve_trusted_artifact(
            run_id=str(exec_meta["run_id"]),
            dataset=exec_meta["dataset"],
            run_result=run_result,
            allowed_data_dirs=effective_allowed_dirs,
            max_file_size_bytes=remediation_preview.DEFAULT_MAX_FILE_SIZE_BYTES,
        )
    except remediation_preview.ArtifactSecurityError as exc:
        raise ArtifactPathError(f"Source artifact verification failed: {exc}") from exc

    if src_path is None:
        raise ArtifactIntegrityError(err_msg or f"Source artifact unavailable ({err_status}).")

    live_source_sha = remediation_executor.calculate_artifact_sha256(src_path)
    if exec_meta["source_sha256"] and not hmac.compare_digest(
        live_source_sha, exec_meta["source_sha256"]
    ):
        raise ArtifactIntegrityError(
            "Source artifact SHA-256 no longer matches the recorded execution source SHA-256."
        )

    source_df = load_dataset(str(src_path))
    staged_df = load_dataset(str(target_check["path"]))

    diff = remediation_preview._compute_dataframe_diff(
        original_df=source_df,
        preview_df=staged_df,
        max_changed_rows=max_changed_rows,
        max_changed_cells=max_changed_cells,
    )

    return {
        "execution_id": exec_meta["execution_id"],
        "approval_id": exec_meta["approval_id"],
        "run_id": exec_meta["run_id"],
        "dataset": exec_meta["dataset"],
        "schema_name": exec_meta["schema_name"],
        "artifact_location": artifact_location,
        "artifact_integrity_status": "verified",
        "source_sha256": live_source_sha,
        "staging_sha256": target_check["actual_sha256"],
        "source_row_count": diff["original_row_count"],
        "staging_row_count": diff["preview_row_count"],
        "source_column_count": diff["original_column_count"],
        "staging_column_count": diff["preview_column_count"],
        "changed_row_count": diff["changed_row_count"],
        "changed_cell_count": diff["changed_cell_count"],
        "added_row_count": diff["added_row_count"],
        "removed_row_count": diff["removed_row_count"],
        "affected_columns": diff["affected_columns"],
        "sample_diffs": diff["sample_diffs"],
        "truncated": diff["truncated"],
        "source_modified": False,
        "staging_modified": False,
    }


def discard_staging_artifact(
    execution_id: str,
    *,
    actor_id: str,
    actor_role: str | None = None,
    reason: str | None = None,
    staging_root: Path | None = None,
) -> dict[str, Any]:
    """Controlled discard of a completed staging artifact with immutable lifecycle audit."""
    clean_actor = actor_id.strip() if isinstance(actor_id, str) else ""
    if not clean_actor:
        raise ValueError("Verified actor identity is required.")

    stg_dir = _staging_root(staging_root)
    clean_reason = reason.strip() if isinstance(reason, str) and reason.strip() else "Discarded staging artifact."

    db = _get_db_session()
    try:
        record = (
            db.query(RemediationExecution)
            .filter(RemediationExecution.execution_id == execution_id)
            .first()
        )
        if not record:
            raise RecoveryNotFoundError(f"Execution record not found: {execution_id}")

        prev_lifecycle = record.artifact_lifecycle_status or (
            "available" if record.execution_status == "completed" and record.staging_artifact_path else None
        )

        # Idempotent repeated discard handling
        if prev_lifecycle == "discarded":
            result = remediation_executor._serialize_execution(record)
            result["already_discarded"] = True
            return result

        if record.execution_status != "completed":
            raise LifecycleConflictError(
                f"Cannot discard staging artifact for execution '{execution_id}' in status '{record.execution_status}'."
            )

        if prev_lifecycle == "archived":
            raise LifecycleConflictError(
                f"Staging artifact for execution '{execution_id}' was already moved to archive."
            )

        if not record.staging_artifact_path:
            raise ArtifactIntegrityError("Staging artifact path is missing.")

        integrity = verify_artifact_integrity(
            Path(record.staging_artifact_path),
            record.staging_sha256,
            execution_id=execution_id,
            allowed_root=stg_dir,
        )
        if not integrity["valid"]:
            raise ArtifactIntegrityError(
                integrity["reason"] or "Staging artifact failed checksum verification before discard."
            )

        target_path: Path = integrity["path"]
        now_utc = datetime.now(timezone.utc)

        audit_row = RemediationArtifactLifecycleAuditLog(
            audit_id=f"lcaud-{uuid4().hex[:24]}",
            execution_id=execution_id,
            action="discard_staging_artifact",
            actor_id=clean_actor,
            actor_role=actor_role,
            previous_lifecycle_status=prev_lifecycle,
            new_lifecycle_status="discarded",
            recovery_status=record.recovery_status,
            artifact_path=record.staging_artifact_path,
            artifact_sha256=integrity["actual_sha256"],
            details=clean_reason,
            created_at=now_utc,
        )

        db.query(RemediationExecution).filter(
            RemediationExecution.execution_id == execution_id
        ).update(
            {
                RemediationExecution.artifact_lifecycle_status: "discarded",
                RemediationExecution.discarded_at: now_utc,
            },
            synchronize_session=False,
        )
        db.add(audit_row)
        db.commit()

        # Remove staging file only after DB commit + audit log succeed
        target_path.unlink(missing_ok=True)

        refreshed = (
            db.query(RemediationExecution)
            .filter(RemediationExecution.execution_id == execution_id)
            .first()
        )
        result = remediation_executor._serialize_execution(refreshed)
        result["already_discarded"] = False
        return result
    except (RecoveryNotFoundError, LifecycleConflictError, ArtifactPathError, ArtifactIntegrityError):
        db.rollback()
        raise
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def archive_staging_artifact(
    execution_id: str,
    *,
    actor_id: str,
    actor_role: str | None = None,
    reason: str | None = None,
    staging_root: Path | None = None,
    archive_root: Path | None = None,
) -> dict[str, Any]:
    """Copy and verify staging artifact into data/remediation_archive/, then retire staging copy."""
    clean_actor = actor_id.strip() if isinstance(actor_id, str) else ""
    if not clean_actor:
        raise ValueError("Verified actor identity is required.")

    stg_dir = _staging_root(staging_root)
    arc_dir = _archive_root(archive_root)
    arc_dir.mkdir(parents=True, exist_ok=True)
    clean_reason = reason.strip() if isinstance(reason, str) and reason.strip() else "Archived staging artifact."

    db = _get_db_session()
    tmp_archive: Path | None = None
    final_archive: Path | None = None
    moved_archive = False
    try:
        record = (
            db.query(RemediationExecution)
            .filter(RemediationExecution.execution_id == execution_id)
            .first()
        )
        if not record:
            raise RecoveryNotFoundError(f"Execution record not found: {execution_id}")

        prev_lifecycle = record.artifact_lifecycle_status or (
            "available" if record.execution_status == "completed" and record.staging_artifact_path else None
        )

        if prev_lifecycle == "archived":
            result = remediation_executor._serialize_execution(record)
            result["already_archived"] = True
            return result

        if record.execution_status != "completed":
            raise LifecycleConflictError(
                f"Cannot archive staging artifact for execution '{execution_id}' in status '{record.execution_status}'."
            )

        if prev_lifecycle not in {None, "available"}:
            raise LifecycleConflictError(
                f"Cannot archive execution '{execution_id}' from lifecycle status '{prev_lifecycle}'."
            )

        if not record.staging_artifact_path:
            raise ArtifactIntegrityError("Staging artifact path is missing.")

        stg_check = verify_artifact_integrity(
            Path(record.staging_artifact_path),
            record.staging_sha256,
            execution_id=execution_id,
            allowed_root=stg_dir,
        )
        if not stg_check["valid"]:
            raise ArtifactIntegrityError(
                stg_check["reason"] or "Staging artifact failed SHA-256 verification before archival."
            )

        stg_path: Path = stg_check["path"]
        final_archive = (arc_dir / stg_path.name).resolve()
        if not final_archive.is_relative_to(arc_dir.resolve()):
            raise ArtifactPathError("Resolved archive destination escaped archive root.")
        if final_archive.exists():
            raise LifecycleConflictError(
                f"Archive artifact already exists and will not be overwritten: {final_archive.name}"
            )

        tmp_archive = (arc_dir / f".tmp_arch_{stg_path.name}").resolve()
        with stg_path.open("rb") as src_fh, tmp_archive.open("wb") as dst_fh:
            shutil.copyfileobj(src_fh, dst_fh)
            dst_fh.flush()
            os.fsync(dst_fh.fileno())

        archived_sha = remediation_executor.calculate_artifact_sha256(tmp_archive)
        if not hmac.compare_digest(archived_sha, stg_check["actual_sha256"]):
            raise ArtifactIntegrityError(
                "Archived copy SHA-256 does not match staging artifact SHA-256."
            )

        os.replace(tmp_archive, final_archive)
        moved_archive = True

        now_utc = datetime.now(timezone.utc)
        retention_days = _get_retention_config()["archive_retention_days"]
        archive_expires = now_utc + timedelta(days=retention_days)
        stored_archive_path = _format_stored_path(final_archive)

        audit_row = RemediationArtifactLifecycleAuditLog(
            audit_id=f"lcaud-{uuid4().hex[:24]}",
            execution_id=execution_id,
            action="archive_staging_artifact",
            actor_id=clean_actor,
            actor_role=actor_role,
            previous_lifecycle_status=prev_lifecycle,
            new_lifecycle_status="archived",
            recovery_status=record.recovery_status,
            artifact_path=stored_archive_path,
            artifact_sha256=archived_sha,
            details=clean_reason,
            created_at=now_utc,
        )

        db.query(RemediationExecution).filter(
            RemediationExecution.execution_id == execution_id
        ).update(
            {
                RemediationExecution.artifact_lifecycle_status: "archived",
                RemediationExecution.archived_artifact_path: stored_archive_path,
                RemediationExecution.archived_sha256: archived_sha,
                RemediationExecution.archived_at: now_utc,
                RemediationExecution.retention_expires_at: archive_expires,
            },
            synchronize_session=False,
        )
        db.add(audit_row)
        db.commit()

        # Only retire staging copy after DB + audit commit succeeds
        stg_path.unlink(missing_ok=True)

        refreshed = (
            db.query(RemediationExecution)
            .filter(RemediationExecution.execution_id == execution_id)
            .first()
        )
        result = remediation_executor._serialize_execution(refreshed)
        result["already_archived"] = False
        return result
    except Exception:
        db.rollback()
        if moved_archive and final_archive is not None and final_archive.exists():
            final_archive.unlink(missing_ok=True)
        if tmp_archive is not None and tmp_archive.exists():
            tmp_archive.unlink(missing_ok=True)
        raise
    finally:
        db.close()


def inspect_recovery_state(
    execution_id: str,
    *,
    staging_root: Path | None = None,
    archive_root: Path | None = None,
    stale_seconds: int = DEFAULT_RUNNING_STALE_SECONDS,
) -> dict[str, Any]:
    """Read-only inspection of DB execution state vs filesystem temp/staging/archive state."""
    stg_dir = _staging_root(staging_root)
    arc_dir = _archive_root(archive_root)

    db = _get_db_session()
    try:
        record = (
            db.query(RemediationExecution)
            .filter(RemediationExecution.execution_id == execution_id)
            .first()
        )
        if not record:
            raise RecoveryNotFoundError(f"Execution record not found: {execution_id}")

        temp_files = _find_temp_files_for_execution(stg_dir, execution_id)
        staging_files = _find_published_files_for_execution(stg_dir, execution_id)
        archive_files = _find_published_files_for_execution(arc_dir, execution_id)

        now_utc = datetime.now(timezone.utc)
        ref_time = _as_utc(record.execution_started_at or record.created_at)
        age_seconds = (now_utc - ref_time).total_seconds() if ref_time else 0.0
        is_stale = age_seconds >= stale_seconds

        lifecycle = record.artifact_lifecycle_status or (
            "available" if record.execution_status == "completed" and record.staging_artifact_path else None
        )

        assessment: str
        recommended_action: str
        proposed_execution_status = record.execution_status
        proposed_lifecycle_status = lifecycle
        proposed_recovery_status = record.recovery_status or "none"
        computed_sha: str | None = None

        if record.execution_status == "completed":
            if lifecycle in {"discarded", "archived"}:
                if lifecycle == "archived" and record.archived_artifact_path:
                    arc_check = verify_artifact_integrity(
                        Path(record.archived_artifact_path),
                        record.archived_sha256,
                        execution_id=execution_id,
                        allowed_root=arc_dir,
                    )
                    if arc_check["valid"]:
                        assessment = "archived_intact"
                        recommended_action = "none"
                        proposed_recovery_status = "verified_intact"
                        computed_sha = arc_check["actual_sha256"]
                    else:
                        assessment = "archived_corrupted_or_missing"
                        recommended_action = "manual_review"
                        proposed_lifecycle_status = arc_check["status"]
                        proposed_recovery_status = "manual_review_required"
                        computed_sha = arc_check["actual_sha256"]
                else:
                    assessment = "discarded_clean"
                    recommended_action = "none"
                    proposed_recovery_status = "verified_intact"
            else:
                if not record.staging_artifact_path:
                    assessment = "missing_staging_metadata"
                    recommended_action = "manual_review"
                    proposed_lifecycle_status = "missing"
                    proposed_recovery_status = "manual_review_required"
                else:
                    chk = verify_artifact_integrity(
                        Path(record.staging_artifact_path),
                        record.staging_sha256,
                        execution_id=execution_id,
                        allowed_root=stg_dir,
                    )
                    computed_sha = chk["actual_sha256"]
                    if chk["valid"]:
                        assessment = "completed_intact"
                        recommended_action = "cleanup_temp" if temp_files else "none"
                        proposed_lifecycle_status = "available"
                        proposed_recovery_status = "cleaned_orphaned_temp" if temp_files else "verified_intact"
                    else:
                        assessment = f"completed_artifact_{chk['status']}"
                        recommended_action = "manual_review"
                        proposed_lifecycle_status = chk["status"]
                        proposed_recovery_status = "manual_review_required"

        elif record.execution_status == "failed":
            assessment = "failed_with_temp" if temp_files else "failed_clean"
            recommended_action = "cleanup_temp" if temp_files else "none"
            proposed_recovery_status = "cleaned_orphaned_temp" if temp_files else "verified_failed"

        elif record.execution_status in {"pending", "running"}:
            if staging_files:
                # Ambiguous state: published file exists on disk while DB did not commit completed
                computed_sha = remediation_executor.calculate_artifact_sha256(staging_files[0])
                assessment = "uncommitted_published_artifact_detected"
                recommended_action = "manual_review"
                proposed_lifecycle_status = "manual_review_required"
                proposed_recovery_status = "manual_review_required"
            elif temp_files:
                computed_sha = remediation_executor.calculate_artifact_sha256(temp_files[0])
                if is_stale or record.execution_status == "pending":
                    assessment = "interrupted_temp_artifact_present"
                    recommended_action = "cleanup_temp_and_mark_failed"
                    proposed_execution_status = "failed"
                    proposed_lifecycle_status = "discarded"
                    proposed_recovery_status = "recovered_incomplete"
                else:
                    assessment = "recent_running_with_temp"
                    recommended_action = "manual_review"
                    proposed_recovery_status = "manual_review_required"
            else:
                if is_stale:
                    assessment = "stale_interrupted_no_artifacts"
                    recommended_action = "mark_failed_missing"
                    proposed_execution_status = "failed"
                    proposed_lifecycle_status = "missing"
                    proposed_recovery_status = "recovered_failed"
                else:
                    assessment = "recent_active_execution"
                    recommended_action = "wait_or_manual_review"
                    proposed_recovery_status = "manual_review_required"
        else:
            assessment = f"status_{record.execution_status}"
            recommended_action = "manual_review"
            proposed_recovery_status = "manual_review_required"

        return {
            "execution_id": execution_id,
            "db_execution_status": record.execution_status,
            "db_lifecycle_status": lifecycle,
            "assessment": assessment,
            "recommended_action": recommended_action,
            "proposed_execution_status": proposed_execution_status,
            "proposed_lifecycle_status": proposed_lifecycle_status,
            "proposed_recovery_status": proposed_recovery_status,
            "temp_files_found": [p.name for p in temp_files],
            "staging_files_found": [p.name for p in staging_files],
            "archive_files_found": [p.name for p in archive_files],
            "recomputed_sha256": computed_sha,
            "age_seconds": round(age_seconds, 2),
            "is_stale": is_stale,
            "remediation_reexecuted": False,
        }
    finally:
        db.close()


def recover_interrupted_execution(
    execution_id: str,
    *,
    actor_id: str,
    actor_role: str | None = None,
    force_stale: bool = False,
    staging_root: Path | None = None,
    archive_root: Path | None = None,
    stale_seconds: int = DEFAULT_RUNNING_STALE_SECONDS,
) -> dict[str, Any]:
    """Reconcile filesystem vs DB state for an execution without ever re-executing remediation."""
    clean_actor = actor_id.strip() if isinstance(actor_id, str) else ""
    if not clean_actor:
        raise ValueError("Verified actor identity is required.")

    stg_dir = _staging_root(staging_root)
    arc_dir = _archive_root(archive_root)
    inspection = inspect_recovery_state(
        execution_id,
        staging_root=stg_dir,
        archive_root=arc_dir,
        stale_seconds=0 if force_stale else stale_seconds,
    )

    temp_files = _find_temp_files_for_execution(stg_dir, execution_id)
    now_utc = datetime.now(timezone.utc)

    db = _get_db_session()
    try:
        record = (
            db.query(RemediationExecution)
            .filter(RemediationExecution.execution_id == execution_id)
            .first()
        )
        if not record:
            raise RecoveryNotFoundError(f"Execution record not found: {execution_id}")

        action_taken = inspection["recommended_action"]
        updates: dict[Any, Any] = {
            RemediationExecution.artifact_lifecycle_status: inspection["proposed_lifecycle_status"],
            RemediationExecution.recovery_status: inspection["proposed_recovery_status"],
        }

        if inspection["proposed_execution_status"] != record.execution_status:
            # Only non-terminal pending/running -> failed is ever transitioned; completed historical status stays intact.
            if record.execution_status in {"pending", "running"}:
                updates[RemediationExecution.execution_status] = inspection["proposed_execution_status"]
                updates[RemediationExecution.execution_completed_at] = now_utc
                updates[RemediationExecution.error_summary] = (
                    f"Recovered interrupted execution ({inspection['assessment']})."
                )

        if action_taken in {"cleanup_temp", "cleanup_temp_and_mark_failed"}:
            for tmp_file in temp_files:
                tmp_file.unlink(missing_ok=True)

        audit_row = RemediationArtifactLifecycleAuditLog(
            audit_id=f"lcaud-{uuid4().hex[:24]}",
            execution_id=execution_id,
            action="recover_execution",
            actor_id=clean_actor,
            actor_role=actor_role,
            previous_lifecycle_status=inspection["db_lifecycle_status"],
            new_lifecycle_status=inspection["proposed_lifecycle_status"],
            recovery_status=inspection["proposed_recovery_status"],
            artifact_path=record.staging_artifact_path or record.archived_artifact_path,
            artifact_sha256=inspection["recomputed_sha256"],
            details=(
                f"Recovery assessment={inspection['assessment']}; "
                f"action={action_taken}; temp_cleaned={len(temp_files) if action_taken.startswith('cleanup_temp') else 0}"
            ),
            created_at=now_utc,
        )

        db.query(RemediationExecution).filter(
            RemediationExecution.execution_id == execution_id
        ).update(updates, synchronize_session=False)
        db.add(audit_row)
        db.commit()

        refreshed = (
            db.query(RemediationExecution)
            .filter(RemediationExecution.execution_id == execution_id)
            .first()
        )
        return {
            "execution": remediation_executor._serialize_execution(refreshed),
            "inspection": inspection,
            "recovery_audit": _serialize_lifecycle_audit(audit_row),
            "remediation_reexecuted": False,
        }
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def cleanup_expired_staging_artifacts(
    *,
    actor_id: str,
    actor_role: str | None = None,
    dry_run: bool = True,
    now_override: datetime | None = None,
    staging_root: Path | None = None,
    archive_root: Path | None = None,
) -> dict[str, Any]:
    """Preview or execute retention cleanup strictly inside staging and archive directories."""
    clean_actor = actor_id.strip() if isinstance(actor_id, str) else ""
    if not clean_actor:
        raise ValueError("Verified actor identity is required.")

    cfg = _get_retention_config()
    stg_dir = _staging_root(staging_root)
    arc_dir = _archive_root(archive_root)
    now_utc = _as_utc(now_override) or datetime.now(timezone.utc)

    db = _get_db_session()
    try:
        executions = db.query(RemediationExecution).order_by(RemediationExecution.id.asc()).all()
        active_exec_ids = {
            e.execution_id for e in executions if e.execution_status in {"pending", "running"}
        }

        eligible_items: list[dict[str, Any]] = []
        skipped_active_count = 0
        deleted_count = 0

        for rec in executions:
            if rec.execution_id in active_exec_ids:
                skipped_active_count += 1
                continue

            lifecycle = rec.artifact_lifecycle_status or (
                "available" if rec.execution_status == "completed" and rec.staging_artifact_path else None
            )

            # 1. Expired staging artifacts (not yet discarded/archived)
            if lifecycle not in {"discarded", "archived"} and rec.staging_artifact_path:
                expires_at = _as_utc(rec.retention_expires_at)
                if expires_at is not None and expires_at <= now_utc:
                    try:
                        path = _resolve_owned_artifact_path(
                            rec.staging_artifact_path,
                            execution_id=rec.execution_id,
                            allowed_root=stg_dir,
                        )
                    except ArtifactPathError:
                        path = None
                    if path is not None and path.exists():
                        eligible_items.append({
                            "location": "staging",
                            "execution_id": rec.execution_id,
                            "artifact_name": path.name,
                            "retention_expires_at": expires_at.isoformat(),
                            "sha256": rec.staging_sha256,
                            "previous_lifecycle_status": lifecycle,
                            "resolved_path": path,
                        })

            # 2. Expired archived artifacts
            elif lifecycle == "archived" and rec.archived_artifact_path:
                expires_at = _as_utc(rec.retention_expires_at)
                if expires_at is None and rec.archived_at is not None:
                    expires_at = _as_utc(rec.archived_at) + timedelta(
                        days=cfg["archive_retention_days"]
                    )
                if expires_at is not None and expires_at <= now_utc:
                    try:
                        path = _resolve_owned_artifact_path(
                            rec.archived_artifact_path,
                            execution_id=rec.execution_id,
                            allowed_root=arc_dir,
                        )
                    except ArtifactPathError:
                        path = None
                    if path is not None and path.exists():
                        eligible_items.append({
                            "location": "archive",
                            "execution_id": rec.execution_id,
                            "artifact_name": path.name,
                            "retention_expires_at": expires_at.isoformat(),
                            "sha256": rec.archived_sha256,
                            "previous_lifecycle_status": lifecycle,
                            "resolved_path": path,
                        })

        # 3. Orphaned temp files in staging dir older than staging_retention_days (not tied to active execs)
        temp_cutoff = now_utc - timedelta(days=cfg["staging_retention_days"])
        if stg_dir.exists():
            for entry in sorted(stg_dir.iterdir()):
                if entry.is_file() and entry.name.startswith(".tmp_"):
                    is_active = any(entry.name.startswith(f".tmp_{aid}") for aid in active_exec_ids)
                    if is_active:
                        continue
                    mtime = datetime.fromtimestamp(entry.stat().st_mtime, tz=timezone.utc)
                    if mtime <= temp_cutoff:
                        eligible_items.append({
                            "location": "staging_temp",
                            "execution_id": None,
                            "artifact_name": entry.name,
                            "retention_expires_at": temp_cutoff.isoformat(),
                            "sha256": None,
                            "previous_lifecycle_status": None,
                            "resolved_path": entry.resolve(),
                        })

        if not dry_run:
            for item in eligible_items:
                target: Path = item["resolved_path"]
                exec_id = item["execution_id"]
                if exec_id:
                    audit_row = RemediationArtifactLifecycleAuditLog(
                        audit_id=f"lcaud-{uuid4().hex[:24]}",
                        execution_id=exec_id,
                        action="retention_cleanup",
                        actor_id=clean_actor,
                        actor_role=actor_role,
                        previous_lifecycle_status=item["previous_lifecycle_status"],
                        new_lifecycle_status="discarded",
                        recovery_status=None,
                        artifact_path=_format_stored_path(target),
                        artifact_sha256=item["sha256"],
                        details=f"Expired {item['location']} artifact deleted under retention policy.",
                        created_at=now_utc,
                    )
                    db.query(RemediationExecution).filter(
                        RemediationExecution.execution_id == exec_id
                    ).update(
                        {
                            RemediationExecution.artifact_lifecycle_status: "discarded",
                            RemediationExecution.discarded_at: now_utc,
                        },
                        synchronize_session=False,
                    )
                    db.add(audit_row)

                target.unlink(missing_ok=True)
                deleted_count += 1

            db.commit()

        public_items = [
            {k: v for k, v in item.items() if k != "resolved_path"}
            for item in eligible_items
        ]
        return {
            "dry_run": bool(dry_run),
            "retention_policy": cfg,
            "eligible_count": len(public_items),
            "deleted_count": deleted_count if not dry_run else 0,
            "skipped_active_executions": skipped_active_count,
            "eligible_artifacts": public_items,
            "source_files_touched": False,
            "audit_logs_modified": False,
        }
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def get_complete_execution_audit(execution_id: str) -> dict[str, Any] | None:
    """Retrieve complete read-only execution + artifact lifecycle audit history."""
    db = _get_db_session()
    try:
        exists = (
            db.query(RemediationExecution.execution_id)
            .filter(RemediationExecution.execution_id == execution_id)
            .first()
        )
        if not exists:
            return None

        exec_rows = (
            db.query(RemediationExecutionAuditLog)
            .filter(RemediationExecutionAuditLog.execution_id == execution_id)
            .order_by(
                RemediationExecutionAuditLog.created_at.asc(),
                RemediationExecutionAuditLog.id.asc(),
            )
            .all()
        )
        if sa_inspect(db.get_bind()).has_table("remediation_artifact_lifecycle_audit_logs"):
            lifecycle_rows = (
                db.query(RemediationArtifactLifecycleAuditLog)
                .filter(RemediationArtifactLifecycleAuditLog.execution_id == execution_id)
                .order_by(
                    RemediationArtifactLifecycleAuditLog.created_at.asc(),
                    RemediationArtifactLifecycleAuditLog.id.asc(),
                )
                .all()
            )
        else:
            lifecycle_rows = []

        exec_history = [remediation_executor._serialize_execution_audit(r) for r in exec_rows]
        lifecycle_history = [_serialize_lifecycle_audit(r) for r in lifecycle_rows]

        combined = sorted(
            [
                *[
                    {**item, "audit_category": "execution"}
                    for item in exec_history
                ],
                *[
                    {**item, "audit_category": "artifact_lifecycle"}
                    for item in lifecycle_history
                ],
            ],
            key=lambda entry: str(entry.get("created_at") or ""),
        )

        return {
            "execution_id": execution_id,
            "audit_history": exec_history,
            "lifecycle_audit_history": lifecycle_history,
            "combined_audit_history": combined,
            "execution_mode": remediation_executor.EXECUTION_MODE,
        }
    finally:
        db.close()
