from __future__ import annotations

from datetime import datetime, timezone
import hmac
from pathlib import Path
from typing import Any

from app.models import ArtifactRegistry
from app.services.artifact_registry import (
    ArtifactRegistryNotFoundError,
    record_storage_audit,
    resolve_stored_path,
    serialize_artifact,
    validate_artifact_transition,
)
from app.services.storage_backend import (
    BASE_DIR,
    LocalFilesystemStorageBackend,
    StorageSecurityError,
    default_storage_roots,
)


def verify_artifact_record(
    db,
    *,
    record: ArtifactRegistry,
    actor_id: str,
    actor_role: str | None = None,
    data_dir: Path | None = None,
    base_dir: Path | None = None,
) -> dict[str, Any]:
    """Verify containment, existence, size, and streaming SHA-256 of a registered artifact."""
    project_root = (base_dir or BASE_DIR).resolve()
    roots = list(default_storage_roots(data_dir).values())
    backend = LocalFilesystemStorageBackend(roots)
    now_utc = datetime.now(timezone.utc)

    if record.artifact_status == "deleted":
        return {
            "artifact_id": record.artifact_id,
            "integrity_status": record.integrity_status,
            "artifact_status": "deleted",
            "verified": False,
            "reason": "Artifact is already deleted.",
        }

    raw_path = resolve_stored_path(record.storage_path, base_dir=project_root)
    prev_status = record.artifact_status

    try:
        resolved = backend.validate_contained_path(raw_path, must_exist=True)
    except FileNotFoundError:
        record.integrity_status = "missing"
        record.last_verified_at = now_utc
        if record.artifact_status != "missing":
            try:
                validate_artifact_transition(record.artifact_status, "missing")
                record.artifact_status = "missing"
            except Exception:
                record.artifact_status = "manual_review_required"
        record_storage_audit(
            db,
            action="integrity_check_missing",
            actor_id=actor_id,
            actor_role=actor_role,
            artifact_id=record.artifact_id,
            previous_status=prev_status,
            new_status=record.artifact_status,
            details=f"Registered artifact '{record.artifact_name}' missing on disk.",
            created_at=now_utc,
        )
        return {
            "artifact_id": record.artifact_id,
            "integrity_status": "missing",
            "artifact_status": record.artifact_status,
            "verified": False,
            "reason": "Physical artifact file is missing from disk.",
        }
    except StorageSecurityError as exc:
        record.integrity_status = "manual_review_required"
        record.last_verified_at = now_utc
        record.artifact_status = "manual_review_required"
        record_storage_audit(
            db,
            action="integrity_security_violation",
            actor_id=actor_id,
            actor_role=actor_role,
            artifact_id=record.artifact_id,
            previous_status=prev_status,
            new_status="manual_review_required",
            details=str(exc),
            created_at=now_utc,
        )
        return {
            "artifact_id": record.artifact_id,
            "integrity_status": "manual_review_required",
            "artifact_status": "manual_review_required",
            "verified": False,
            "reason": str(exc),
        }

    meta = backend.get_artifact_metadata(resolved)
    live_size = meta["file_size_bytes"]
    live_sha256 = backend.calculate_checksum(resolved)
    record.last_verified_at = now_utc

    size_mismatch = (
        record.file_size_bytes is not None and live_size != record.file_size_bytes
    )
    sha_mismatch = (
        bool(record.sha256_checksum)
        and not hmac.compare_digest(live_sha256.lower(), str(record.sha256_checksum).lower())
    )

    if size_mismatch or sha_mismatch:
        record.integrity_status = "corrupted"
        record.artifact_status = "corrupted"
        reason = (
            "SHA-256 checksum mismatch detected"
            if sha_mismatch
            else f"File size mismatch (expected {record.file_size_bytes}, observed {live_size})"
        )
        # Never overwrite expected checksum silently!
        record_storage_audit(
            db,
            action="integrity_check_failed",
            actor_id=actor_id,
            actor_role=actor_role,
            artifact_id=record.artifact_id,
            previous_status=prev_status,
            new_status="corrupted",
            details=f"{reason} (observed_sha256={live_sha256}).",
            created_at=now_utc,
        )
        return {
            "artifact_id": record.artifact_id,
            "integrity_status": "corrupted",
            "artifact_status": "corrupted",
            "verified": False,
            "observed_sha256": live_sha256,
            "expected_sha256": record.sha256_checksum,
            "reason": reason,
        }

    if record.sha256_checksum:
        record.integrity_status = "verified"
        record_storage_audit(
            db,
            action="integrity_check_passed",
            actor_id=actor_id,
            actor_role=actor_role,
            artifact_id=record.artifact_id,
            previous_status=prev_status,
            new_status=record.artifact_status,
            details="Streaming SHA-256 checksum verified.",
            created_at=now_utc,
        )
        return {
            "artifact_id": record.artifact_id,
            "integrity_status": "verified",
            "artifact_status": record.artifact_status,
            "verified": True,
            "observed_sha256": live_sha256,
            "reason": "Checksum and size verified.",
        }

    # No expected baseline checksum stored yet — remain unverified without fabricating verification!
    record.integrity_status = "unverified"
    return {
        "artifact_id": record.artifact_id,
        "integrity_status": "unverified",
        "artifact_status": record.artifact_status,
        "verified": False,
        "observed_sha256": live_sha256,
        "reason": "No expected baseline SHA-256 recorded in registry.",
    }


def run_integrity_check(
    db,
    *,
    artifact_id: str | None = None,
    limit: int = 50,
    actor_id: str,
    actor_role: str | None = None,
    data_dir: Path | None = None,
    base_dir: Path | None = None,
) -> dict[str, Any]:
    """Run single-artifact or bounded batch integrity verification."""
    if artifact_id:
        rec = (
            db.query(ArtifactRegistry)
            .filter(ArtifactRegistry.artifact_id == artifact_id)
            .first()
        )
        if not rec:
            raise ArtifactRegistryNotFoundError(f"Artifact not found: {artifact_id}")
        res = verify_artifact_record(
            db,
            record=rec,
            actor_id=actor_id,
            actor_role=actor_role,
            data_dir=data_dir,
            base_dir=base_dir,
        )
        db.commit()
        db.refresh(rec)
        return {
            "checked_count": 1,
            "verified_count": 1 if res["verified"] else 0,
            "corrupted_count": 1 if res["integrity_status"] == "corrupted" else 0,
            "missing_count": 1 if res["integrity_status"] == "missing" else 0,
            "results": [res],
            "artifact": serialize_artifact(rec),
        }

    records = (
        db.query(ArtifactRegistry)
        .filter(ArtifactRegistry.artifact_status != "deleted")
        .order_by(ArtifactRegistry.last_verified_at.asc(), ArtifactRegistry.created_at.asc())
        .limit(limit)
        .all()
    )
    results = [
        verify_artifact_record(
            db,
            record=r,
            actor_id=actor_id,
            actor_role=actor_role,
            data_dir=data_dir,
            base_dir=base_dir,
        )
        for r in records
    ]
    db.commit()
    return {
        "checked_count": len(results),
        "verified_count": sum(1 for r in results if r["verified"]),
        "corrupted_count": sum(1 for r in results if r["integrity_status"] == "corrupted"),
        "missing_count": sum(1 for r in results if r["integrity_status"] == "missing"),
        "results": results,
    }
