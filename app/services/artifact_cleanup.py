from __future__ import annotations

from datetime import datetime, timezone
import hmac
from pathlib import Path
from typing import Any

from app.models import ArtifactRegistry
from app.services.artifact_inventory import scan_storage_inventory
from app.services.artifact_registry import (
    record_storage_audit,
    resolve_stored_path,
)
from app.services.artifact_retention import (
    collect_db_artifact_references,
    evaluate_artifact_eligibility,
)
from app.services.storage_backend import (
    BASE_DIR,
    LocalFilesystemStorageBackend,
    StorageSecurityError,
    default_storage_roots,
)
from app.models import ArtifactRetentionPolicy


def preview_storage_cleanup(
    db,
    *,
    artifact_type: str | None = None,
    now_utc: datetime | None = None,
    data_dir: Path | None = None,
    base_dir: Path | None = None,
) -> dict[str, Any]:
    """Strictly read-only retention cleanup planner across discovered artifacts."""
    items = scan_storage_inventory(
        db,
        data_dir=data_dir,
        base_dir=base_dir,
        now_utc=now_utc,
    )

    eligible: list[dict[str, Any]] = []
    protected: list[dict[str, Any]] = []
    manual_review: list[dict[str, Any]] = []
    reclaimable_bytes = 0

    for item in items:
        if artifact_type and item.get("artifact_type") != artifact_type:
            continue
        if not item.get("exists_on_disk"):
            if item.get("artifact_status") in {"missing", "corrupted", "manual_review_required"}:
                manual_review.append(item)
            continue

        reason = str(item.get("eligibility_reason") or "")
        if item.get("retention_eligible"):
            eligible.append(
                {
                    "artifact_id": item.get("artifact_id"),
                    "artifact_name": item.get("artifact_name"),
                    "artifact_type": item.get("artifact_type"),
                    "storage_path": item.get("storage_path"),
                    "file_size_bytes": item.get("file_size_bytes") or 0,
                    "retention_policy_id": item.get("retention_policy_id"),
                    "eligibility_reason": reason,
                    "retention_expires_at": item.get("retention_expires_at"),
                }
            )
            reclaimable_bytes += item.get("file_size_bytes") or 0
        elif item.get("artifact_status") in {"corrupted", "manual_review_required"} or reason == "manual_review_required":
            manual_review.append(item)
        else:
            protected.append(
                {
                    "artifact_id": item.get("artifact_id"),
                    "artifact_name": item.get("artifact_name"),
                    "artifact_type": item.get("artifact_type"),
                    "storage_path": item.get("storage_path"),
                    "reason": reason,
                    "registered": item.get("registered"),
                }
            )

    return {
        "dry_run": True,
        "eligible_count": len(eligible),
        "protected_count": len(protected),
        "manual_review_count": len(manual_review),
        "estimated_bytes_reclaimable": reclaimable_bytes,
        "eligible_artifacts": eligible,
        "protected_artifacts": protected[:100],
        "manual_review_artifacts": manual_review,
    }


def execute_storage_cleanup(
    db,
    *,
    dry_run: bool = True,
    confirm_cleanup: bool = False,
    artifact_type: str | None = None,
    actor_id: str,
    actor_role: str | None = None,
    now_utc: datetime | None = None,
    data_dir: Path | None = None,
    base_dir: Path | None = None,
) -> dict[str, Any]:
    """Execute retention deletion ONLY with explicit dry_run=False and confirm_cleanup=True."""
    if dry_run:
        plan = preview_storage_cleanup(
            db,
            artifact_type=artifact_type,
            now_utc=now_utc,
            data_dir=data_dir,
            base_dir=base_dir,
        )
        return {**plan, "deleted_count": 0, "bytes_reclaimed": 0, "skipped_integrity_or_lock": 0}

    if not confirm_cleanup:
        raise ValueError("Explicit confirm_cleanup=true is required for non-dry-run cleanup execution.")

    current_time = now_utc or datetime.now(timezone.utc)
    project_root = (base_dir or BASE_DIR).resolve()
    roots = list(default_storage_roots(data_dir).values())
    backend = LocalFilesystemStorageBackend(roots)

    plan = preview_storage_cleanup(
        db,
        artifact_type=artifact_type,
        now_utc=current_time,
        data_dir=data_dir,
        base_dir=project_root,
    )

    policies_by_type = {p.artifact_type: p for p in db.query(ArtifactRetentionPolicy).all()}
    db_refs = collect_db_artifact_references(db, base_dir=project_root)

    deleted_ids: list[str] = []
    bytes_reclaimed = 0
    skipped = 0

    dialect_name = db.get_bind().dialect.name if db.get_bind() is not None else ""
    for item in plan["eligible_artifacts"]:
        art_id = item.get("artifact_id")
        if not art_id:
            # Never auto-delete unregistered artifacts
            skipped += 1
            continue

        q = db.query(ArtifactRegistry).filter(
            ArtifactRegistry.artifact_id == art_id,
            ArtifactRegistry.artifact_status != "deleted",
        )
        if dialect_name == "postgresql":
            q = q.with_for_update(skip_locked=True)
        rec = q.first()
        if not rec or rec.retention_hold:
            skipped += 1
            continue

        # Re-evaluate references immediately before unlink
        recheck = evaluate_artifact_eligibility(
            registry_record=rec,
            artifact_type=rec.artifact_type,
            storage_path=rec.storage_path,
            created_or_modified_at=rec.created_at,
            policies_by_type=policies_by_type,
            db_refs=db_refs,
            now_utc=current_time,
        )
        if not recheck["eligible"]:
            skipped += 1
            continue

        full_path = resolve_stored_path(rec.storage_path, base_dir=project_root)
        try:
            resolved = backend.validate_contained_path(full_path, must_exist=True)
        except (StorageSecurityError, FileNotFoundError):
            skipped += 1
            continue

        # Check SHA-256 before deletion if expected checksum is persisted
        if rec.sha256_checksum:
            live_sha = backend.calculate_checksum(resolved)
            if not hmac.compare_digest(live_sha.lower(), str(rec.sha256_checksum).lower()):
                prev = rec.artifact_status
                rec.integrity_status = "corrupted"
                rec.artifact_status = "manual_review_required"
                record_storage_audit(
                    db,
                    action="cleanup_aborted_checksum_mismatch",
                    actor_id=actor_id,
                    actor_role=actor_role,
                    artifact_id=rec.artifact_id,
                    policy_id=recheck["policy_id"],
                    previous_status=prev,
                    new_status="manual_review_required",
                    details="Aborted cleanup because checksum failed pre-delete verification.",
                    created_at=current_time,
                )
                skipped += 1
                continue

        size = resolved.stat().st_size
        deleted = backend.delete_artifact(resolved)
        if deleted:
            prev = rec.artifact_status
            rec.artifact_status = "deleted"
            rec.deleted_at = current_time
            rec.retention_policy_id = recheck["policy_id"]
            record_storage_audit(
                db,
                action="retention_cleanup_deleted",
                actor_id=actor_id,
                actor_role=actor_role,
                artifact_id=rec.artifact_id,
                policy_id=recheck["policy_id"],
                previous_status=prev,
                new_status="deleted",
                details=f"Deleted expired {rec.artifact_type} artifact ({size} bytes) via policy {recheck['policy_name']}.",
                created_at=current_time,
            )
            deleted_ids.append(rec.artifact_id)
            bytes_reclaimed += size

    db.commit()
    return {
        "dry_run": False,
        "deleted_count": len(deleted_ids),
        "deleted_artifact_ids": deleted_ids,
        "bytes_reclaimed": bytes_reclaimed,
        "skipped_integrity_or_lock": skipped,
        "protected_count": plan["protected_count"],
        "manual_review_count": plan["manual_review_count"],
    }
