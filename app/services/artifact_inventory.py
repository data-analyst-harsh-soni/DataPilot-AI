from __future__ import annotations

from datetime import date, datetime, time, timedelta, timezone
import mimetypes
import os
from pathlib import Path
from typing import Any

from app.models import ArtifactRegistry, ArtifactRetentionPolicy
from app.services.artifact_registry import (
    normalize_storage_path,
    serialize_artifact,
)
from app.services.artifact_retention import (
    collect_db_artifact_references,
    ensure_default_retention_policies,
    evaluate_artifact_eligibility,
)
from app.services.storage_backend import (
    BASE_DIR,
    LocalFilesystemStorageBackend,
    StorageSecurityError,
    category_to_artifact_type,
    default_storage_roots,
)


def _to_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _iso_utc(dt: datetime | None) -> str | None:
    utc_dt = _to_utc(dt)
    return utc_dt.isoformat() if utc_dt is not None else None


def scan_storage_inventory(
    db,
    *,
    data_dir: Path | None = None,
    base_dir: Path | None = None,
    include_checksums: bool = False,
    now_utc: datetime | None = None,
    max_files_per_root: int = 2000,
) -> list[dict[str, Any]]:
    """Read-only inventory discovery across explicitly approved storage roots + DB registry."""
    ensure_default_retention_policies(db)
    current_time = now_utc or datetime.now(timezone.utc)
    project_root = (base_dir or BASE_DIR).resolve()
    roots_map = default_storage_roots(data_dir)
    backend = LocalFilesystemStorageBackend(list(roots_map.values()))

    policies = db.query(ArtifactRetentionPolicy).all()
    policies_by_type = {p.artifact_type: p for p in policies}
    db_refs = collect_db_artifact_references(db, base_dir=project_root)

    reg_rows = db.query(ArtifactRegistry).all()
    reg_by_path: dict[str, ArtifactRegistry] = {
        normalize_storage_path(r.storage_path, base_dir=project_root): r
        for r in reg_rows
    }

    items: list[dict[str, Any]] = []
    seen_paths: set[str] = set()

    for cat_key, root_path in roots_map.items():
        if not root_path.exists() or not root_path.is_dir() or root_path.is_symlink():
            continue
        root_resolved = root_path.resolve()
        root_rel = normalize_storage_path(root_resolved, base_dir=project_root)
        artifact_type = category_to_artifact_type(cat_key)
        scanned = 0

        for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
            if scanned >= max_files_per_root:
                break
            cur_dir = Path(dirpath)
            # Prune symlinked subdirectories immediately
            dirnames[:] = sorted(d for d in dirnames if not (cur_dir / d).is_symlink())
            rel_dir = cur_dir.relative_to(root_resolved).as_posix()

            for fname in sorted(filenames):
                if scanned >= max_files_per_root:
                    break
                candidate = cur_dir / fname
                try:
                    if candidate.is_symlink():
                        continue
                    st = candidate.stat(follow_symlinks=False)
                except OSError:
                    continue

                scanned += 1
                sub_rel = fname if rel_dir == "." else f"{rel_dir}/{fname}"
                norm_path = f"{root_rel}/{sub_rel}" if root_rel else sub_rel
                seen_paths.add(norm_path)
                modified_dt = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc)
                file_size = int(st.st_size)
                reg = reg_by_path.get(norm_path)

                effective_type = reg.artifact_type if reg is not None else (
                    "temporary_artifact"
                    if fname.startswith(".tmp_")
                    else artifact_type
                )
                checksum = (
                    reg.sha256_checksum
                    if reg and reg.sha256_checksum
                    else (
                        db_refs["references_by_path"].get(norm_path, {}).get("sha256")
                        or (backend.calculate_checksum(candidate) if include_checksums else None)
                    )
                )
                elig = evaluate_artifact_eligibility(
                    registry_record=reg,
                    artifact_type=effective_type,
                    storage_path=norm_path,
                    created_or_modified_at=modified_dt,
                    policies_by_type=policies_by_type,
                    db_refs=db_refs,
                    now_utc=current_time,
                )

                ref_info = db_refs["references_by_path"].get(norm_path)
                items.append(
                    {
                        "artifact_id": reg.artifact_id if reg else None,
                        "artifact_name": fname,
                        "artifact_type": effective_type,
                        "storage_path": norm_path,
                        "registered": reg is not None,
                        "exists_on_disk": True,
                        "file_size_bytes": file_size,
                        "last_modified_at": _iso_utc(modified_dt),
                        "created_at": _iso_utc(reg.created_at) if reg else _iso_utc(modified_dt),
                        "sha256_checksum": checksum,
                        "artifact_status": reg.artifact_status if reg else "unregistered",
                        "integrity_status": reg.integrity_status if reg else "unverified",
                        "retention_hold": bool(reg.retention_hold) if reg else False,
                        "referenced_db_record": ref_info,
                        "retention_eligible": elig["eligible"],
                        "eligibility_reason": elig["reason"],
                        "retention_policy_id": elig["policy_id"],
                        "retention_expires_at": elig["expires_at"],
                    }
                )

    # Append DB-registered artifacts whose file is no longer on disk (deleted / missing)
    for norm_path, reg in reg_by_path.items():
        if norm_path in seen_paths:
            continue
        ser = serialize_artifact(reg)
        elig = evaluate_artifact_eligibility(
            registry_record=reg,
            artifact_type=reg.artifact_type,
            storage_path=norm_path,
            created_or_modified_at=reg.created_at,
            policies_by_type=policies_by_type,
            db_refs=db_refs,
            now_utc=current_time,
        )
        items.append(
            {
                **ser,
                "registered": True,
                "exists_on_disk": False,
                "last_modified_at": None,
                "referenced_db_record": db_refs["references_by_path"].get(norm_path),
                "retention_eligible": elig["eligible"],
                "eligibility_reason": elig["reason"],
            }
        )

    return items


def query_artifact_inventory(
    db,
    *,
    page: int = 1,
    page_size: int = 20,
    artifact_type: str | None = None,
    artifact_status: str | None = None,
    integrity_status: str | None = None,
    registered: bool | None = None,
    start_date: date | None = None,
    end_date: date | None = None,
    min_size_bytes: int | None = None,
    max_size_bytes: int | None = None,
    data_dir: Path | None = None,
    base_dir: Path | None = None,
) -> dict[str, Any]:
    """Filter and paginate discovered storage inventory without deleting or mutating files."""
    all_items = scan_storage_inventory(db, data_dir=data_dir, base_dir=base_dir)
    filtered: list[dict[str, Any]] = []

    start_dt = datetime.combine(start_date, time.min, tzinfo=timezone.utc) if start_date else None
    end_dt = datetime.combine(end_date + timedelta(days=1), time.min, tzinfo=timezone.utc) if end_date else None

    for item in all_items:
        if artifact_type and item.get("artifact_type") != artifact_type:
            continue
        if artifact_status and item.get("artifact_status") != artifact_status:
            continue
        if integrity_status and item.get("integrity_status") != integrity_status:
            continue
        if registered is not None and bool(item.get("registered")) is not registered:
            continue

        sz = item.get("file_size_bytes")
        if min_size_bytes is not None and (sz is None or sz < min_size_bytes):
            continue
        if max_size_bytes is not None and (sz is None or sz > max_size_bytes):
            continue

        ts_raw = item.get("created_at") or item.get("last_modified_at")
        if (start_dt or end_dt) and ts_raw:
            try:
                ts_val = datetime.fromisoformat(str(ts_raw))
                if ts_val.tzinfo is None:
                    ts_val = ts_val.replace(tzinfo=timezone.utc)
                if start_dt and ts_val < start_dt:
                    continue
                if end_dt and ts_val >= end_dt:
                    continue
            except ValueError:
                pass
        elif start_dt or end_dt:
            continue

        filtered.append(item)

    filtered.sort(key=lambda x: str(x.get("created_at") or x.get("last_modified_at") or ""), reverse=True)
    total = len(filtered)
    total_pages = (total + page_size - 1) // page_size if total else 0
    start_idx = (page - 1) * page_size

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
        "artifacts": filtered[start_idx : start_idx + page_size],
    }
