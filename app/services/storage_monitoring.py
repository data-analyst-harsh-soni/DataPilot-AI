from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from app.services.artifact_inventory import scan_storage_inventory


def get_storage_quota_config() -> dict[str, Any]:
    raw_quota = os.getenv("STORAGE_QUOTA_BYTES", "").strip()
    try:
        quota_bytes = int(raw_quota) if raw_quota else None
        if quota_bytes is not None and quota_bytes <= 0:
            quota_bytes = None
    except ValueError:
        quota_bytes = None

    raw_warn = os.getenv("STORAGE_QUOTA_WARNING_PERCENT", "80").strip()
    try:
        warn_pct = min(100.0, max(1.0, float(raw_warn)))
    except ValueError:
        warn_pct = 80.0

    return {
        "quota_configured": quota_bytes is not None,
        "quota_bytes": quota_bytes,
        "warning_threshold_percent": warn_pct,
    }


def get_storage_summary(
    db,
    *,
    data_dir: Path | None = None,
    base_dir: Path | None = None,
) -> dict[str, Any]:
    """Compute bounded storage usage, category distribution, lifecycle counts, and quota metrics."""
    items = scan_storage_inventory(db, data_dir=data_dir, base_dir=base_dir, include_checksums=False)

    actual_disk_usage_bytes = 0
    registered_usage_bytes = 0
    reclaimable_bytes = 0

    registered_count = 0
    unregistered_count = 0
    active_count = 0
    archived_count = 0
    cleanup_eligible_count = 0
    missing_count = 0
    corrupted_count = 0
    manual_review_count = 0

    category_stats: dict[str, dict[str, Any]] = {}
    oldest_ts: str | None = None
    largest_candidates: list[dict[str, Any]] = []

    for item in items:
        cat = item.get("artifact_type") or "unknown"
        bucket = category_stats.setdefault(
            cat,
            {
                "artifact_type": cat,
                "file_count": 0,
                "disk_bytes": 0,
                "registered_count": 0,
                "unregistered_count": 0,
                "cleanup_eligible_count": 0,
                "reclaimable_bytes": 0,
            },
        )

        size_val = item.get("file_size_bytes") or 0
        exists = bool(item.get("exists_on_disk"))
        if exists:
            actual_disk_usage_bytes += size_val
            bucket["file_count"] += 1
            bucket["disk_bytes"] += size_val
            largest_candidates.append(
                {
                    "artifact_name": item.get("artifact_name"),
                    "artifact_type": cat,
                    "storage_path": item.get("storage_path"),
                    "file_size_bytes": size_val,
                    "registered": item.get("registered"),
                }
            )

        if item.get("registered"):
            if item.get("artifact_status") != "deleted":
                registered_count += 1
                bucket["registered_count"] += 1
                if item.get("file_size_bytes"):
                    registered_usage_bytes += item["file_size_bytes"]
        else:
            unregistered_count += 1
            bucket["unregistered_count"] += 1

        st = item.get("artifact_status")
        int_st = item.get("integrity_status")

        if st == "active" or st == "retained":
            active_count += 1
        elif st == "archived":
            archived_count += 1

        if st == "missing" or int_st == "missing":
            missing_count += 1
        elif st == "corrupted" or int_st == "corrupted":
            corrupted_count += 1
        elif st == "manual_review_required" or int_st == "manual_review_required":
            manual_review_count += 1

        if item.get("retention_eligible") and exists:
            cleanup_eligible_count += 1
            reclaimable_bytes += size_val
            bucket["cleanup_eligible_count"] += 1
            bucket["reclaimable_bytes"] += size_val

        cand_ts = item.get("created_at") or item.get("last_modified_at")
        if exists and cand_ts:
            if oldest_ts is None or str(cand_ts) < oldest_ts:
                oldest_ts = str(cand_ts)

    largest_candidates.sort(key=lambda x: x["file_size_bytes"], reverse=True)
    quota = get_storage_quota_config()
    usage_pct = None
    warning_exceeded = False
    if quota["quota_configured"] and quota["quota_bytes"]:
        usage_pct = round((actual_disk_usage_bytes / quota["quota_bytes"]) * 100.0, 2)
        warning_exceeded = usage_pct >= quota["warning_threshold_percent"]

    return {
        "actual_disk_usage_bytes": actual_disk_usage_bytes,
        "registered_artifact_usage_bytes": registered_usage_bytes,
        "estimated_reclaimable_bytes": reclaimable_bytes,
        "total_discovered_files": sum(1 for i in items if i.get("exists_on_disk")),
        "registered_artifact_count": registered_count,
        "unregistered_artifact_count": unregistered_count,
        "active_artifact_count": active_count,
        "archived_artifact_count": archived_count,
        "cleanup_eligible_count": cleanup_eligible_count,
        "missing_artifact_count": missing_count,
        "corrupted_artifact_count": corrupted_count,
        "manual_review_required_count": manual_review_count,
        "oldest_artifact_timestamp": oldest_ts,
        "largest_artifacts": largest_candidates[:10],
        "usage_by_category": sorted(
            category_stats.values(), key=lambda c: c["disk_bytes"], reverse=True
        ),
        "quota_monitoring": {
            **quota,
            "usage_percent": usage_pct,
            "warning_threshold_exceeded": warning_exceeded,
        },
    }
