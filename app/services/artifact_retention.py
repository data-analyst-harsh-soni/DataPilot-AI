from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import re
from typing import Any
from uuid import uuid4

from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import IntegrityError

from app.models import (
    ArtifactRegistry,
    ArtifactRetentionPolicy,
    BackgroundJob,
    DataOpsRun,
    RemediationExecution,
    ScheduledJob,
)
from app.services.artifact_registry import (
    normalize_storage_path,
    record_storage_audit,
)
from app.services.storage_backend import BASE_DIR, VALID_ARTIFACT_TYPES


class RetentionPolicyValidationError(Exception):
    """Raised when retention policy fields fail validation."""


class RetentionPolicyNotFoundError(Exception):
    """Raised when a retention policy record cannot be found."""


class RetentionPolicyConflictError(Exception):
    """Raised when a retention policy name or type conflicts."""


DEFAULT_RETENTION_POLICIES: tuple[dict[str, Any], ...] = (
    {
        "policy_name": "default_raw_upload",
        "artifact_type": "raw_upload",
        "retention_days": 30,
        "enabled": True,
        "archive_before_delete": False,
        "minimum_age_hours": 24,
        "preserve_if_referenced": True,
    },
    {
        "policy_name": "default_processed_data",
        "artifact_type": "processed_data",
        "retention_days": 30,
        "enabled": True,
        "archive_before_delete": False,
        "minimum_age_hours": 24,
        "preserve_if_referenced": True,
    },
    {
        "policy_name": "default_quarantine_data",
        "artifact_type": "quarantine_data",
        "retention_days": 30,
        "enabled": True,
        "archive_before_delete": False,
        "minimum_age_hours": 24,
        "preserve_if_referenced": True,
    },
    {
        "policy_name": "default_job_input",
        "artifact_type": "job_input",
        "retention_days": 7,
        "enabled": True,
        "archive_before_delete": False,
        "minimum_age_hours": 24,
        "preserve_if_referenced": True,
    },
    {
        "policy_name": "default_remediation_staging",
        "artifact_type": "remediation_staging",
        "retention_days": 14,
        "enabled": True,
        "archive_before_delete": False,
        "minimum_age_hours": 24,
        "preserve_if_referenced": True,
    },
    {
        "policy_name": "default_remediation_archive",
        "artifact_type": "remediation_archive",
        "retention_days": 90,
        "enabled": True,
        "archive_before_delete": False,
        "minimum_age_hours": 24,
        "preserve_if_referenced": True,
    },
    {
        "policy_name": "default_temporary_artifact",
        "artifact_type": "temporary_artifact",
        "retention_days": 3,
        "enabled": True,
        "archive_before_delete": False,
        "minimum_age_hours": 24,
        "preserve_if_referenced": True,
    },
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


def serialize_policy(p: ArtifactRetentionPolicy) -> dict[str, Any]:
    return {
        "policy_id": p.policy_id,
        "policy_name": p.policy_name,
        "artifact_type": p.artifact_type,
        "retention_days": p.retention_days,
        "enabled": p.enabled,
        "archive_before_delete": p.archive_before_delete,
        "minimum_age_hours": p.minimum_age_hours,
        "preserve_if_referenced": p.preserve_if_referenced,
        "created_at": _iso_utc(p.created_at),
        "updated_at": _iso_utc(p.updated_at),
        "updated_by": p.updated_by,
    }


def ensure_default_retention_policies(db) -> None:
    if db.query(ArtifactRetentionPolicy.id).limit(1).first() is not None:
        return
    now_utc = datetime.now(timezone.utc)
    rows = [
        {
            "policy_id": f"pol-{spec['artifact_type']}",
            "policy_name": spec["policy_name"],
            "artifact_type": spec["artifact_type"],
            "retention_days": spec["retention_days"],
            "enabled": spec["enabled"],
            "archive_before_delete": spec["archive_before_delete"],
            "minimum_age_hours": spec["minimum_age_hours"],
            "preserve_if_referenced": spec["preserve_if_referenced"],
            "created_at": now_utc,
            "updated_at": now_utc,
            "updated_by": "system_defaults",
        }
        for spec in DEFAULT_RETENTION_POLICIES
    ]
    dialect_name = db.get_bind().dialect.name if db.get_bind() is not None else ""
    if dialect_name == "postgresql":
        stmt = pg_insert(ArtifactRetentionPolicy).values(rows).on_conflict_do_nothing()
        db.execute(stmt)
        db.flush()
        return
    if dialect_name == "sqlite":
        stmt = sqlite_insert(ArtifactRetentionPolicy).values(rows).on_conflict_do_nothing()
        db.execute(stmt)
        db.flush()
        return

    for spec in rows:
        try:
            with db.begin_nested():
                db.add(ArtifactRetentionPolicy(**spec))
                db.flush()
        except IntegrityError:
            pass


def validate_policy_inputs(
    *,
    policy_name: str,
    artifact_type: str,
    retention_days: int,
    minimum_age_hours: int,
) -> None:
    clean_name = (policy_name or "").strip()
    if not clean_name or len(clean_name) > 120 or not re.fullmatch(r"[A-Za-z0-9._ -]+", clean_name):
        raise RetentionPolicyValidationError("policy_name must be 1..120 alphanumeric/._- characters.")
    if artifact_type not in VALID_ARTIFACT_TYPES:
        raise RetentionPolicyValidationError(f"Invalid artifact_type: '{artifact_type}'")
    if isinstance(retention_days, bool) or not isinstance(retention_days, int) or retention_days < 1 or retention_days > 3650:
        raise RetentionPolicyValidationError("retention_days must be an integer between 1 and 3650.")
    if isinstance(minimum_age_hours, bool) or not isinstance(minimum_age_hours, int) or minimum_age_hours < 0 or minimum_age_hours > 8760:
        raise RetentionPolicyValidationError("minimum_age_hours must be an integer between 0 and 8760.")


def list_retention_policies(db) -> list[dict[str, Any]]:
    ensure_default_retention_policies(db)
    db.commit()
    rows = db.query(ArtifactRetentionPolicy).order_by(ArtifactRetentionPolicy.artifact_type.asc()).all()
    return [serialize_policy(r) for r in rows]


def create_retention_policy(
    db,
    *,
    policy_name: str,
    artifact_type: str,
    retention_days: int,
    enabled: bool = True,
    archive_before_delete: bool = False,
    minimum_age_hours: int = 24,
    preserve_if_referenced: bool = True,
    actor_id: str,
    actor_role: str | None = None,
) -> dict[str, Any]:
    ensure_default_retention_policies(db)
    validate_policy_inputs(
        policy_name=policy_name,
        artifact_type=artifact_type,
        retention_days=retention_days,
        minimum_age_hours=minimum_age_hours,
    )
    existing = (
        db.query(ArtifactRetentionPolicy)
        .filter(
            (ArtifactRetentionPolicy.policy_name == policy_name.strip())
            | (ArtifactRetentionPolicy.artifact_type == artifact_type)
        )
        .first()
    )
    if existing:
        raise RetentionPolicyConflictError(
            f"Retention policy already exists for name '{policy_name}' or type '{artifact_type}'."
        )

    now_utc = datetime.now(timezone.utc)
    row = ArtifactRetentionPolicy(
        policy_id=f"pol-{uuid4().hex[:14]}",
        policy_name=policy_name.strip(),
        artifact_type=artifact_type,
        retention_days=retention_days,
        enabled=bool(enabled),
        archive_before_delete=bool(archive_before_delete),
        minimum_age_hours=minimum_age_hours,
        preserve_if_referenced=bool(preserve_if_referenced),
        created_at=now_utc,
        updated_at=now_utc,
        updated_by=actor_id,
    )
    db.add(row)
    db.flush()
    record_storage_audit(
        db,
        action="policy_created",
        actor_id=actor_id,
        actor_role=actor_role,
        policy_id=row.policy_id,
        new_status="enabled" if row.enabled else "disabled",
        details=f"Created retention policy '{row.policy_name}' ({row.artifact_type}, {row.retention_days}d).",
        created_at=now_utc,
    )
    db.commit()
    db.refresh(row)
    return serialize_policy(row)


def update_retention_policy(
    db,
    *,
    policy_id: str,
    retention_days: int | None = None,
    enabled: bool | None = None,
    archive_before_delete: bool | None = None,
    minimum_age_hours: int | None = None,
    preserve_if_referenced: bool | None = None,
    actor_id: str,
    actor_role: str | None = None,
) -> dict[str, Any]:
    ensure_default_retention_policies(db)
    row = db.query(ArtifactRetentionPolicy).filter(ArtifactRetentionPolicy.policy_id == policy_id).first()
    if not row:
        raise RetentionPolicyNotFoundError(f"Retention policy not found: {policy_id}")

    prev = "enabled" if row.enabled else "disabled"
    new_days = retention_days if retention_days is not None else row.retention_days
    new_min_h = minimum_age_hours if minimum_age_hours is not None else row.minimum_age_hours
    validate_policy_inputs(
        policy_name=row.policy_name,
        artifact_type=row.artifact_type,
        retention_days=new_days,
        minimum_age_hours=new_min_h,
    )

    row.retention_days = new_days
    row.minimum_age_hours = new_min_h
    if enabled is not None:
        row.enabled = bool(enabled)
    if archive_before_delete is not None:
        row.archive_before_delete = bool(archive_before_delete)
    if preserve_if_referenced is not None:
        row.preserve_if_referenced = bool(preserve_if_referenced)
    row.updated_at = datetime.now(timezone.utc)
    row.updated_by = actor_id

    record_storage_audit(
        db,
        action="policy_updated",
        actor_id=actor_id,
        actor_role=actor_role,
        policy_id=row.policy_id,
        previous_status=prev,
        new_status="enabled" if row.enabled else "disabled",
        details=f"Updated retention policy '{row.policy_name}' (days={row.retention_days}, min_age={row.minimum_age_hours}h).",
        created_at=row.updated_at,
    )
    db.commit()
    db.refresh(row)
    return serialize_policy(row)


def collect_db_artifact_references(
    db,
    *,
    base_dir: Path | None = None,
    include_historical_run_refs: bool = False,
) -> dict[str, Any]:
    """Inspect active and historical workflow tables to identify referenced and protected paths."""
    root = (base_dir or BASE_DIR).resolve()
    protected_paths: dict[str, str] = {}
    references_by_path: dict[str, dict[str, Any]] = {}

    # Baseline canonical sample raw dataset preserved by default
    baseline_raw = normalize_storage_path(root / "data" / "raw" / "sales_data.csv", base_dir=root)
    protected_paths[baseline_raw] = "baseline_raw_dataset"

    # 1. BackgroundJobs
    jobs = (
        db.query(
            BackgroundJob.job_id,
            BackgroundJob.job_status,
            BackgroundJob.input_artifact_path,
            BackgroundJob.input_artifact_sha256,
        )
        .all()
    )
    for j in jobs:
        if not j.input_artifact_path:
            continue
        np = normalize_storage_path(j.input_artifact_path, base_dir=root)
        references_by_path[np] = {
            "source_type": "background_job",
            "source_id": j.job_id,
            "status": j.job_status,
            "sha256": j.input_artifact_sha256,
        }
        if j.job_status in {"queued", "scheduled", "running", "retry_wait"}:
            protected_paths[np] = f"active_background_job:{j.job_id}:{j.job_status}"

    # 2. ScheduledJobs
    scheds = (
        db.query(
            ScheduledJob.schedule_id,
            ScheduledJob.schedule_name,
            ScheduledJob.input_artifact_path,
            ScheduledJob.input_artifact_sha256,
        )
        .all()
    )
    for s in scheds:
        if not s.input_artifact_path:
            continue
        np = normalize_storage_path(s.input_artifact_path, base_dir=root)
        references_by_path[np] = {
            "source_type": "scheduled_job",
            "source_id": s.schedule_id,
            "status": "scheduled_definition",
            "sha256": s.input_artifact_sha256,
        }
        protected_paths[np] = f"scheduled_job_input:{s.schedule_id}"

    # 3. RemediationExecutions (preserve active, recovery-required, and non-discarded lifecycle items)
    execs = (
        db.query(
            RemediationExecution.execution_id,
            RemediationExecution.execution_status,
            RemediationExecution.artifact_lifecycle_status,
            RemediationExecution.recovery_status,
            RemediationExecution.staging_artifact_path,
            RemediationExecution.staging_sha256,
            RemediationExecution.archived_artifact_path,
            RemediationExecution.archived_sha256,
            RemediationExecution.retention_expires_at,
        )
        .all()
    )
    for ex in execs:
        is_active_or_recovery = (
            ex.execution_status in {"pending", "running"}
            or ex.artifact_lifecycle_status in {"available", "corrupted", "manual_review_required"}
        )
        if ex.staging_artifact_path:
            np = normalize_storage_path(ex.staging_artifact_path, base_dir=root)
            references_by_path[np] = {
                "source_type": "remediation_execution_staging",
                "source_id": ex.execution_id,
                "status": ex.artifact_lifecycle_status or ex.execution_status,
                "sha256": ex.staging_sha256,
                "retention_expires_at": _to_utc(ex.retention_expires_at),
            }
            if is_active_or_recovery:
                protected_paths[np] = f"active_remediation_staging:{ex.execution_id}"
        if ex.archived_artifact_path:
            np_arc = normalize_storage_path(ex.archived_artifact_path, base_dir=root)
            references_by_path[np_arc] = {
                "source_type": "remediation_execution_archive",
                "source_id": ex.execution_id,
                "status": ex.artifact_lifecycle_status or "archived",
                "sha256": ex.archived_sha256,
                "retention_expires_at": _to_utc(ex.retention_expires_at),
            }
            if ex.execution_status in {"pending", "running"} or ex.artifact_lifecycle_status in {"corrupted", "manual_review_required"}:
                protected_paths[np_arc] = f"protected_remediation_archive:{ex.execution_id}"

    # 4. DataOpsRuns (always inspect all active 'running' runs; skip heavy completed JSONB blobs by default)
    running_runs = (
        db.query(DataOpsRun.run_id, DataOpsRun.status, DataOpsRun.result)
        .filter(DataOpsRun.status == "running")
        .all()
    )
    if include_historical_run_refs:
        recent_runs = (
            db.query(DataOpsRun.run_id, DataOpsRun.status, DataOpsRun.result)
            .filter(DataOpsRun.status != "running")
            .order_by(DataOpsRun.started_at.desc())
            .limit(50)
            .all()
        )
        runs = [*running_runs, *recent_runs]
    else:
        runs = running_runs
    for run in runs:
        if not isinstance(run.result, dict):
            continue
        paths_for_run = []
        sa = run.result.get("source_artifact")
        if isinstance(sa, dict) and isinstance(sa.get("path"), str):
            paths_for_run.append((sa["path"], sa.get("sha256")))
        q_out = ((run.result.get("quality") or {}).get("report") or {}).get("output_files")
        if isinstance(q_out, dict):
            for k in ("valid", "quarantine"):
                if isinstance(q_out.get(k), str):
                    paths_for_run.append((q_out[k], None))
        for raw_p, sha in paths_for_run:
            np = normalize_storage_path(raw_p, base_dir=root)
            references_by_path.setdefault(
                np,
                {
                    "source_type": "dataops_run",
                    "source_id": run.run_id,
                    "status": run.status,
                    "sha256": sha,
                },
            )
            if run.status == "running":
                protected_paths[np] = f"active_dataops_run:{run.run_id}"

    return {
        "protected_paths": protected_paths,
        "references_by_path": references_by_path,
    }


def evaluate_artifact_eligibility(
    *,
    registry_record: ArtifactRegistry | None,
    artifact_type: str,
    storage_path: str,
    created_or_modified_at: datetime | None,
    policies_by_type: dict[str, ArtifactRetentionPolicy],
    db_refs: dict[str, Any],
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Determine cleanly why an artifact is eligible or protected under retention governance."""
    current_time = now_utc or datetime.now(timezone.utc)
    policy = policies_by_type.get(artifact_type)
    policy_id = policy.policy_id if policy else None
    policy_name = policy.policy_name if policy else None

    if registry_record is None:
        return {
            "eligible": False,
            "reason": "unregistered_legacy_artifact",
            "policy_id": policy_id,
            "policy_name": policy_name,
            "expires_at": None,
        }

    if registry_record.artifact_status == "deleted":
        return {
            "eligible": False,
            "reason": "already_deleted",
            "policy_id": policy_id,
            "policy_name": policy_name,
            "expires_at": _iso_utc(registry_record.retention_expires_at),
        }

    if registry_record.retention_hold:
        return {
            "eligible": False,
            "reason": "retention_hold_active",
            "policy_id": policy_id,
            "policy_name": policy_name,
            "expires_at": _iso_utc(registry_record.retention_expires_at),
        }

    if registry_record.artifact_status in {"corrupted", "manual_review_required"} or registry_record.integrity_status in {"corrupted", "manual_review_required"}:
        return {
            "eligible": False,
            "reason": "manual_review_required",
            "policy_id": policy_id,
            "policy_name": policy_name,
            "expires_at": _iso_utc(registry_record.retention_expires_at),
        }

    if policy is None or not policy.enabled:
        return {
            "eligible": False,
            "reason": "policy_disabled_or_missing",
            "policy_id": policy_id,
            "policy_name": policy_name,
            "expires_at": _iso_utc(registry_record.retention_expires_at),
        }

    prot_reason = db_refs["protected_paths"].get(storage_path)
    if prot_reason:
        return {
            "eligible": False,
            "reason": f"protected_reference:{prot_reason}",
            "policy_id": policy_id,
            "policy_name": policy_name,
            "expires_at": _iso_utc(registry_record.retention_expires_at),
        }

    ref_info = db_refs["references_by_path"].get(storage_path)
    if policy.preserve_if_referenced and ref_info:
        # Preserve remediation artifacts unless Phase 8.6 retention_expires_at explicitly elapsed
        stype = ref_info.get("source_type")
        if stype in {"remediation_execution_staging", "remediation_execution_archive"}:
            ex_exp = ref_info.get("retention_expires_at")
            if ex_exp is None or ex_exp > current_time:
                return {
                    "eligible": False,
                    "reason": f"protected_remediation_reference:{ref_info['source_id']}",
                    "policy_id": policy_id,
                    "policy_name": policy_name,
                    "expires_at": _iso_utc(ex_exp),
                }

    base_ts = _to_utc(registry_record.created_at) or _to_utc(created_or_modified_at)
    if base_ts is None:
        return {
            "eligible": False,
            "reason": "missing_timestamp_preserved",
            "policy_id": policy_id,
            "policy_name": policy_name,
            "expires_at": None,
        }

    expires_at = _to_utc(registry_record.retention_expires_at) or (
        base_ts + timedelta(days=policy.retention_days)
    )
    min_age_cutoff = base_ts + timedelta(hours=policy.minimum_age_hours)

    if current_time < min_age_cutoff:
        return {
            "eligible": False,
            "reason": f"below_minimum_age_hours:{policy.minimum_age_hours}",
            "policy_id": policy_id,
            "policy_name": policy_name,
            "expires_at": _iso_utc(expires_at),
        }

    if current_time < expires_at:
        return {
            "eligible": False,
            "reason": "within_retention_window",
            "policy_id": policy_id,
            "policy_name": policy_name,
            "expires_at": _iso_utc(expires_at),
        }

    return {
        "eligible": True,
        "reason": f"expired_under_policy:{policy.policy_name}",
        "policy_id": policy_id,
        "policy_name": policy_name,
        "expires_at": _iso_utc(expires_at),
    }
