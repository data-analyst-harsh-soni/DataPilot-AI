from __future__ import annotations

from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.database import engine
from app.models import (
    BackgroundJob,
    BackgroundJobEvent,
    DataOpsRun,
)
from app.services.failure_analyzer import sanitize_error_summary
from app.services.job_artifact_storage import (
    JobArtifactIntegrityError,
    JobArtifactSecurityError,
    resolve_and_verify_job_artifact,
    store_job_artifact_bytes,
)
from app.services.job_retry import (
    DEFAULT_MAX_ATTEMPTS,
    NON_RETRYABLE_CATEGORIES,
)


SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)

VALID_JOB_TYPES = {
    "dataops_pipeline",
    "daily_bi_pipeline",
    "auth_cleanup",
    "ecom_periodic_report",
    "ecom_sync_ingest",
    "ecom_daily_orchestration",
}
VALID_JOB_STATUSES = {
    "queued",
    "scheduled",
    "running",
    "retry_wait",
    "completed",
    "failed",
    "cancelled",
}
ACTIVE_NON_TERMINAL_STATUSES = {"queued", "scheduled", "running", "retry_wait"}
TERMINAL_STATUSES = {"completed", "failed", "cancelled"}

ALLOWED_JOB_TRANSITIONS: dict[str, set[str]] = {
    "queued": {"running", "cancelled"},
    "scheduled": {"queued", "running", "cancelled"},
    "retry_wait": {"queued", "running", "cancelled", "failed"},
    "running": {"completed", "retry_wait", "failed"},
    "completed": set(),
    "failed": {"queued"},  # Allowed ONLY via explicit authorized manual retry
    "cancelled": set(),
}


class JobNotFoundError(Exception):
    """Raised when a requested background job cannot be found."""


class JobConflictError(Exception):
    """Raised when an invalid state transition or duplicate concurrent operation occurs."""


class JobValidationError(Exception):
    """Raised when job submission inputs or transition arguments are invalid."""


class JobEligibilityError(Exception):
    """Raised when a job is not eligible for retry or artifact verification fails."""


def _to_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _iso_utc(dt: datetime | None) -> str | None:
    utc_dt = _to_utc(dt)
    return utc_dt.isoformat() if utc_dt is not None else None


def validate_job_transition(current_status: str, target_status: str) -> None:
    """Validate explicit job lifecycle state transitions."""
    if current_status not in VALID_JOB_STATUSES or target_status not in VALID_JOB_STATUSES:
        raise JobValidationError(f"Unsupported job status transition: {current_status} -> {target_status}")
    allowed = ALLOWED_JOB_TRANSITIONS.get(current_status, set())
    if target_status not in allowed:
        raise JobConflictError(
            f"Transition from '{current_status}' to '{target_status}' is not permitted."
        )


def _safe_artifact_status(job: BackgroundJob) -> str:
    if job.artifact_cleaned_at is not None:
        return "cleaned"
    try:
        path = Path(job.input_artifact_path)
        return "available" if path.exists() and path.is_file() else "missing"
    except Exception:
        return "unavailable"


def serialize_job(job: BackgroundJob, *, include_events: bool = False, db=None) -> dict[str, Any]:
    """Serialize BackgroundJob safely without exposing internal host filesystem paths."""
    payload: dict[str, Any] = {
        "job_id": job.job_id,
        "job_type": job.job_type,
        "job_status": job.job_status,
        "priority": job.priority,
        "dataset_name": job.dataset_name,
        "original_filename": job.original_filename,
        "artifact_status": _safe_artifact_status(job),
        "input_artifact_sha256": job.input_artifact_sha256,
        "artifact_cleaned_at": _iso_utc(job.artifact_cleaned_at),
        "created_by": job.created_by,
        "created_role": job.created_role,
        "created_at": _iso_utc(job.created_at),
        "scheduled_at": _iso_utc(job.scheduled_at),
        "started_at": _iso_utc(job.started_at),
        "completed_at": _iso_utc(job.completed_at),
        "duration_ms": job.duration_ms,
        "attempt_count": job.attempt_count,
        "max_attempts": job.max_attempts,
        "next_retry_at": _iso_utc(job.next_retry_at),
        "last_error_category": job.last_error_category,
        "safe_error_summary": sanitize_error_summary(job.safe_error_summary),
        "result_reference": job.result_reference,
        "worker_id": job.worker_id,
        "lease_expires_at": _iso_utc(job.lease_expires_at),
        "heartbeat_at": _iso_utc(job.heartbeat_at),
        "idempotency_key": job.idempotency_key,
        "schedule_id": job.schedule_id,
        "schedule_occurrence_key": job.schedule_occurrence_key,
        "cancelled_at": _iso_utc(job.cancelled_at),
        "cancelled_by": job.cancelled_by,
    }

    if include_events and db is not None:
        events = (
            db.query(BackgroundJobEvent)
            .filter(BackgroundJobEvent.job_id == job.job_id)
            .order_by(BackgroundJobEvent.created_at.asc(), BackgroundJobEvent.id.asc())
            .all()
        )
        payload["events"] = [
            {
                "event_id": ev.event_id,
                "previous_status": ev.previous_status,
                "new_status": ev.new_status,
                "event_type": ev.event_type,
                "attempt_number": ev.attempt_number,
                "worker_id": ev.worker_id,
                "actor_id": ev.actor_id,
                "error_category": ev.error_category,
                "safe_details": sanitize_error_summary(ev.safe_details),
                "created_at": _iso_utc(ev.created_at),
            }
            for ev in events
        ]

        associated_run = None
        if job.result_reference:
            run = (
                db.query(
                    DataOpsRun.run_id,
                    DataOpsRun.dataset,
                    DataOpsRun.status,
                    DataOpsRun.started_at,
                    DataOpsRun.completed_at,
                    DataOpsRun.duration_ms,
                )
                .filter(DataOpsRun.run_id == job.result_reference)
                .first()
            )
            if run:
                associated_run = {
                    "run_id": run.run_id,
                    "dataset": run.dataset,
                    "status": run.status,
                    "started_at": _iso_utc(run.started_at),
                    "completed_at": _iso_utc(run.completed_at),
                    "duration_ms": run.duration_ms,
                }
        payload["associated_run"] = associated_run

    return payload


def record_job_event(
    db,
    *,
    job_id: str,
    previous_status: str | None,
    new_status: str,
    event_type: str,
    attempt_number: int = 0,
    worker_id: str | None = None,
    actor_id: str | None = None,
    error_category: str | None = None,
    safe_details: str | None = None,
    created_at: datetime | None = None,
) -> BackgroundJobEvent:
    event = BackgroundJobEvent(
        event_id=f"evt-{uuid4().hex[:16]}",
        job_id=job_id,
        previous_status=previous_status,
        new_status=new_status,
        event_type=event_type,
        attempt_number=attempt_number,
        worker_id=worker_id,
        actor_id=actor_id,
        error_category=error_category,
        safe_details=sanitize_error_summary(safe_details),
        created_at=created_at or datetime.now(timezone.utc),
    )
    db.add(event)
    return event


def submit_background_job(
    *,
    original_filename: str | None,
    payload_bytes: bytes,
    created_by: str,
    created_role: str | None = None,
    job_type: str = "dataops_pipeline",
    priority: int = 100,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    scheduled_at: datetime | None = None,
    idempotency_key: str | None = None,
    artifact_root: Path | None = None,
) -> dict[str, Any]:
    """Validate uploaded input, store durable artifact, and queue a BackgroundJob."""
    norm_type = (job_type or "dataops_pipeline").strip().lower()
    if norm_type not in VALID_JOB_TYPES:
        raise JobValidationError(f"Unsupported job_type: {job_type}")
    if not (1 <= priority <= 1000):
        raise JobValidationError("priority must be between 1 and 1000.")
    if not (1 <= max_attempts <= 20):
        raise JobValidationError("max_attempts must be between 1 and 20.")

    clean_idem = idempotency_key.strip() if isinstance(idempotency_key, str) and idempotency_key.strip() else None

    db = SessionLocal()
    try:
        if clean_idem:
            existing = (
                db.query(BackgroundJob)
                .filter(BackgroundJob.idempotency_key == clean_idem)
                .first()
            )
            if existing:
                data = serialize_job(existing)
                data["duplicate_prevented"] = True
                return data

        job_id = f"job-{uuid4().hex[:16]}"
        stored = store_job_artifact_bytes(
            owner_scope=job_id,
            original_filename=original_filename,
            payload=payload_bytes,
            artifact_root=artifact_root,
        )

        now_utc = datetime.now(timezone.utc)
        sched_utc = _to_utc(scheduled_at)
        initial_status = "scheduled" if sched_utc is not None and sched_utc > now_utc else "queued"

        job = BackgroundJob(
            job_id=job_id,
            job_type=norm_type,
            job_status=initial_status,
            priority=priority,
            dataset_name=stored["original_filename"],
            original_filename=stored["original_filename"],
            input_artifact_path=stored["artifact_path"],
            input_artifact_sha256=stored["sha256"],
            created_by=created_by,
            created_role=created_role,
            created_at=now_utc,
            scheduled_at=sched_utc,
            attempt_count=0,
            max_attempts=max_attempts,
            idempotency_key=clean_idem,
        )
        db.add(job)
        record_job_event(
            db,
            job_id=job_id,
            previous_status=None,
            new_status=initial_status,
            event_type="submitted",
            attempt_number=0,
            actor_id=created_by,
            safe_details=f"Queued artifact '{stored['original_filename']}' ({stored['size_bytes']} bytes).",
            created_at=now_utc,
        )
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            if clean_idem:
                existing = (
                    db.query(BackgroundJob)
                    .filter(BackgroundJob.idempotency_key == clean_idem)
                    .first()
                )
                if existing:
                    data = serialize_job(existing)
                    data["duplicate_prevented"] = True
                    return data
            raise

        db.refresh(job)
        out = serialize_job(job)
        out["duplicate_prevented"] = False
        return out
    finally:
        db.close()


def create_job_from_schedule_in_session(
    db,
    *,
    schedule_id: str,
    occurrence_key: str,
    original_filename: str,
    artifact_path: str,
    artifact_sha256: str,
    owner_id: str,
    owner_role: str | None,
    job_type: str,
    priority: int,
    max_attempts: int,
    scheduled_at: datetime,
) -> BackgroundJob | None:
    """Create a queued BackgroundJob tied idempotently to a single schedule occurrence."""
    now_utc = datetime.now(timezone.utc)
    job_id = f"job-{uuid4().hex[:16]}"
    idem_key = f"schedule:{schedule_id}:{occurrence_key}"

    existing = (
        db.query(BackgroundJob)
        .filter(BackgroundJob.idempotency_key == idem_key)
        .first()
    )
    if existing:
        return None

    job = BackgroundJob(
        job_id=job_id,
        job_type=job_type,
        job_status="queued",
        priority=priority,
        dataset_name=original_filename,
        original_filename=original_filename,
        input_artifact_path=artifact_path,
        input_artifact_sha256=artifact_sha256,
        created_by=f"scheduler:{owner_id}",
        created_role=owner_role,
        created_at=now_utc,
        scheduled_at=_to_utc(scheduled_at),
        attempt_count=0,
        max_attempts=max_attempts,
        idempotency_key=idem_key,
        schedule_id=schedule_id,
        schedule_occurrence_key=occurrence_key,
    )
    db.add(job)
    record_job_event(
        db,
        job_id=job_id,
        previous_status=None,
        new_status="queued",
        event_type="scheduled_dispatch",
        attempt_number=0,
        actor_id="scheduler_leader",
        safe_details=f"Dispatched by schedule '{schedule_id}' ({occurrence_key}).",
        created_at=now_utc,
    )
    return job


def list_background_jobs(
    *,
    page: int = 1,
    page_size: int = 10,
    status: str | None = None,
    job_type: str | None = None,
    dataset: str | None = None,
    start_date: date | None = None,
    end_date: date | None = None,
) -> dict[str, Any]:
    db = SessionLocal()
    try:
        query = db.query(BackgroundJob)
        if status:
            query = query.filter(BackgroundJob.job_status == status.strip().lower())
        if job_type:
            query = query.filter(BackgroundJob.job_type == job_type.strip().lower())
        if dataset:
            query = query.filter(BackgroundJob.dataset_name.ilike(f"%{dataset.strip()}%"))
        if start_date is not None:
            query = query.filter(
                BackgroundJob.created_at >= datetime.combine(start_date, time.min, tzinfo=timezone.utc)
            )
        if end_date is not None:
            query = query.filter(
                BackgroundJob.created_at < datetime.combine(end_date + timedelta(days=1), time.min, tzinfo=timezone.utc)
            )

        total = query.count()
        rows = (
            query.order_by(BackgroundJob.created_at.desc(), BackgroundJob.id.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
            .all()
        )
        total_pages = (total + page_size - 1) // page_size if total else 0

        # Overview counts across all jobs cleanly via group_by
        from sqlalchemy import func

        counts_rows = (
            db.query(BackgroundJob.job_status, func.count(BackgroundJob.id))
            .group_by(BackgroundJob.job_status)
            .all()
        )
        counts_map = {st: cnt for st, cnt in counts_rows}

        return {
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": total_pages,
            "overview": {
                "total_jobs": sum(counts_map.values()),
                "queued_jobs": counts_map.get("queued", 0),
                "scheduled_jobs": counts_map.get("scheduled", 0),
                "running_jobs": counts_map.get("running", 0),
                "retry_wait_jobs": counts_map.get("retry_wait", 0),
                "completed_jobs": counts_map.get("completed", 0),
                "failed_jobs": counts_map.get("failed", 0),
                "cancelled_jobs": counts_map.get("cancelled", 0),
            },
            "jobs": [serialize_job(j) for j in rows],
        }
    finally:
        db.close()


def get_background_job_detail(job_id: str) -> dict[str, Any] | None:
    db = SessionLocal()
    try:
        job = db.query(BackgroundJob).filter(BackgroundJob.job_id == job_id).first()
        if not job:
            return None
        return serialize_job(job, include_events=True, db=db)
    finally:
        db.close()


def cancel_background_job(job_id: str, *, actor_id: str) -> dict[str, Any]:
    db = SessionLocal()
    try:
        job = db.query(BackgroundJob).filter(BackgroundJob.job_id == job_id).first()
        if not job:
            raise JobNotFoundError(f"Background job not found: {job_id}")

        validate_job_transition(job.job_status, "cancelled")

        now_utc = datetime.now(timezone.utc)
        prev_status = job.job_status
        updated = (
            db.query(BackgroundJob)
            .filter(
                BackgroundJob.job_id == job_id,
                BackgroundJob.job_status.in_(("queued", "scheduled", "retry_wait")),
            )
            .update(
                {
                    BackgroundJob.job_status: "cancelled",
                    BackgroundJob.cancelled_at: now_utc,
                    BackgroundJob.cancelled_by: actor_id,
                    BackgroundJob.next_retry_at: None,
                    BackgroundJob.worker_id: None,
                    BackgroundJob.lease_expires_at: None,
                },
                synchronize_session=False,
            )
        )
        if updated != 1:
            db.rollback()
            raise JobConflictError(
                f"Job '{job_id}' could not be cancelled because its status changed concurrently."
            )

        record_job_event(
            db,
            job_id=job_id,
            previous_status=prev_status,
            new_status="cancelled",
            event_type="cancelled",
            attempt_number=job.attempt_count,
            actor_id=actor_id,
            error_category="manual_cancellation",
            safe_details=f"Cancelled by {actor_id}.",
            created_at=now_utc,
        )
        db.commit()
        db.refresh(job)
        return serialize_job(job, include_events=True, db=db)
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def retry_background_job(
    job_id: str,
    *,
    actor_id: str,
    artifact_root: Path | None = None,
    allowed_extra_roots: tuple[Path, ...] = (),
) -> dict[str, Any]:
    """Manually re-queue an eligible failed job without exceeding policy limits."""
    db = SessionLocal()
    try:
        job = db.query(BackgroundJob).filter(BackgroundJob.job_id == job_id).first()
        if not job:
            raise JobNotFoundError(f"Background job not found: {job_id}")

        validate_job_transition(job.job_status, "queued")

        if job.last_error_category in NON_RETRYABLE_CATEGORIES:
            raise JobEligibilityError(
                f"Job '{job_id}' failed with permanent error '{job.last_error_category}' and cannot be retried."
            )

        if job.attempt_count >= job.max_attempts:
            raise JobEligibilityError(
                f"Job '{job_id}' reached maximum attempt limit ({job.attempt_count}/{job.max_attempts})."
            )

        try:
            resolve_and_verify_job_artifact(
                artifact_path=job.input_artifact_path,
                expected_sha256=job.input_artifact_sha256,
                artifact_root=artifact_root,
                allowed_extra_roots=allowed_extra_roots,
            )
        except (JobArtifactIntegrityError, JobArtifactSecurityError) as exc:
            raise JobEligibilityError(
                f"Job '{job_id}' artifact failed verification: {exc}"
            ) from exc

        now_utc = datetime.now(timezone.utc)
        updated = (
            db.query(BackgroundJob)
            .filter(
                BackgroundJob.job_id == job_id,
                BackgroundJob.job_status == "failed",
            )
            .update(
                {
                    BackgroundJob.job_status: "queued",
                    BackgroundJob.completed_at: None,
                    BackgroundJob.next_retry_at: None,
                    BackgroundJob.worker_id: None,
                    BackgroundJob.lease_expires_at: None,
                },
                synchronize_session=False,
            )
        )
        if updated != 1:
            db.rollback()
            raise JobConflictError("Job state changed concurrently during manual retry.")

        record_job_event(
            db,
            job_id=job_id,
            previous_status="failed",
            new_status="queued",
            event_type="manual_retry",
            attempt_number=job.attempt_count,
            actor_id=actor_id,
            safe_details=f"Manually re-queued by {actor_id}.",
            created_at=now_utc,
        )
        db.commit()
        db.refresh(job)
        return serialize_job(job, include_events=True, db=db)
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
