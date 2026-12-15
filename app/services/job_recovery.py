from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from sqlalchemy.orm import sessionmaker

from app.models import BackgroundJob, BackgroundJobEvent, WorkerHeartbeat
from app.services.job_artifact_storage import (
    JobArtifactIntegrityError,
    JobArtifactSecurityError,
    resolve_and_verify_job_artifact,
)
from app.services.job_retry import evaluate_retry_decision
from app.services.notification_service import emit_alert_event_safe


DEFAULT_WORKER_STALE_SECONDS = 90


def _to_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def recover_stale_jobs(
    db,
    *,
    now_utc: datetime | None = None,
    worker_stale_seconds: int = DEFAULT_WORKER_STALE_SECONDS,
    artifact_root: Path | None = None,
    allowed_extra_roots: tuple[Path, ...] = (),
    actor_id: str = "system_recovery",
) -> dict[str, Any]:
    """Recover background jobs stuck in 'running' past lease expiry safely & idempotently.

    Genuinely active jobs (lease_expires_at > now_utc) are never touched.
    """
    current_time = now_utc or datetime.now(timezone.utc)

    # 1. Mark stale workers whose heartbeat has lapsed
    hb_cutoff = current_time - timedelta(seconds=worker_stale_seconds)
    active_workers = (
        db.query(WorkerHeartbeat)
        .filter(WorkerHeartbeat.status.in_(("starting", "idle", "busy")))
        .all()
    )
    stale_worker_ids: list[str] = []
    for w in active_workers:
        last_hb = _to_utc(w.last_heartbeat_at)
        if last_hb is None or last_hb < hb_cutoff:
            w.status = "stale"
            w.active_job_id = None
            stale_worker_ids.append(w.worker_id)

    # 2. Inspect running jobs ONLY when execution lease is expired
    running_jobs = (
        db.query(BackgroundJob)
        .filter(BackgroundJob.job_status == "running")
        .all()
    )

    requeued_job_ids: list[str] = []
    failed_job_ids: list[str] = []
    active_untouched_count = 0

    for job in running_jobs:
        lease_exp = _to_utc(job.lease_expires_at)
        if lease_exp is not None and lease_exp > current_time:
            active_untouched_count += 1
            continue

        # Atomic conditional state guard so concurrent recovery calls never double-recover
        previous_worker = job.worker_id
        updated = (
            db.query(BackgroundJob)
            .filter(
                BackgroundJob.job_id == job.job_id,
                BackgroundJob.job_status == "running",
            )
            .update(
                {
                    BackgroundJob.worker_id: None,
                    BackgroundJob.lease_expires_at: None,
                },
                synchronize_session=False,
            )
        )
        if updated != 1:
            continue

        db.refresh(job)

        artifact_ok = True
        artifact_err = None
        try:
            resolve_and_verify_job_artifact(
                artifact_path=job.input_artifact_path,
                expected_sha256=job.input_artifact_sha256,
                artifact_root=artifact_root,
                allowed_extra_roots=allowed_extra_roots,
            )
        except (JobArtifactIntegrityError, JobArtifactSecurityError) as exc:
            artifact_ok = False
            artifact_err = str(exc)

        if not artifact_ok:
            new_status = "failed"
            err_cat = "artifact_integrity_error"
            safe_err = f"Recovered after expired worker lease; artifact unavailable: {artifact_err}"
            next_retry = None
            job.completed_at = current_time
        else:
            decision = evaluate_retry_decision(
                error_message="Worker execution lease expired before completion",
                attempt_count=job.attempt_count,
                max_attempts=job.max_attempts,
                explicit_category="worker_lease_expired",
            )
            err_cat = decision["error_category"]
            if decision["should_retry"]:
                new_status = "retry_wait"
                next_retry = current_time + timedelta(seconds=float(decision["delay_seconds"]))
                safe_err = (
                    job.safe_error_summary
                    or "Worker lease expired; queued for safe controlled retry."
                )
            else:
                new_status = "failed"
                next_retry = None
                job.completed_at = current_time
                safe_err = (
                    job.safe_error_summary
                    or "Job marked failed after worker interruption exceeded maximum retry attempts."
                )

        job.job_status = new_status
        job.next_retry_at = next_retry
        job.last_error_category = err_cat
        job.safe_error_summary = safe_err
        job.heartbeat_at = current_time

        db.add(
            BackgroundJobEvent(
                event_id=f"evt-{uuid4().hex[:16]}",
                job_id=job.job_id,
                previous_status="running",
                new_status=new_status,
                event_type="recovered",
                attempt_number=job.attempt_count,
                worker_id=previous_worker,
                actor_id=actor_id,
                error_category=err_cat,
                safe_details=safe_err,
                created_at=current_time,
            )
        )

        if new_status == "retry_wait":
            requeued_job_ids.append(job.job_id)
        else:
            failed_job_ids.append(job.job_id)

    db.commit()
    bind_factory = sessionmaker(bind=db.get_bind(), autoflush=False, autocommit=False) if db.get_bind() is not None else None

    for w_id in stale_worker_ids:
        emit_alert_event_safe(
            event_type="worker_stale",
            title=f"Worker stale/unavailable: {w_id}",
            message=f"Worker '{w_id}' missed heartbeat threshold ({worker_stale_seconds}s).",
            source_type="worker",
            source_id=f"{w_id}:{current_time.date().isoformat()}",
            metadata={"worker_id": w_id, "stale_seconds": worker_stale_seconds},
            preferred_session_factory=bind_factory,
        )

    for f_jid in failed_job_ids:
        emit_alert_event_safe(
            event_type="job_failure",
            title=f"Recovered job marked failed: {f_jid}",
            message=f"Job {f_jid} could not be recovered after lease expiration.",
            source_type="background_job",
            source_id=f_jid,
            metrics={"failure_streak": 1},
            metadata={"job_id": f_jid, "recovery": True},
            preferred_session_factory=bind_factory,
        )

    return {
        "recovered_count": len(requeued_job_ids) + len(failed_job_ids),
        "requeued_job_ids": requeued_job_ids,
        "failed_job_ids": failed_job_ids,
        "active_untouched_count": active_untouched_count,
        "stale_worker_ids": stale_worker_ids,
    }
