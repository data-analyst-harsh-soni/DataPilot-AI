from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
import json
import os
from pathlib import Path
from time import perf_counter
import threading
from typing import Any
from uuid import uuid4
from zoneinfo import ZoneInfo

from sqlalchemy import and_, or_, text

from app.core.auth import AuthenticatedPrincipal, VALID_ROLES
from app.models import BackgroundJob, DataOpsRun, WorkerHeartbeat
from app.services import background_job_service, bi_ingestion_service, dataops_orchestrator, ecom_reporting_service, ecom_sync_orchestrator, job_scheduler
from app.services.notification_service import emit_alert_event_safe
from app.services.failure_analyzer import get_failed_stages, sanitize_error_summary
from app.services.job_artifact_storage import (
    JobArtifactIntegrityError,
    JobArtifactSecurityError,
    resolve_and_verify_job_artifact,
)
from app.services.job_recovery import DEFAULT_WORKER_STALE_SECONDS, recover_stale_jobs
from app.services.job_retry import evaluate_retry_decision


DEFAULT_POLL_INTERVAL_SECONDS = max(
    0.5, float(os.getenv("JOB_WORKER_POLL_INTERVAL_SECONDS", "5"))
)
DEFAULT_LEASE_SECONDS = max(
    10, int(os.getenv("JOB_EXECUTION_LEASE_SECONDS", "120"))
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


def _resolve_existing_run_ref(db, report: dict[str, Any] | None) -> str | None:
    candidate = report.get("run_id") if isinstance(report, dict) else None
    if not candidate:
        return None
    exists = db.query(DataOpsRun.run_id).filter(DataOpsRun.run_id == candidate).first()
    return candidate if exists else None


def upsert_worker_heartbeat(
    db,
    *,
    worker_id: str,
    worker_type: str = "job_worker",
    status: str = "idle",
    active_job_id: str | None = None,
    processed_delta: int = 0,
    failed_delta: int = 0,
    last_successful_at: datetime | None = None,
    now_utc: datetime | None = None,
) -> bool:
    current_time = now_utc or datetime.now(timezone.utc)
    hb = db.query(WorkerHeartbeat).filter(WorkerHeartbeat.worker_id == worker_id).first()
    recovered_from_stale = False
    if hb is None:
        hb = WorkerHeartbeat(
            worker_id=worker_id,
            worker_type=worker_type,
            status=status,
            active_job_id=active_job_id,
            last_heartbeat_at=current_time,
            last_successful_at=last_successful_at,
            started_at=current_time,
            jobs_processed=max(0, processed_delta),
            jobs_failed=max(0, failed_delta),
        )
        db.add(hb)
    else:
        if hb.status == "stale" and status in ("idle", "busy"):
            recovered_from_stale = True
        hb.status = status
        hb.active_job_id = active_job_id
        hb.last_heartbeat_at = current_time
        hb.jobs_processed = (hb.jobs_processed or 0) + max(0, processed_delta)
        hb.jobs_failed = (hb.jobs_failed or 0) + max(0, failed_delta)
        if last_successful_at is not None:
            hb.last_successful_at = last_successful_at
    return recovered_from_stale


def claim_next_job(
    db,
    *,
    worker_id: str,
    lease_seconds: int = DEFAULT_LEASE_SECONDS,
    now_utc: datetime | None = None,
) -> str | None:
    """Atomically claim the highest-priority eligible job for execution.

    Uses `SELECT ... FOR UPDATE SKIP LOCKED` on PostgreSQL so concurrent workers
    never claim or block on the same job. Falls back to optimistic conditional
    UPDATE on SQLite (single-process tests only).
    """
    current_time = now_utc or datetime.now(timezone.utc)
    lease_expires = current_time + timedelta(seconds=lease_seconds)

    due_filter = or_(
        BackgroundJob.job_status == "queued",
        and_(
            BackgroundJob.job_status == "scheduled",
            BackgroundJob.scheduled_at <= current_time,
        ),
        and_(
            BackgroundJob.job_status == "retry_wait",
            or_(
                BackgroundJob.next_retry_at.is_(None),
                BackgroundJob.next_retry_at <= current_time,
            ),
        ),
    )

    dialect_name = db.get_bind().dialect.name if db.get_bind() is not None else ""

    if dialect_name == "postgresql":
        row = (
            db.query(BackgroundJob)
            .filter(due_filter)
            .order_by(BackgroundJob.priority.asc(), BackgroundJob.created_at.asc(), BackgroundJob.id.asc())
            .with_for_update(skip_locked=True)
            .first()
        )
        if row is None:
            return None

        prev_status = row.job_status
        row.job_status = "running"
        row.worker_id = worker_id
        row.lease_expires_at = lease_expires
        row.heartbeat_at = current_time
        if row.started_at is None:
            row.started_at = current_time
        row.next_retry_at = None
        row.attempt_count = (row.attempt_count or 0) + 1

        background_job_service.record_job_event(
            db,
            job_id=row.job_id,
            previous_status=prev_status,
            new_status="running",
            event_type="claimed",
            attempt_number=row.attempt_count,
            worker_id=worker_id,
            actor_id=worker_id,
            safe_details=f"Claimed by PostgreSQL SKIP LOCKED worker '{worker_id}'.",
            created_at=current_time,
        )
        upsert_worker_heartbeat(
            db,
            worker_id=worker_id,
            status="busy",
            active_job_id=row.job_id,
            now_utc=current_time,
        )
        db.commit()
        return row.job_id

    # Conditional optimistic fallback for SQLite unit tests
    candidates = (
        db.query(BackgroundJob.job_id, BackgroundJob.job_status, BackgroundJob.attempt_count, BackgroundJob.started_at)
        .filter(due_filter)
        .order_by(BackgroundJob.priority.asc(), BackgroundJob.created_at.asc(), BackgroundJob.id.asc())
        .limit(5)
        .all()
    )
    for cand in candidates:
        updated = (
            db.query(BackgroundJob)
            .filter(
                BackgroundJob.job_id == cand.job_id,
                BackgroundJob.job_status == cand.job_status,
            )
            .update(
                {
                    BackgroundJob.job_status: "running",
                    BackgroundJob.worker_id: worker_id,
                    BackgroundJob.lease_expires_at: lease_expires,
                    BackgroundJob.heartbeat_at: current_time,
                    BackgroundJob.started_at: cand.started_at or current_time,
                    BackgroundJob.next_retry_at: None,
                    BackgroundJob.attempt_count: (cand.attempt_count or 0) + 1,
                },
                synchronize_session=False,
            )
        )
        if updated == 1:
            background_job_service.record_job_event(
                db,
                job_id=cand.job_id,
                previous_status=cand.job_status,
                new_status="running",
                event_type="claimed",
                attempt_number=(cand.attempt_count or 0) + 1,
                worker_id=worker_id,
                actor_id=worker_id,
                safe_details=f"Claimed by worker '{worker_id}'.",
                created_at=current_time,
            )
            upsert_worker_heartbeat(
                db,
                worker_id=worker_id,
                status="busy",
                active_job_id=cand.job_id,
                now_utc=current_time,
            )
            db.commit()
            return cand.job_id
    return None


def renew_job_lease(
    db,
    *,
    job_id: str,
    worker_id: str,
    lease_seconds: int = DEFAULT_LEASE_SECONDS,
) -> bool:
    """Extend an active worker's execution lease if it still owns the job."""
    now_utc = datetime.now(timezone.utc)
    updated = (
        db.query(BackgroundJob)
        .filter(
            BackgroundJob.job_id == job_id,
            BackgroundJob.job_status == "running",
            BackgroundJob.worker_id == worker_id,
        )
        .update(
            {
                BackgroundJob.heartbeat_at: now_utc,
                BackgroundJob.lease_expires_at: now_utc + timedelta(seconds=lease_seconds),
            },
            synchronize_session=False,
        )
    )
    upsert_worker_heartbeat(
        db,
        worker_id=worker_id,
        status="busy",
        active_job_id=job_id,
        now_utc=now_utc,
    )
    db.commit()
    return updated == 1


def execute_claimed_job(
    job_id: str,
    *,
    worker_id: str,
    artifact_root: Path | None = None,
    allowed_extra_roots: tuple[Path, ...] = (),
    base_retry_delay_seconds: float | None = None,
    max_retry_delay_seconds: float | None = None,
) -> dict[str, Any]:
    """Execute a claimed running job against the existing DataOps pipeline."""
    start_perf = perf_counter()
    db = background_job_service.SessionLocal()
    try:
        job = db.query(BackgroundJob).filter(BackgroundJob.job_id == job_id).first()
        if not job or job.job_status != "running" or job.worker_id != worker_id:
            return {"job_id": job_id, "outcome": "skipped_not_owner"}

        # 1. Integrity check before execution
        try:
            verified_path = resolve_and_verify_job_artifact(
                artifact_path=job.input_artifact_path,
                expected_sha256=job.input_artifact_sha256,
                artifact_root=artifact_root,
                allowed_extra_roots=allowed_extra_roots,
            )
        except (JobArtifactIntegrityError, JobArtifactSecurityError) as exc:
            now_utc = datetime.now(timezone.utc)
            safe_err = sanitize_error_summary(exc) or "Artifact integrity check failed"
            job.job_status = "failed"
            job.completed_at = now_utc
            job.duration_ms = round((perf_counter() - start_perf) * 1000, 2)
            job.last_error_category = "artifact_integrity_error"
            job.safe_error_summary = safe_err
            job.worker_id = None
            job.lease_expires_at = None
            background_job_service.record_job_event(
                db,
                job_id=job.job_id,
                previous_status="running",
                new_status="failed",
                event_type="artifact_verification_failed",
                attempt_number=job.attempt_count,
                worker_id=worker_id,
                error_category="artifact_integrity_error",
                safe_details=safe_err,
                created_at=now_utc,
            )
            upsert_worker_heartbeat(
                db,
                worker_id=worker_id,
                status="idle",
                active_job_id=None,
                failed_delta=1,
                now_utc=now_utc,
            )
            db.commit()
            return {"job_id": job_id, "outcome": "failed", "error_category": "artifact_integrity_error"}

        orig_name = job.original_filename
        job_type_val = (job.job_type or "dataops_pipeline").strip().lower()
        created_by_val = job.created_by
        created_role_val = job.created_role
        schedule_id_val = job.schedule_id
        sched_occ_val = job.schedule_occurrence_key
        idem_val = job.idempotency_key
        attempt_no = job.attempt_count
        max_att = job.max_attempts
    finally:
        db.close()

    # 2. Run existing DataOps pipeline or daily BI pipeline outside short lock transaction
    report: dict[str, Any] | None = None
    exec_error: str | None = None
    try:
        if job_type_val == "daily_bi_pipeline":
            role_for_run = (
                created_role_val
                if isinstance(created_role_val, str) and created_role_val in VALID_ROLES
                else "data_steward"
            )
            worker_principal = AuthenticatedPrincipal(
                reviewer_id=created_by_val or f"worker:{worker_id}",
                role=role_for_run,
            )
            payload_bytes = verified_path.read_bytes()
            connector = bi_ingestion_service.UploadedBytesConnector(
                filename=orig_name or verified_path.name,
                payload_bytes=payload_bytes,
                source_name="scheduled_daily_pipeline",
            )
            bi_result = bi_ingestion_service.ingest_from_connector(
                connector,
                idempotency_key=idem_val or sched_occ_val or job_id,
                principal=worker_principal,
            )
            batch_info = bi_result.get("batch") or {}
            run_ref = batch_info.get("dataops_run_id")
            report = {
                "status": "completed",
                "run_id": run_ref,
                "batch_id": batch_info.get("batch_id"),
                "duplicate_skipped": bool(bi_result.get("duplicate_skipped")),
                "duration_ms": round((perf_counter() - start_perf) * 1000, 2),
            }
        elif job_type_val == "ecom_periodic_report":
            cfg_raw = verified_path.read_bytes().decode("utf-8").strip()
            cfg = json.loads(cfg_raw) if cfg_raw else {}
            if not isinstance(cfg, dict):
                raise ValueError("ecom_periodic_report job config must be a JSON object.")
            role_for_run = (
                created_role_val
                if isinstance(created_role_val, str) and created_role_val in VALID_ROLES
                else "data_steward"
            )
            worker_principal = AuthenticatedPrincipal(
                reviewer_id=created_by_val or f"worker:{worker_id}",
                role=role_for_run,
            )
            p_date_raw = cfg.get("period_date")
            p_date = date.fromisoformat(str(p_date_raw)) if p_date_raw else None
            if p_date is None and not cfg.get("period_key"):
                offset_days = int(cfg.get("period_offset_days", 0) or 0)
                p_date = datetime.now(ZoneInfo("Asia/Kolkata")).date() + timedelta(days=offset_days)
            raw_fmts = cfg.get("export_formats")
            fmt_tuple = tuple(raw_fmts) if isinstance(raw_fmts, (list, tuple)) and raw_fmts else ("json", "csv", "markdown")
            rep_res = ecom_reporting_service.generate_periodic_report(
                report_type=str(cfg.get("report_type") or "daily"),
                period_date=p_date,
                period_key=str(cfg["period_key"]) if cfg.get("period_key") else None,
                currency=str(cfg.get("currency") or "INR"),
                generation_trigger="scheduled",
                idempotency_key=idem_val or sched_occ_val or None,
                export_formats=fmt_tuple,
                force_regenerate=bool(cfg.get("force_regenerate", False)),
                auto_recalculate_if_stale=bool(cfg.get("auto_recalculate_if_stale", True)),
                principal=worker_principal,
            )
            report = {
                "status": "completed",
                "run_id": None,
                "report_id": rep_res.get("report_id"),
                "period_key": rep_res.get("period_key"),
                "version_number": rep_res.get("version_number"),
                "duration_ms": round((perf_counter() - start_perf) * 1000, 2),
            }
        elif job_type_val == "ecom_sync_ingest":
            cfg_raw = verified_path.read_bytes().decode("utf-8").strip()
            cfg = json.loads(cfg_raw) if cfg_raw else {}
            if not isinstance(cfg, dict):
                raise ValueError("ecom_sync_ingest job config must be a JSON object.")
            role_for_run = (
                created_role_val
                if isinstance(created_role_val, str) and created_role_val in VALID_ROLES
                else "data_steward"
            )
            worker_principal = AuthenticatedPrincipal(
                reviewer_id=created_by_val or f"worker:{worker_id}",
                role=role_for_run,
            )
            scan_res = ecom_sync_orchestrator.scan_inbox_and_ingest(
                schedule_id=schedule_id_val,
                job_id=job_id,
                ingest_mode=str(cfg.get("ingest_mode") or "upsert"),
                hydrate_parent_entities=bool(cfg.get("hydrate_parent_entities", False)),
                process_files=True,
                principal=worker_principal,
            )
            retryables = [p for p in (scan_res.get("processed") or []) if p.get("retryable")]
            if retryables:
                raise RuntimeError(f"Transient lock conflict during scheduled sync ingest ({len(retryables)} retryable file(s)).")
            report = {
                "status": "completed",
                "run_id": None,
                "processed_count": len(scan_res.get("processed") or []),
                "skipped_duplicate_count": int(scan_res.get("skipped_duplicate_count") or 0),
                "duration_ms": round((perf_counter() - start_perf) * 1000, 2),
            }
        elif job_type_val == "ecom_daily_orchestration":
            cfg_raw = verified_path.read_bytes().decode("utf-8").strip()
            cfg = json.loads(cfg_raw) if cfg_raw else {}
            if not isinstance(cfg, dict):
                raise ValueError("ecom_daily_orchestration job config must be a JSON object.")
            role_for_run = (
                created_role_val
                if isinstance(created_role_val, str) and created_role_val in VALID_ROLES
                else "data_steward"
            )
            worker_principal = AuthenticatedPrincipal(
                reviewer_id=created_by_val or f"worker:{worker_id}",
                role=role_for_run,
            )
            p_date_raw = cfg.get("period_date")
            p_date = date.fromisoformat(str(p_date_raw)) if p_date_raw else None
            raw_fmts = cfg.get("export_formats")
            fmt_tuple = tuple(raw_fmts) if isinstance(raw_fmts, (list, tuple)) and raw_fmts else ("json", "csv", "markdown", "xlsx")
            orch_res = ecom_sync_orchestrator.run_daily_ecom_orchestration(
                currency=str(cfg.get("currency") or "INR"),
                period_date=p_date,
                run_scan=bool(cfg.get("run_scan", True)),
                ingest_mode=str(cfg.get("ingest_mode") or "upsert"),
                hydrate_parent_entities=bool(cfg.get("hydrate_parent_entities", False)),
                export_formats=fmt_tuple,
                schedule_id=schedule_id_val,
                job_id=job_id,
                principal=worker_principal,
            )
            report = {
                "status": "completed",
                "run_id": None,
                "daily_recalculated": orch_res["recalculation"]["daily_recalculated"],
                "reports_count": len(orch_res.get("reports_generated") or []),
                "duration_ms": round((perf_counter() - start_perf) * 1000, 2),
            }
        elif job_type_val == "auth_cleanup":
            cleanup_res = job_scheduler.run_auth_cleanup_maintenance(
                now_utc=datetime.now(timezone.utc),
                force=True,
            )
            report = {
                "status": "completed",
                "run_id": None,
                "cleanup": cleanup_res,
                "duration_ms": round((perf_counter() - start_perf) * 1000, 2),
            }
        else:
            report = dataops_orchestrator.generate_dataops_report(
                str(verified_path),
                original_filename=orig_name,
            )
    except Exception as exc:
        exec_error = sanitize_error_summary(exc) or "Pipeline worker execution error"

    # 3. Persist final outcome & retry policy decision safely
    end_utc = datetime.now(timezone.utc)
    duration_ms = round((perf_counter() - start_perf) * 1000, 2)
    db2 = background_job_service.SessionLocal()
    try:
        job = db2.query(BackgroundJob).filter(BackgroundJob.job_id == job_id).first()
        if not job or job.job_status != "running" or job.worker_id != worker_id:
            return {"job_id": job_id, "outcome": "lease_lost"}

        if report is not None and report.get("status") == "completed":
            job.job_status = "completed"
            job.completed_at = end_utc
            job.duration_ms = report.get("duration_ms") if report.get("duration_ms") is not None else duration_ms
            job.result_reference = _resolve_existing_run_ref(db2, report)
            job.last_error_category = None
            job.safe_error_summary = None
            job.next_retry_at = None
            job.worker_id = None
            job.lease_expires_at = None
            job.heartbeat_at = end_utc

            background_job_service.record_job_event(
                db2,
                job_id=job.job_id,
                previous_status="running",
                new_status="completed",
                event_type="completed",
                attempt_number=attempt_no,
                worker_id=worker_id,
                safe_details=(
                    f"Daily BI pipeline completed (Batch={report.get('batch_id')}, "
                    f"duplicate_skipped={bool(report.get('duplicate_skipped'))})."
                    if job.job_type == "daily_bi_pipeline"
                    else (
                        f"E-Commerce {report.get('period_key')} report generated (Report={report.get('report_id')}, v{report.get('version_number')})."
                        if job.job_type == "ecom_periodic_report"
                        else (
                            f"Scheduled e-commerce folder sync processed {report.get('processed_count', 0)} file(s)."
                            if job.job_type == "ecom_sync_ingest"
                            else (
                                f"E-Commerce daily orchestration completed (daily_recalc={report.get('daily_recalculated', 0)}, reports={report.get('reports_count', 0)})."
                                if job.job_type == "ecom_daily_orchestration"
                                else (
                                    "Auth maintenance cleanup completed."
                                    if job.job_type == "auth_cleanup"
                                    else f"Pipeline completed (DataOpsRun={job.result_reference})."
                                )
                            )
                        )
                    )
                ),
                created_at=end_utc,
            )
            upsert_worker_heartbeat(
                db2,
                worker_id=worker_id,
                status="idle",
                active_job_id=None,
                processed_delta=1,
                last_successful_at=end_utc,
                now_utc=end_utc,
            )
            db2.commit()
            return {"job_id": job_id, "outcome": "completed", "run_id": job.result_reference}

        # Failure path (either report["status"] == "failed" or exception raised)
        raw_err = exec_error or (report.get("error") if report else "Pipeline execution failed")
        safe_err = sanitize_error_summary(raw_err) or "Pipeline execution failed"
        failed_stages = get_failed_stages(report.get("stages") if report else {})
        linked_run_id = _resolve_existing_run_ref(db2, report)
        if linked_run_id:
            job.result_reference = linked_run_id

        retry_kwargs: dict[str, Any] = {
            "error_message": raw_err,
            "attempt_count": attempt_no,
            "max_attempts": max_att,
            "failed_stages": failed_stages,
        }
        if base_retry_delay_seconds is not None:
            retry_kwargs["base_delay_seconds"] = base_retry_delay_seconds
        if max_retry_delay_seconds is not None:
            retry_kwargs["max_delay_seconds"] = max_retry_delay_seconds

        decision = evaluate_retry_decision(**retry_kwargs)
        job.last_error_category = decision["error_category"]
        job.safe_error_summary = safe_err
        job.worker_id = None
        job.lease_expires_at = None
        job.heartbeat_at = end_utc

        if decision["should_retry"]:
            next_retry = end_utc + timedelta(seconds=float(decision["delay_seconds"]))
            job.job_status = "retry_wait"
            job.next_retry_at = next_retry
            new_status = "retry_wait"
            ev_type = "retry_scheduled"
            details = decision["reason"]
        else:
            job.job_status = "failed"
            job.completed_at = end_utc
            job.duration_ms = report.get("duration_ms") if report and report.get("duration_ms") is not None else duration_ms
            job.next_retry_at = None
            new_status = "failed"
            ev_type = "failed"
            details = f"{decision['reason']} {safe_err}".strip()

        background_job_service.record_job_event(
            db2,
            job_id=job.job_id,
            previous_status="running",
            new_status=new_status,
            event_type=ev_type,
            attempt_number=attempt_no,
            worker_id=worker_id,
            error_category=decision["error_category"],
            safe_details=details,
            created_at=end_utc,
        )
        recovered_from_stale = upsert_worker_heartbeat(
            db2,
            worker_id=worker_id,
            status="idle",
            active_job_id=None,
            failed_delta=1,
            now_utc=end_utc,
        )
        dataset_label = job.dataset_name
        job_type_label = job.job_type
        db2.commit()

        if recovered_from_stale:
            emit_alert_event_safe(
                event_type="worker_recovered",
                title=f"Worker recovered: {worker_id}",
                message=f"Worker '{worker_id}' resumed healthy heartbeating.",
                source_type="worker",
                source_id=f"{worker_id}:{end_utc.isoformat()}",
                metadata={"worker_id": worker_id},
                preferred_session_factory=background_job_service.SessionLocal,
            )

        if new_status == "failed":
            emit_alert_event_safe(
                event_type="job_failure",
                title=f"Background job failed: {dataset_label}",
                message=f"Job {job_id} ({job_type_label}) failed on attempt {attempt_no}/{max_att}: {safe_err}",
                source_type="background_job",
                source_id=job_id,
                metrics={"failure_streak": 1},
                metadata={
                    "job_id": job_id,
                    "job_type": job_type_label,
                    "dataset": dataset_label,
                    "attempt_count": attempt_no,
                    "max_attempts": max_att,
                    "result_reference": linked_run_id,
                    "error_category": decision["error_category"],
                },
                preferred_session_factory=background_job_service.SessionLocal,
            )
            if attempt_no >= max_att:
                emit_alert_event_safe(
                    event_type="retry_exhaustion",
                    title=f"Job retries exhausted: {dataset_label}",
                    message=f"Job {job_id} exhausted all {max_att} attempts ({decision['error_category']}).",
                    source_type="background_job_retry",
                    source_id=job_id,
                    metadata={
                        "job_id": job_id,
                        "dataset": dataset_label,
                        "attempt_count": attempt_no,
                        "max_attempts": max_att,
                        "result_reference": linked_run_id,
                    },
                    preferred_session_factory=background_job_service.SessionLocal,
                )

        return {
            "job_id": job_id,
            "outcome": new_status,
            "error_category": decision["error_category"],
            "next_retry_at": _iso_utc(job.next_retry_at),
        }
    finally:
        db2.close()


def run_worker_once(
    *,
    worker_id: str | None = None,
    lease_seconds: int = DEFAULT_LEASE_SECONDS,
    artifact_root: Path | None = None,
    allowed_extra_roots: tuple[Path, ...] = (),
    base_retry_delay_seconds: float | None = None,
    max_retry_delay_seconds: float | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Perform one bounded worker poll cycle: recover expired leases, claim 1 job, execute."""
    w_id = worker_id or f"worker-{os.getpid()}-{uuid4().hex[:6]}"
    db = background_job_service.SessionLocal()
    try:
        recover_stale_jobs(
            db,
            now_utc=now_utc,
            artifact_root=artifact_root,
            allowed_extra_roots=allowed_extra_roots,
        )
        claimed_id = claim_next_job(
            db,
            worker_id=w_id,
            lease_seconds=lease_seconds,
            now_utc=now_utc,
        )
        if claimed_id is None:
            upsert_worker_heartbeat(
                db,
                worker_id=w_id,
                status="idle",
                active_job_id=None,
                now_utc=now_utc,
            )
            db.commit()
            return {"worker_id": w_id, "claimed": False}
    finally:
        db.close()

    res = execute_claimed_job(
        claimed_id,
        worker_id=w_id,
        artifact_root=artifact_root,
        allowed_extra_roots=allowed_extra_roots,
        base_retry_delay_seconds=base_retry_delay_seconds,
        max_retry_delay_seconds=max_retry_delay_seconds,
    )
    return {"worker_id": w_id, "claimed": True, **res}


def get_workers_health(*, stale_seconds: int = DEFAULT_WORKER_STALE_SECONDS) -> dict[str, Any]:
    """Return safe worker availability, heartbeats, active jobs, and queue depth."""
    db = background_job_service.SessionLocal()
    try:
        now_utc = datetime.now(timezone.utc)
        cutoff = now_utc - timedelta(seconds=stale_seconds)

        workers = (
            db.query(WorkerHeartbeat)
            .order_by(WorkerHeartbeat.last_heartbeat_at.desc())
            .limit(50)
            .all()
        )
        worker_items = []
        healthy_count = 0
        latest_hb: datetime | None = None
        latest_success: datetime | None = None

        for w in workers:
            hb_utc = _to_utc(w.last_heartbeat_at)
            succ_utc = _to_utc(w.last_successful_at)
            is_fresh = hb_utc is not None and hb_utc >= cutoff and w.status in ("idle", "busy", "starting")
            if is_fresh:
                healthy_count += 1
            if hb_utc and (latest_hb is None or hb_utc > latest_hb):
                latest_hb = hb_utc
            if succ_utc and (latest_success is None or succ_utc > latest_success):
                latest_success = succ_utc

            worker_items.append(
                {
                    "worker_id": w.worker_id,
                    "worker_type": w.worker_type,
                    "status": "stale" if (w.status in ("idle", "busy", "starting") and not is_fresh) else w.status,
                    "active_job_id": w.active_job_id,
                    "last_heartbeat_at": _iso_utc(hb_utc),
                    "last_successful_at": _iso_utc(succ_utc),
                    "jobs_processed": w.jobs_processed,
                    "jobs_failed": w.jobs_failed,
                }
            )

        queue_depth = (
            db.query(BackgroundJob)
            .filter(BackgroundJob.job_status.in_(("queued", "scheduled", "retry_wait")))
            .count()
        )
        active_jobs_count = (
            db.query(BackgroundJob)
            .filter(BackgroundJob.job_status == "running")
            .count()
        )

        return {
            "worker_enabled_config": os.getenv("ENABLE_BACKGROUND_WORKER", "false").strip().lower() == "true",
            "worker_available": healthy_count > 0,
            "healthy_worker_count": healthy_count,
            "active_jobs": active_jobs_count,
            "queue_depth": queue_depth,
            "last_heartbeat": _iso_utc(latest_hb),
            "last_successful_processing_at": _iso_utc(latest_success),
            "workers": worker_items,
        }
    finally:
        db.close()


class BackgroundWorkerRunner:
    """Controlled background worker daemon thread with safe startup & shutdown."""

    def __init__(
        self,
        *,
        worker_id: str | None = None,
        poll_interval_seconds: float = DEFAULT_POLL_INTERVAL_SECONDS,
        lease_seconds: int = DEFAULT_LEASE_SECONDS,
    ) -> None:
        self.worker_id = worker_id or f"worker-{os.getpid()}-{uuid4().hex[:6]}"
        self.poll_interval_seconds = max(0.5, float(poll_interval_seconds))
        self.lease_seconds = max(10, int(lease_seconds))
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> bool:
        if self.is_running():
            return False
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._loop,
            name=f"DataPilot-{self.worker_id}",
            daemon=True,
        )
        self._thread.start()
        return True

    def stop(self, timeout_seconds: float = 5.0) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout_seconds)
            self._thread = None
        db = background_job_service.SessionLocal()
        try:
            upsert_worker_heartbeat(
                db,
                worker_id=self.worker_id,
                status="stopped",
                active_job_id=None,
            )
            db.commit()
        except Exception:
            db.rollback()
        finally:
            db.close()

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                res = run_worker_once(
                    worker_id=self.worker_id,
                    lease_seconds=self.lease_seconds,
                )
                if res.get("claimed"):
                    # Immediately check for additional queued work before sleeping
                    continue
            except Exception:
                pass
            self._stop_event.wait(self.poll_interval_seconds)


_GLOBAL_WORKER_RUNNER = BackgroundWorkerRunner()


def get_worker_runner() -> BackgroundWorkerRunner:
    return _GLOBAL_WORKER_RUNNER
