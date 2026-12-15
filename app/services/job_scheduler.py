from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import re
import threading
from typing import Any
from uuid import uuid4
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import and_, or_

from app.models import BackgroundJob, ScheduledJob, SchedulerLeaderLock
from app.services import background_job_service
from app.services.job_artifact_storage import store_job_artifact_bytes
from app.services.job_retry import DEFAULT_MAX_ATTEMPTS
from app.services.job_worker import upsert_worker_heartbeat
from app.services.notification_service import emit_alert_event_safe


VALID_SCHEDULE_TYPES = {"once", "interval", "cron"}
VALID_SCHEDULE_STATUSES = {"active", "paused", "completed", "disabled"}

MIN_INTERVAL_SECONDS = 10
DEFAULT_SCHEDULER_TICK_SECONDS = max(
    1.0, float(os.getenv("JOB_SCHEDULER_TICK_SECONDS", "15"))
)
DEFAULT_SCHEDULER_LEASE_SECONDS = max(
    5, int(os.getenv("JOB_SCHEDULER_LEADER_LEASE_SECONDS", "45"))
)
SCHEDULER_LOCK_NAME = "default_job_scheduler"


class ScheduleValidationError(Exception):
    """Raised when schedule type, expression, timezone, or input is invalid."""


class ScheduleNotFoundError(Exception):
    """Raised when a schedule record does not exist."""


class ScheduleConflictError(Exception):
    """Raised on duplicate schedule names or invalid schedule state transitions."""


def is_scheduler_enabled() -> bool:
    return os.getenv("ENABLE_JOB_SCHEDULER", "false").strip().lower() == "true"


def _to_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _iso_utc(dt: datetime | None) -> str | None:
    utc_dt = _to_utc(dt)
    return utc_dt.isoformat() if utc_dt is not None else None


def validate_timezone(timezone_name: str | None) -> ZoneInfo:
    tz_clean = (timezone_name or "UTC").strip()
    if tz_clean.upper() == "UTC":
        return ZoneInfo("UTC")
    try:
        return ZoneInfo(tz_clean)
    except ZoneInfoNotFoundError as exc:
        raise ScheduleValidationError(f"Invalid IANA timezone: '{timezone_name}'") from exc


def parse_interval_seconds(expr: str) -> int:
    clean = (expr or "").strip().lower()
    if re.fullmatch(r"\d+", clean):
        sec = int(clean)
    else:
        match = re.fullmatch(r"(\d+)\s*([smhd])", clean)
        if not match:
            raise ScheduleValidationError(
                "Invalid interval expression. Use positive integer seconds or '<N>s|m|h|d' (minimum 10s)."
            )
        num = int(match.group(1))
        unit = match.group(2)
        mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
        sec = num * mult
    if sec < MIN_INTERVAL_SECONDS:
        raise ScheduleValidationError(
            f"Interval must be at least {MIN_INTERVAL_SECONDS} seconds."
        )
    return sec


def _parse_cron_field(field: str, min_val: int, max_val: int, *, wrap_sunday: bool = False) -> set[int]:
    if not field:
        raise ScheduleValidationError("Empty cron field.")
    values: set[int] = set()
    for part in field.split(","):
        step = 1
        base = part
        if "/" in part:
            pieces = part.split("/")
            if len(pieces) != 2 or not pieces[1].isdigit() or int(pieces[1]) <= 0:
                raise ScheduleValidationError(f"Invalid cron step syntax: '{part}'")
            base, step = pieces[0], int(pieces[1])

        if base == "*":
            lo, hi = min_val, max_val
        elif "-" in base:
            bounds = base.split("-")
            if len(bounds) != 2 or not (bounds[0].isdigit() and bounds[1].isdigit()):
                raise ScheduleValidationError(f"Invalid cron range syntax: '{part}'")
            lo, hi = int(bounds[0]), int(bounds[1])
        elif base.isdigit():
            lo = hi = int(base)
        else:
            raise ScheduleValidationError(f"Invalid cron value: '{part}'")

        if wrap_sunday and hi == 7:
            pass
        if lo < min_val or hi > (7 if wrap_sunday else max_val) or lo > hi:
            raise ScheduleValidationError(f"Cron value out of range [{min_val}-{max_val}]: '{part}'")

        for v in range(lo, hi + 1, step):
            values.add(0 if (wrap_sunday and v == 7) else v)

    if not values:
        raise ScheduleValidationError("Cron field resolved to zero matching values.")
    return values


def parse_cron_expression(expr: str) -> tuple[set[int], set[int], set[int], set[int], set[int]]:
    parts = (expr or "").strip().split()
    if len(parts) != 5:
        raise ScheduleValidationError(
            "Cron expression must contain exactly 5 fields: '<min> <hour> <dom> <month> <dow>'."
        )
    minutes = _parse_cron_field(parts[0], 0, 59)
    hours = _parse_cron_field(parts[1], 0, 23)
    doms = _parse_cron_field(parts[2], 1, 31)
    months = _parse_cron_field(parts[3], 1, 12)
    dows = _parse_cron_field(parts[4], 0, 6, wrap_sunday=True)
    return minutes, hours, doms, months, dows


def compute_next_cron_utc(expr: str, tz_name: str, after_utc: datetime) -> datetime:
    tz = validate_timezone(tz_name)
    minutes, hours, doms, months, dows = parse_cron_expression(expr)
    wildcard_dom = expr.strip().split()[2] == "*"
    wildcard_dow = expr.strip().split()[4] == "*"

    cursor = _to_utc(after_utc).replace(second=0, microsecond=0) + timedelta(minutes=1)
    # Bounded 366-day scan (every minute/jump) prevents infinite loops on impossible Feb 31 expressions
    limit = cursor + timedelta(days=366)
    while cursor <= limit:
        local_dt = cursor.astimezone(tz)
        if local_dt.month not in months:
            cursor += timedelta(hours=1)
            continue
        if local_dt.hour not in hours:
            cursor += timedelta(minutes=60 - local_dt.minute)
            continue

        # Standard cron: Sunday=0 (Python weekday() Mon=0..Sun=6 -> (weekday+1)%7 makes Sun=0)
        cron_dow = (local_dt.weekday() + 1) % 7
        dom_match = local_dt.day in doms
        dow_match = cron_dow in dows
        if wildcard_dom and wildcard_dow:
            day_ok = True
        elif wildcard_dom:
            day_ok = dow_match
        elif wildcard_dow:
            day_ok = dom_match
        else:
            day_ok = dom_match or dow_match

        if not day_ok:
            cursor += timedelta(minutes=60 - local_dt.minute)
            continue
        if local_dt.minute in minutes:
            return cursor.astimezone(timezone.utc)
        cursor += timedelta(minutes=1)

    raise ScheduleValidationError(
        "Cron expression does not match any date within the next 366 days."
    )


def compute_schedule_next_run(
    *,
    schedule_type: str,
    schedule_expression: str,
    timezone_name: str,
    reference_utc: datetime | None = None,
) -> datetime | None:
    """Validate schedule expression + timezone and compute next UTC execution timestamp."""
    s_type = (schedule_type or "").strip().lower()
    if s_type not in VALID_SCHEDULE_TYPES:
        raise ScheduleValidationError(f"Invalid schedule_type. Allowed: {sorted(VALID_SCHEDULE_TYPES)}")

    tz = validate_timezone(timezone_name)
    ref = _to_utc(reference_utc or datetime.now(timezone.utc))

    if s_type == "once":
        try:
            parsed = datetime.fromisoformat(schedule_expression.strip())
        except ValueError as exc:
            raise ScheduleValidationError(
                "One-time schedule_expression must be a valid ISO-8601 timestamp."
            ) from exc
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=tz)
        return parsed.astimezone(timezone.utc)

    if s_type == "interval":
        interval_sec = parse_interval_seconds(schedule_expression)
        return ref + timedelta(seconds=interval_sec)

    return compute_next_cron_utc(schedule_expression, timezone_name, ref)


def serialize_schedule(s: ScheduledJob) -> dict[str, Any]:
    """Serialize ScheduledJob without leaking internal filesystem paths."""
    return {
        "schedule_id": s.schedule_id,
        "schedule_name": s.schedule_name,
        "description": s.description,
        "job_type": s.job_type,
        "schedule_type": s.schedule_type,
        "schedule_expression": s.schedule_expression,
        "timezone_name": s.timezone_name,
        "enabled": s.enabled,
        "schedule_status": s.schedule_status,
        "allow_overlap": s.allow_overlap,
        "priority": s.priority,
        "max_attempts": s.max_attempts,
        "dataset_name": s.dataset_name,
        "original_filename": s.original_filename,
        "input_artifact_sha256": s.input_artifact_sha256,
        "owner_id": s.owner_id,
        "owner_role": s.owner_role,
        "next_run_at": _iso_utc(s.next_run_at),
        "last_run_at": _iso_utc(s.last_run_at),
        "last_job_id": s.last_job_id,
        "created_at": _iso_utc(s.created_at),
        "updated_at": _iso_utc(s.updated_at),
    }


def create_schedule(
    *,
    schedule_name: str,
    schedule_type: str,
    schedule_expression: str,
    timezone_name: str = "UTC",
    original_filename: str | None,
    payload_bytes: bytes,
    owner_id: str,
    owner_role: str | None = None,
    description: str | None = None,
    allow_overlap: bool = False,
    priority: int = 100,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    job_type: str = "dataops_pipeline",
    enabled: bool = True,
    artifact_root: Path | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    clean_name = (schedule_name or "").strip()
    if not clean_name or len(clean_name) > 120:
        raise ScheduleValidationError("schedule_name must be 1..120 characters.")
    if not (1 <= priority <= 1000):
        raise ScheduleValidationError("priority must be between 1 and 1000.")
    if not (1 <= max_attempts <= 20):
        raise ScheduleValidationError("max_attempts must be between 1 and 20.")
    norm_job_type = (job_type or "dataops_pipeline").strip().lower()
    if norm_job_type not in background_job_service.VALID_JOB_TYPES:
        raise ScheduleValidationError(f"Unsupported job_type: {job_type}")

    current_time = now_utc or datetime.now(timezone.utc)
    next_run_at = compute_schedule_next_run(
        schedule_type=schedule_type,
        schedule_expression=schedule_expression,
        timezone_name=timezone_name,
        reference_utc=current_time,
    )

    schedule_id = f"sched-{uuid4().hex[:14]}"
    stored = store_job_artifact_bytes(
        owner_scope=f"schedule_{schedule_id}",
        original_filename=original_filename,
        payload=payload_bytes,
        artifact_root=artifact_root,
    )

    db = background_job_service.SessionLocal()
    try:
        dup = db.query(ScheduledJob).filter(ScheduledJob.schedule_name == clean_name).first()
        if dup:
            raise ScheduleConflictError(f"Schedule name already exists: '{clean_name}'")

        sched = ScheduledJob(
            schedule_id=schedule_id,
            schedule_name=clean_name,
            description=description,
            job_type=norm_job_type,
            schedule_type=schedule_type.strip().lower(),
            schedule_expression=schedule_expression.strip(),
            timezone_name=(timezone_name or "UTC").strip(),
            enabled=enabled,
            schedule_status="active" if enabled else "paused",
            allow_overlap=allow_overlap,
            priority=priority,
            max_attempts=max_attempts,
            dataset_name=stored["original_filename"],
            original_filename=stored["original_filename"],
            input_artifact_path=stored["artifact_path"],
            input_artifact_sha256=stored["sha256"],
            owner_id=owner_id,
            owner_role=owner_role,
            next_run_at=next_run_at if enabled else None,
            created_at=current_time,
            updated_at=current_time,
        )
        db.add(sched)
        db.commit()
        db.refresh(sched)
        return serialize_schedule(sched)
    except Exception as exc:
        db.rollback()
        emit_alert_event_safe(
            event_type="scheduler_failure",
            title=f"Schedule creation failed ({schedule_id})",
            message=f"Schedule creation raised an unexpected error: {exc}",
            source_type="scheduler",
            source_id=f"{schedule_id}:{current_time.strftime('%Y%m%d%H%M')}",
            metadata={"schedule_id": schedule_id},
            preferred_session_factory=background_job_service.SessionLocal,
        )
        raise
    finally:
        db.close()


def list_schedules(*, page: int = 1, page_size: int = 20, enabled: bool | None = None) -> dict[str, Any]:
    db = background_job_service.SessionLocal()
    try:
        query = db.query(ScheduledJob)
        if enabled is not None:
            query = query.filter(ScheduledJob.enabled.is_(enabled))
        total = query.count()
        rows = (
            query.order_by(ScheduledJob.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
            .all()
        )
        total_pages = (total + page_size - 1) // page_size if total else 0
        return {
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": total_pages,
            "scheduler_enabled_config": is_scheduler_enabled(),
            "schedules": [serialize_schedule(r) for r in rows],
        }
    finally:
        db.close()


def get_schedule_detail(schedule_id: str) -> dict[str, Any] | None:
    db = background_job_service.SessionLocal()
    try:
        sched = db.query(ScheduledJob).filter(ScheduledJob.schedule_id == schedule_id).first()
        if not sched:
            return None
        out = serialize_schedule(sched)
        recent_jobs = (
            db.query(BackgroundJob)
            .filter(BackgroundJob.schedule_id == schedule_id)
            .order_by(BackgroundJob.created_at.desc())
            .limit(10)
            .all()
        )
        out["execution_history"] = [background_job_service.serialize_job(j) for j in recent_jobs]
        return out
    finally:
        db.close()


def update_schedule(
    schedule_id: str,
    *,
    schedule_expression: str | None = None,
    timezone_name: str | None = None,
    description: str | None = None,
    enabled: bool | None = None,
    allow_overlap: bool | None = None,
    priority: int | None = None,
    max_attempts: int | None = None,
) -> dict[str, Any]:
    db = background_job_service.SessionLocal()
    try:
        sched = db.query(ScheduledJob).filter(ScheduledJob.schedule_id == schedule_id).first()
        if not sched:
            raise ScheduleNotFoundError(f"Schedule not found: {schedule_id}")

        if priority is not None:
            if not (1 <= priority <= 1000):
                raise ScheduleValidationError("priority must be between 1 and 1000.")
            sched.priority = priority
        if max_attempts is not None:
            if not (1 <= max_attempts <= 20):
                raise ScheduleValidationError("max_attempts must be between 1 and 20.")
            sched.max_attempts = max_attempts
        if description is not None:
            sched.description = description
        if allow_overlap is not None:
            sched.allow_overlap = allow_overlap

        new_expr = schedule_expression.strip() if schedule_expression is not None else sched.schedule_expression
        new_tz = timezone_name.strip() if timezone_name is not None else sched.timezone_name

        if schedule_expression is not None or timezone_name is not None:
            sched.next_run_at = compute_schedule_next_run(
                schedule_type=sched.schedule_type,
                schedule_expression=new_expr,
                timezone_name=new_tz,
            )
            sched.schedule_expression = new_expr
            sched.timezone_name = new_tz

        if enabled is not None:
            sched.enabled = enabled
            sched.schedule_status = "active" if enabled else "paused"
            if enabled and sched.next_run_at is None:
                sched.next_run_at = compute_schedule_next_run(
                    schedule_type=sched.schedule_type,
                    schedule_expression=sched.schedule_expression,
                    timezone_name=sched.timezone_name,
                )

        sched.updated_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(sched)
        return serialize_schedule(sched)
    except Exception as exc:
        db.rollback()
        now_err = datetime.now(timezone.utc)
        emit_alert_event_safe(
            event_type="scheduler_failure",
            title=f"Schedule update failed ({schedule_id})",
            message=f"Schedule update raised an unexpected error: {exc}",
            source_type="scheduler",
            source_id=f"{schedule_id}:{now_err.strftime('%Y%m%d%H%M')}",
            metadata={"schedule_id": schedule_id},
            preferred_session_factory=background_job_service.SessionLocal,
        )
        raise
    finally:
        db.close()


def pause_or_resume_schedule(schedule_id: str, *, resume: bool) -> dict[str, Any]:
    return update_schedule(schedule_id, enabled=resume)


def delete_schedule(schedule_id: str) -> dict[str, Any]:
    db = background_job_service.SessionLocal()
    try:
        sched = db.query(ScheduledJob).filter(ScheduledJob.schedule_id == schedule_id).first()
        if not sched:
            raise ScheduleNotFoundError(f"Schedule not found: {schedule_id}")
        db.delete(sched)
        db.commit()
        return {"deleted": True, "schedule_id": schedule_id}
    except Exception as exc:
        db.rollback()
        now_err = datetime.now(timezone.utc)
        emit_alert_event_safe(
            event_type="scheduler_failure",
            title=f"Schedule delete failed ({schedule_id})",
            message=f"Schedule deletion raised an unexpected error: {exc}",
            source_type="scheduler",
            source_id=f"{schedule_id}:{now_err.strftime('%Y%m%d%H%M')}",
            metadata={"schedule_id": schedule_id},
            preferred_session_factory=background_job_service.SessionLocal,
        )
        raise
    finally:
        db.close()


def try_acquire_scheduler_leadership(
    db,
    *,
    leader_id: str,
    lease_seconds: int = DEFAULT_SCHEDULER_LEASE_SECONDS,
    now_utc: datetime | None = None,
) -> bool:
    """Single-leader DB lease acquisition preventing duplicate multi-instance dispatch."""
    current_time = now_utc or datetime.now(timezone.utc)
    lease_until = current_time + timedelta(seconds=lease_seconds)

    dialect_name = db.get_bind().dialect.name if db.get_bind() is not None else ""
    existing = (
        db.query(SchedulerLeaderLock)
        .filter(SchedulerLeaderLock.lock_name == SCHEDULER_LOCK_NAME)
        .first()
    )
    if existing is None:
        lock = SchedulerLeaderLock(
            lock_name=SCHEDULER_LOCK_NAME,
            leader_id=leader_id,
            acquired_at=current_time,
            lease_expires_at=lease_until,
        )
        db.add(lock)
        try:
            db.commit()
            return True
        except Exception:
            db.rollback()
            return False

    if dialect_name == "postgresql":
        locked_row = (
            db.query(SchedulerLeaderLock)
            .filter(SchedulerLeaderLock.lock_name == SCHEDULER_LOCK_NAME)
            .with_for_update(skip_locked=True)
            .first()
        )
        if locked_row is None:
            return False
        exp = _to_utc(locked_row.lease_expires_at)
        if locked_row.leader_id != leader_id and exp is not None and exp > current_time:
            db.rollback()
            return False
        locked_row.leader_id = leader_id
        locked_row.acquired_at = current_time
        locked_row.lease_expires_at = lease_until
        db.commit()
        return True

    updated = (
        db.query(SchedulerLeaderLock)
        .filter(
            SchedulerLeaderLock.lock_name == SCHEDULER_LOCK_NAME,
            or_(
                SchedulerLeaderLock.leader_id == leader_id,
                SchedulerLeaderLock.lease_expires_at <= current_time,
            ),
        )
        .update(
            {
                SchedulerLeaderLock.leader_id: leader_id,
                SchedulerLeaderLock.acquired_at: current_time,
                SchedulerLeaderLock.lease_expires_at: lease_until,
            },
            synchronize_session=False,
        )
    )
    db.commit()
    return updated == 1


DEFAULT_AUTH_CLEANUP_INTERVAL_SECONDS = max(
    60, int(os.getenv("AUTH_CLEANUP_INTERVAL_SECONDS", "3600"))
)
_AUTH_CLEANUP_LOCK = threading.Lock()
_LAST_AUTH_CLEANUP_AT: datetime | None = None


def reset_auth_cleanup_schedule_state() -> None:
    """Reset in-memory auth cleanup cooldown state (intended for tests/startup)."""
    global _LAST_AUTH_CLEANUP_AT
    with _AUTH_CLEANUP_LOCK:
        _LAST_AUTH_CLEANUP_AT = None


def run_auth_cleanup_maintenance(
    *,
    now_utc: datetime | None = None,
    force: bool = False,
    interval_seconds: int | None = None,
) -> dict[str, Any]:
    """Execute bounded expired revoked-token and throttle-state cleanup on an interval gate."""
    global _LAST_AUTH_CLEANUP_AT
    current_time = _to_utc(now_utc or datetime.now(timezone.utc)) or datetime.now(timezone.utc)
    eff_interval = (
        max(1, int(interval_seconds))
        if interval_seconds is not None
        else max(60, int(os.getenv("AUTH_CLEANUP_INTERVAL_SECONDS", str(DEFAULT_AUTH_CLEANUP_INTERVAL_SECONDS))))
    )

    with _AUTH_CLEANUP_LOCK:
        if not force and _LAST_AUTH_CLEANUP_AT is not None:
            elapsed = (current_time - _LAST_AUTH_CLEANUP_AT).total_seconds()
            if elapsed < eff_interval:
                return {
                    "executed": False,
                    "reason": "interval_not_elapsed",
                    "deleted_revoked_tokens": 0,
                    "deleted_throttle_states": 0,
                }
        _LAST_AUTH_CLEANUP_AT = current_time

    from app.services import auth_service

    deleted_tokens = auth_service.purge_expired_revoked_tokens(
        batch_size=1000,
        max_batches=10,
        grace_seconds=300,
    )
    deleted_throttle = auth_service.purge_expired_login_throttle_states(
        batch_size=1000,
        max_batches=10,
        grace_seconds=300,
    )
    return {
        "executed": True,
        "deleted_revoked_tokens": deleted_tokens,
        "deleted_throttle_states": deleted_throttle,
        "executed_at": current_time.isoformat(),
    }


def run_scheduler_tick(
    *,
    leader_id: str | None = None,
    now_utc: datetime | None = None,
    lease_seconds: int = DEFAULT_SCHEDULER_LEASE_SECONDS,
) -> dict[str, Any]:
    """Execute one single-leader coordinated scheduler dispatch pass."""
    l_id = leader_id or f"scheduler-{os.getpid()}-{uuid4().hex[:6]}"
    current_time = now_utc or datetime.now(timezone.utc)

    db = background_job_service.SessionLocal()
    try:
        acquired = try_acquire_scheduler_leadership(
            db,
            leader_id=l_id,
            lease_seconds=lease_seconds,
            now_utc=current_time,
        )
        if not acquired:
            return {
                "leader_id": l_id,
                "leader_acquired": False,
                "dispatched_job_ids": [],
                "skipped_overlap_schedule_ids": [],
            }

        upsert_worker_heartbeat(
            db,
            worker_id=l_id,
            worker_type="scheduler_leader",
            status="idle",
            now_utc=current_time,
        )

        due_schedules = (
            db.query(ScheduledJob)
            .filter(
                ScheduledJob.enabled.is_(True),
                ScheduledJob.schedule_status == "active",
                ScheduledJob.next_run_at.isnot(None),
                ScheduledJob.next_run_at <= current_time,
            )
            .order_by(ScheduledJob.next_run_at.asc())
            .all()
        )

        dispatched_job_ids: list[str] = []
        skipped_overlap: list[str] = []

        for sched in due_schedules:
            due_ts = _to_utc(sched.next_run_at) or current_time
            occurrence_key = due_ts.isoformat()

            if not sched.allow_overlap:
                in_flight = (
                    db.query(BackgroundJob.job_id)
                    .filter(
                        BackgroundJob.schedule_id == sched.schedule_id,
                        BackgroundJob.job_status.in_(("queued", "scheduled", "running", "retry_wait")),
                    )
                    .first()
                )
                if in_flight is not None:
                    skipped_overlap.append(sched.schedule_id)
                    # Advance next_run_at so skipped overlap does not tight-loop
                    if sched.schedule_type == "once":
                        sched.enabled = False
                        sched.schedule_status = "completed"
                        sched.next_run_at = None
                    else:
                        sched.next_run_at = compute_schedule_next_run(
                            schedule_type=sched.schedule_type,
                            schedule_expression=sched.schedule_expression,
                            timezone_name=sched.timezone_name,
                            reference_utc=current_time,
                        )
                    sched.updated_at = current_time
                    continue

            job = background_job_service.create_job_from_schedule_in_session(
                db,
                schedule_id=sched.schedule_id,
                occurrence_key=occurrence_key,
                original_filename=sched.original_filename,
                artifact_path=sched.input_artifact_path,
                artifact_sha256=sched.input_artifact_sha256,
                owner_id=sched.owner_id,
                owner_role=sched.owner_role,
                job_type=sched.job_type,
                priority=sched.priority,
                max_attempts=sched.max_attempts,
                scheduled_at=due_ts,
            )

            if job is not None:
                dispatched_job_ids.append(job.job_id)
                sched.last_run_at = current_time
                sched.last_job_id = job.job_id

            if sched.schedule_type == "once":
                sched.enabled = False
                sched.schedule_status = "completed"
                sched.next_run_at = None
            else:
                sched.next_run_at = compute_schedule_next_run(
                    schedule_type=sched.schedule_type,
                    schedule_expression=sched.schedule_expression,
                    timezone_name=sched.timezone_name,
                    reference_utc=current_time,
                )
            sched.updated_at = current_time

        db.commit()

        auth_cleanup_result: dict[str, Any] = {
            "executed": False,
            "reason": "skipped",
            "deleted_revoked_tokens": 0,
            "deleted_throttle_states": 0,
        }
        try:
            auth_cleanup_result = run_auth_cleanup_maintenance(now_utc=current_time, force=False)
        except Exception as cleanup_exc:
            auth_cleanup_result = {
                "executed": False,
                "error": str(type(cleanup_exc).__name__),
                "deleted_revoked_tokens": 0,
                "deleted_throttle_states": 0,
            }

        return {
            "leader_id": l_id,
            "leader_acquired": True,
            "dispatched_job_ids": dispatched_job_ids,
            "skipped_overlap_schedule_ids": skipped_overlap,
            "auth_cleanup": auth_cleanup_result,
        }
    except Exception as exc:
        db.rollback()
        emit_alert_event_safe(
            event_type="scheduler_failure",
            title=f"Scheduler execution failed ({l_id})",
            message=f"Scheduler tick raised an unexpected error: {exc}",
            source_type="scheduler",
            source_id=f"{l_id}:{current_time.strftime('%Y%m%d%H%M')}",
            metrics={"consecutive_failures": 2},
            metadata={"leader_id": l_id},
            preferred_session_factory=background_job_service.SessionLocal,
        )
        raise
    finally:
        db.close()


class SingleLeaderSchedulerRunner:
    """Controlled background scheduler thread using DB lease leader election."""

    def __init__(
        self,
        *,
        leader_id: str | None = None,
        tick_seconds: float = DEFAULT_SCHEDULER_TICK_SECONDS,
        lease_seconds: int = DEFAULT_SCHEDULER_LEASE_SECONDS,
    ) -> None:
        self.leader_id = leader_id or f"scheduler-{os.getpid()}-{uuid4().hex[:6]}"
        self.tick_seconds = max(1.0, float(tick_seconds))
        self.lease_seconds = max(5, int(lease_seconds))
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
            name=f"DataPilot-{self.leader_id}",
            daemon=True,
        )
        self._thread.start()
        return True

    def stop(self, timeout_seconds: float = 5.0) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout_seconds)
            self._thread = None

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                run_scheduler_tick(
                    leader_id=self.leader_id,
                    lease_seconds=self.lease_seconds,
                )
            except Exception:
                pass
            self._stop_event.wait(self.tick_seconds)


_GLOBAL_SCHEDULER_RUNNER = SingleLeaderSchedulerRunner()


def get_scheduler_runner() -> SingleLeaderSchedulerRunner:
    return _GLOBAL_SCHEDULER_RUNNER
