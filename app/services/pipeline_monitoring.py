from __future__ import annotations

from collections import Counter
from datetime import date, datetime, time, timedelta, timezone
import math
from typing import Any

from sqlalchemy.orm import sessionmaker

from app.database import engine
from app.models import DataOpsRun
from app.services.failure_analyzer import (
    classify_failure,
    get_failed_stages,
    sanitize_error_summary,
)


SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)

VALID_MONITORING_STATUSES = {"completed", "failed", "running"}
VALID_SORT_BY = {"started_at", "completed_at", "duration_ms"}
VALID_SORT_ORDER = {"asc", "desc"}
VALID_GRANULARITIES = {"daily", "weekly"}

DEFAULT_STALE_RUN_MINUTES = 60
MAX_PERFORMANCE_RUN_SCAN = 1000
MAX_FAILURE_RUN_SCAN = 1000

RATE_DENOMINATOR_DEFINITION = (
    "completed_runs + failed_runs "
    "(excludes running, pending, unknown, or incomplete runs)"
)


def _to_utc(dt: datetime | None) -> datetime | None:
    """Normalize any datetime value to timezone-aware UTC."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _iso_utc(dt: datetime | None) -> str | None:
    utc_dt = _to_utc(dt)
    return utc_dt.isoformat() if utc_dt is not None else None


def compute_effective_duration_ms(
    started_at: datetime | None,
    completed_at: datetime | None,
    stored_duration_ms: float | None,
) -> tuple[float | None, bool]:
    """Compute a valid non-negative duration in ms only when both timestamps exist.

    Returns (duration_ms, is_valid_sample). Historical records missing start or
    completion timestamps, or having negative/non-finite durations, return
    (None, False) and are never treated as 0 ms.
    """
    started_utc = _to_utc(started_at)
    completed_utc = _to_utc(completed_at)
    if started_utc is None or completed_utc is None:
        return None, False

    ts_delta_ms = (completed_utc - started_utc).total_seconds() * 1000.0
    if ts_delta_ms < 0:
        return None, False

    if stored_duration_ms is not None:
        try:
            numeric = float(stored_duration_ms)
        except (TypeError, ValueError):
            return None, False
        if math.isnan(numeric) or math.isinf(numeric) or numeric < 0:
            return None, False
        return round(numeric, 2), True

    return round(ts_delta_ms, 2), True


def compute_rate(numerator: int, denominator: int) -> float | None:
    """Return rounded percentage or None when denominator is zero."""
    if denominator <= 0:
        return None
    return round((numerator / denominator) * 100.0, 2)


def compute_average(values: list[float]) -> float | None:
    """Return rounded average of non-empty valid values, or None if empty."""
    if not values:
        return None
    return round(sum(values) / len(values), 2)


def _as_non_negative_int(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)) and not math.isnan(float(value)):
        iv = int(value)
        return iv if iv >= 0 else None
    return None


def _extract_result_metrics(result: Any) -> dict[str, Any]:
    """Extract schema, quality, and intelligence metrics truthfully from JSONB result."""
    if not isinstance(result, dict):
        return {
            "schema": None,
            "validation_status": None,
            "total_records": None,
            "valid_records": None,
            "invalid_records": None,
            "quality_score": None,
            "issues": {},
            "root_cause_findings_count": None,
            "confirmed_rule_violations": None,
            "total_anomalous_rows": None,
            "root_cause_status": None,
            "root_cause_reason": None,
            "anomaly_status": None,
            "anomaly_reason": None,
            "findings": [],
        }

    quality_block = result.get("quality") if isinstance(result.get("quality"), dict) else {}
    q_report = quality_block.get("report") if isinstance(quality_block.get("report"), dict) else {}
    intel_block = result.get("intelligence") if isinstance(result.get("intelligence"), dict) else {}
    intel_summary = intel_block.get("summary") if isinstance(intel_block.get("summary"), dict) else {}

    raw_schema = q_report.get("schema") or intel_block.get("schema")
    schema = str(raw_schema).strip() if isinstance(raw_schema, str) and raw_schema.strip() else None

    total_records = _as_non_negative_int(q_report.get("total_records"))
    valid_records = _as_non_negative_int(q_report.get("valid_records"))
    invalid_records = _as_non_negative_int(q_report.get("invalid_records"))

    quality_score: float | None = None
    if total_records is not None and total_records > 0 and valid_records is not None:
        quality_score = round((valid_records / total_records) * 100.0, 2)
    elif isinstance(q_report.get("quality_score"), (int, float)) and not isinstance(
        q_report.get("quality_score"), bool
    ):
        qs = float(q_report["quality_score"])
        if not math.isnan(qs) and not math.isinf(qs) and qs >= 0:
            quality_score = round(qs, 2)

    raw_findings = intel_block.get("root_cause_findings")
    findings_list = raw_findings if isinstance(raw_findings, list) else []

    rc_count = _as_non_negative_int(intel_summary.get("total_root_cause_findings"))
    if rc_count is None and isinstance(raw_findings, list):
        rc_count = len(findings_list)

    sanitized_findings = []
    for item in findings_list[:25]:
        if not isinstance(item, dict):
            continue
        sanitized_findings.append(
            {
                "rule_name": item.get("rule_name"),
                "severity": item.get("severity"),
                "affected_column": item.get("affected_column"),
                "affected_records": _as_non_negative_int(item.get("affected_records")) or 0,
                "issue_description": item.get("issue_description"),
                "recommended_action": item.get("recommended_action"),
            }
        )

    return {
        "schema": schema,
        "validation_status": q_report.get("validation_status"),
        "total_records": total_records,
        "valid_records": valid_records,
        "invalid_records": invalid_records,
        "quality_score": quality_score,
        "issues": q_report.get("issues") if isinstance(q_report.get("issues"), dict) else {},
        "root_cause_findings_count": rc_count,
        "confirmed_rule_violations": _as_non_negative_int(intel_summary.get("confirmed_rule_violations")),
        "total_anomalous_rows": _as_non_negative_int(intel_summary.get("total_anomalous_rows")),
        "root_cause_status": intel_summary.get("root_cause_status"),
        "root_cause_reason": intel_summary.get("reason"),
        "anomaly_status": intel_summary.get("anomaly_status"),
        "anomaly_reason": intel_summary.get("anomaly_reason"),
        "findings": sanitized_findings,
    }


def _is_stale_running(
    status: str,
    started_at: datetime | None,
    stale_minutes: int = DEFAULT_STALE_RUN_MINUTES,
) -> bool:
    if status != "running":
        return False
    started_utc = _to_utc(started_at)
    if started_utc is None:
        return True
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=stale_minutes)
    return started_utc < cutoff


def _apply_common_filters(
    query,
    *,
    status: str | None = None,
    dataset: str | None = None,
    start_date: date | None = None,
    end_date: date | None = None,
):
    if status:
        query = query.filter(DataOpsRun.status == status.strip().lower())
    if dataset:
        query = query.filter(DataOpsRun.dataset.ilike(f"%{dataset.strip()}%"))
    if start_date is not None:
        start_dt = datetime.combine(start_date, time.min, tzinfo=timezone.utc)
        query = query.filter(DataOpsRun.started_at >= start_dt)
    if end_date is not None:
        end_exclusive = datetime.combine(
            end_date + timedelta(days=1),
            time.min,
            tzinfo=timezone.utc,
        )
        query = query.filter(DataOpsRun.started_at < end_exclusive)
    return query


def _serialize_run_summary_row(
    *,
    run_id: str,
    dataset: str,
    status: str,
    error: str | None,
    started_at: datetime | None,
    completed_at: datetime | None,
    stored_duration_ms: float | None,
    stages: Any,
    result: Any,
) -> dict[str, Any]:
    duration_ms, duration_valid = compute_effective_duration_ms(
        started_at, completed_at, stored_duration_ms
    )
    metrics = _extract_result_metrics(result)

    is_failed = status == "failed"
    failed_stages = get_failed_stages(stages) if is_failed else []
    error_category = None
    failure_reason = None
    if is_failed:
        error_category, _ = classify_failure(error, failed_stages)
        failure_reason = sanitize_error_summary(error)

    started_iso = _iso_utc(started_at)
    return {
        "run_id": run_id,
        "original_filename": dataset,
        "dataset": dataset,
        "schema": metrics["schema"],
        "status": status,
        "started_at": started_iso,
        "completed_at": _iso_utc(completed_at),
        "created_at": started_iso,
        "duration_ms": duration_ms,
        "duration_available": duration_valid,
        "total_records": metrics["total_records"],
        "valid_records": metrics["valid_records"],
        "invalid_records": metrics["invalid_records"],
        "quality_score": metrics["quality_score"],
        "root_cause_findings_count": metrics["root_cause_findings_count"],
        "failure_reason": failure_reason,
        "error_category": error_category,
        "is_interrupted_or_stale": _is_stale_running(status, started_at),
    }


def _build_stage_events(
    run_id: str,
    stages: Any,
    intel_metrics: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Build factual stage events from persisted stages JSONB only."""
    events: list[dict[str, Any]] = []
    recovery_event: dict[str, Any] | None = None

    if isinstance(stages, dict):
        for stage_name, details in stages.items():
            if not isinstance(details, dict):
                continue
            event_obj = {
                "run_id": details.get("run_id") or run_id,
                "stage_name": details.get("stage_name") or stage_name,
                "status": details.get("status") or "unknown",
                "started_at": details.get("started_at"),
                "completed_at": details.get("completed_at"),
                "duration_ms": (
                    round(float(details["duration_ms"]), 2)
                    if isinstance(details.get("duration_ms"), (int, float))
                    and not isinstance(details.get("duration_ms"), bool)
                    and float(details["duration_ms"]) >= 0
                    else None
                ),
                "error_summary": sanitize_error_summary(details.get("error")),
                "telemetry_source": (
                    "recovery_event"
                    if stage_name == "recovery"
                    else (
                        "orchestrator_stage"
                        if details.get("started_at") or details.get("completed_at")
                        else "legacy_stage_record"
                    )
                ),
            }
            if stage_name == "recovery":
                recovery_event = {
                    **event_obj,
                    "reason": details.get("reason"),
                }
            else:
                events.append(event_obj)

    instrumented = [e["stage_name"] for e in events]
    observability = {
        "instrumented_stages": instrumented,
        "internal_substage_signals": {
            "schema_detection": (
                "recorded_in_quality_report"
                if intel_metrics.get("schema")
                else "not_recorded"
            ),
            "root_cause_analysis": intel_metrics.get("root_cause_status") or "not_recorded",
            "anomaly_detection": (
                intel_metrics.get("anomaly_status")
                or (
                    "completed"
                    if intel_metrics.get("total_anomalous_rows") is not None
                    else "not_recorded"
                )
            ),
        },
        "uninstrumented_stages_note": (
            "Top-level orchestrator executes profiling, quality_validation, and "
            "data_intelligence. File ingestion occurs in /dataops/run upload handler, "
            "schema detection runs inside quality_validation, statistical/ML anomaly "
            "detection and root cause analysis run inside data_intelligence, "
            "intelligence reporting is a read-only post-run query service, and history "
            "persistence wraps run creation/completion."
        ),
        "recovery_event": recovery_event,
    }
    return events, observability


def _period_key(dt: datetime, granularity: str) -> str:
    utc_dt = _to_utc(dt)
    if utc_dt is None:
        return "unknown"
    if granularity == "weekly":
        iso_year, iso_week, _ = utc_dt.isocalendar()
        return f"{iso_year}-W{iso_week:02d}"
    return utc_dt.date().isoformat()


# ------------------------------------------------------------------
# 1. PIPELINE MONITORING SUMMARY
# ------------------------------------------------------------------

def get_monitoring_summary() -> dict[str, Any]:
    """Return read-only operational monitoring summary across DataOpsRun records."""
    db = SessionLocal()
    try:
        rows = (
            db.query(
                DataOpsRun.run_id,
                DataOpsRun.dataset,
                DataOpsRun.status,
                DataOpsRun.started_at,
                DataOpsRun.completed_at,
                DataOpsRun.duration_ms,
            )
            .order_by(DataOpsRun.started_at.desc())
            .all()
        )

        total_runs = len(rows)
        completed_runs = 0
        failed_runs = 0
        running_runs = 0
        other_runs = 0

        valid_durations: list[float] = []
        completed_durations: list[float] = []

        latest_run: dict[str, Any] | None = None
        latest_success: dict[str, Any] | None = None
        latest_failed: dict[str, Any] | None = None

        for r in rows:
            dur, dur_valid = compute_effective_duration_ms(
                r.started_at, r.completed_at, r.duration_ms
            )
            compact = {
                "run_id": r.run_id,
                "dataset": r.dataset,
                "status": r.status,
                "started_at": _iso_utc(r.started_at),
                "completed_at": _iso_utc(r.completed_at),
                "duration_ms": dur,
            }

            if latest_run is None:
                latest_run = compact

            if r.status == "completed":
                completed_runs += 1
                if latest_success is None:
                    latest_success = compact
                if dur_valid and dur is not None:
                    valid_durations.append(dur)
                    completed_durations.append(dur)
            elif r.status == "failed":
                failed_runs += 1
                if latest_failed is None:
                    latest_failed = compact
                if dur_valid and dur is not None:
                    valid_durations.append(dur)
            elif r.status == "running":
                running_runs += 1
            else:
                other_runs += 1

        eligible_finished = completed_runs + failed_runs

        return {
            "total_runs": total_runs,
            "completed_runs": completed_runs,
            "failed_runs": failed_runs,
            "running_runs": running_runs,
            "other_runs": other_runs,
            "eligible_finished_runs": eligible_finished,
            "success_rate": compute_rate(completed_runs, eligible_finished),
            "failure_rate": compute_rate(failed_runs, eligible_finished),
            "rate_denominator_definition": RATE_DENOMINATOR_DEFINITION,
            "average_duration_ms": compute_average(valid_durations),
            "average_completed_duration_ms": compute_average(completed_durations),
            "duration_eligible_runs": len(valid_durations),
            "latest_run_timestamp": latest_run["started_at"] if latest_run else None,
            "latest_run": latest_run,
            "latest_successful_run": latest_success,
            "latest_failed_run": latest_failed,
        }
    finally:
        db.close()


# ------------------------------------------------------------------
# 2. PIPELINE RUN MONITORING (PAGINATED / FILTERED / SORTED)
# ------------------------------------------------------------------

def get_monitoring_runs(
    *,
    page: int = 1,
    page_size: int = 10,
    status: str | None = None,
    dataset: str | None = None,
    schema: str | None = None,
    start_date: date | None = None,
    end_date: date | None = None,
    sort_by: str = "started_at",
    sort_order: str = "desc",
) -> dict[str, Any]:
    """Return paginated, filtered, and sorted pipeline execution telemetry."""
    db = SessionLocal()
    try:
        query = _apply_common_filters(
            db.query(
                DataOpsRun.run_id,
                DataOpsRun.dataset,
                DataOpsRun.status,
                DataOpsRun.error,
                DataOpsRun.started_at,
                DataOpsRun.completed_at,
                DataOpsRun.duration_ms,
                DataOpsRun.stages,
                DataOpsRun.result,
            ),
            status=status,
            dataset=dataset,
            start_date=start_date,
            end_date=end_date,
        )

        normalized_schema = schema.strip().lower() if schema else None
        sort_desc = sort_order.strip().lower() == "desc"
        normalized_sort = sort_by.strip().lower()

        if normalized_schema is None:
            total = query.count()
            col_map = {
                "started_at": DataOpsRun.started_at,
                "completed_at": DataOpsRun.completed_at,
                "duration_ms": DataOpsRun.duration_ms,
            }
            sort_col = col_map[normalized_sort]
            order_expr = (
                sort_col.desc().nulls_last()
                if sort_desc
                else sort_col.asc().nulls_last()
            )
            records = (
                query.order_by(order_expr, DataOpsRun.started_at.desc())
                .offset((page - 1) * page_size)
                .limit(page_size)
                .all()
            )
            serialized = [
                _serialize_run_summary_row(
                    run_id=r.run_id,
                    dataset=r.dataset,
                    status=r.status,
                    error=r.error,
                    started_at=r.started_at,
                    completed_at=r.completed_at,
                    stored_duration_ms=r.duration_ms,
                    stages=r.stages,
                    result=r.result,
                )
                for r in records
            ]
        else:
            candidates = (
                query.order_by(DataOpsRun.started_at.desc())
                .limit(MAX_PERFORMANCE_RUN_SCAN)
                .all()
            )
            matching = []
            for r in candidates:
                row = _serialize_run_summary_row(
                    run_id=r.run_id,
                    dataset=r.dataset,
                    status=r.status,
                    error=r.error,
                    started_at=r.started_at,
                    completed_at=r.completed_at,
                    stored_duration_ms=r.duration_ms,
                    stages=r.stages,
                    result=r.result,
                )
                row_schema = (row["schema"] or "unknown").lower()
                if row_schema == normalized_schema:
                    matching.append(row)

            def _sort_key(item: dict[str, Any]):
                val = item.get(normalized_sort)
                if val is None:
                    return (1, 0 if normalized_sort == "duration_ms" else "")
                if normalized_sort == "duration_ms":
                    return (0, -float(val) if sort_desc else float(val))
                return (0, val)

            if normalized_sort == "duration_ms":
                matching.sort(key=_sort_key)
            else:
                non_null = [m for m in matching if m.get(normalized_sort) is not None]
                nulls = [m for m in matching if m.get(normalized_sort) is None]
                non_null.sort(key=lambda m: m[normalized_sort], reverse=sort_desc)
                matching = non_null + nulls

            total = len(matching)
            start_idx = (page - 1) * page_size
            serialized = matching[start_idx : start_idx + page_size]

        total_pages = (total + page_size - 1) // page_size if total else 0
        return {
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": total_pages,
            "runs": serialized,
            "filters_applied": {
                "status": status.strip().lower() if status else None,
                "dataset": dataset.strip() if dataset else None,
                "schema": schema.strip() if schema else None,
                "start_date": start_date.isoformat() if start_date else None,
                "end_date": end_date.isoformat() if end_date else None,
                "sort_by": normalized_sort,
                "sort_order": "desc" if sort_desc else "asc",
            },
        }
    finally:
        db.close()


# ------------------------------------------------------------------
# 3. INDIVIDUAL RUN DETAILS
# ------------------------------------------------------------------

def get_monitoring_run_detail(run_id: str) -> dict[str, Any] | None:
    """Return full monitoring detail bundle for a single run_id, or None."""
    db = SessionLocal()
    try:
        record = (
            db.query(DataOpsRun)
            .filter(DataOpsRun.run_id == run_id)
            .first()
        )
        if not record:
            return None

        duration_ms, duration_valid = compute_effective_duration_ms(
            record.started_at, record.completed_at, record.duration_ms
        )
        metrics = _extract_result_metrics(record.result)
        stage_events, observability = _build_stage_events(
            record.run_id, record.stages, metrics
        )

        failed_stages = get_failed_stages(record.stages)
        safe_err = sanitize_error_summary(record.error)
        error_category = None
        recommendation = None
        if record.status == "failed" or failed_stages or safe_err:
            error_category, recommendation = classify_failure(
                record.error, failed_stages
            )

        started_iso = _iso_utc(record.started_at)
        return {
            "run_id": record.run_id,
            "original_filename": record.dataset,
            "dataset": record.dataset,
            "schema": metrics["schema"],
            "status": record.status,
            "started_at": started_iso,
            "completed_at": _iso_utc(record.completed_at),
            "created_at": started_iso,
            "created_at_source": "DataOpsRun.started_at",
            "duration_ms": duration_ms,
            "duration_available": duration_valid,
            "is_interrupted_or_stale": _is_stale_running(
                record.status, record.started_at
            ),
            "quality_summary": {
                "schema": metrics["schema"],
                "validation_status": metrics["validation_status"],
                "total_records": metrics["total_records"],
                "valid_records": metrics["valid_records"],
                "invalid_records": metrics["invalid_records"],
                "quality_score": metrics["quality_score"],
                "issues": metrics["issues"],
            },
            "root_cause_summary": {
                "status": metrics["root_cause_status"],
                "reason": metrics["root_cause_reason"],
                "confirmed_rule_violations": metrics["confirmed_rule_violations"],
                "total_findings": metrics["root_cause_findings_count"],
                "total_anomalous_rows": metrics["total_anomalous_rows"],
                "anomaly_status": metrics["anomaly_status"],
                "anomaly_reason": metrics["anomaly_reason"],
                "findings": metrics["findings"],
            },
            "failure_analysis": {
                "is_failed": record.status == "failed",
                "failed_stages": failed_stages,
                "error_category": error_category,
                "recommendation": recommendation,
                "safe_error_summary": safe_err,
                "recovery_event": observability["recovery_event"],
            },
            "stages": stage_events,
            "stage_observability": observability,
        }
    finally:
        db.close()


# ------------------------------------------------------------------
# 4. PIPELINE PERFORMANCE TRENDS
# ------------------------------------------------------------------

def get_monitoring_performance(
    *,
    dataset: str | None = None,
    schema: str | None = None,
    start_date: date | None = None,
    end_date: date | None = None,
    granularity: str = "daily",
    limit: int = 500,
) -> dict[str, Any]:
    """Compute bounded pipeline execution duration and failure trends truthfully."""
    db = SessionLocal()
    try:
        base_query = _apply_common_filters(
            db.query(
                DataOpsRun.run_id,
                DataOpsRun.dataset,
                DataOpsRun.status,
                DataOpsRun.started_at,
                DataOpsRun.completed_at,
                DataOpsRun.duration_ms,
                DataOpsRun.result,
            ),
            dataset=dataset,
            start_date=start_date,
            end_date=end_date,
        )

        total_matching = base_query.count()
        rows = (
            base_query.order_by(DataOpsRun.started_at.desc())
            .limit(limit)
            .all()
        )
        # Reverse to chronological order for trend series
        rows = list(reversed(rows))

        normalized_schema = schema.strip().lower() if schema else None
        norm_gran = granularity.strip().lower()

        period_buckets: dict[str, dict[str, Any]] = {}
        dataset_buckets: dict[str, dict[str, Any]] = {}
        schema_buckets: dict[str, dict[str, Any]] = {}
        run_durations: list[dict[str, Any]] = []

        total_in_window = 0
        completed_count = 0
        failed_count = 0
        running_count = 0
        other_count = 0
        overall_durations: list[float] = []

        for r in rows:
            metrics = _extract_result_metrics(r.result)
            row_schema = metrics["schema"] or "unrecorded"
            if normalized_schema is not None and row_schema.lower() != normalized_schema:
                continue

            total_in_window += 1
            dur, dur_valid = compute_effective_duration_ms(
                r.started_at, r.completed_at, r.duration_ms
            )

            if r.status == "completed":
                completed_count += 1
            elif r.status == "failed":
                failed_count += 1
            elif r.status == "running":
                running_count += 1
            else:
                other_count += 1

            if dur_valid and dur is not None:
                overall_durations.append(dur)
                run_durations.append(
                    {
                        "run_id": r.run_id,
                        "dataset": r.dataset,
                        "schema": metrics["schema"],
                        "status": r.status,
                        "started_at": _iso_utc(r.started_at),
                        "duration_ms": dur,
                    }
                )

            p_key = _period_key(r.started_at, norm_gran)
            p_bucket = period_buckets.setdefault(
                p_key,
                {
                    "period": p_key,
                    "total_runs": 0,
                    "completed_runs": 0,
                    "failed_runs": 0,
                    "running_runs": 0,
                    "other_runs": 0,
                    "_durations": [],
                },
            )
            p_bucket["total_runs"] += 1
            if r.status == "completed":
                p_bucket["completed_runs"] += 1
            elif r.status == "failed":
                p_bucket["failed_runs"] += 1
            elif r.status == "running":
                p_bucket["running_runs"] += 1
            else:
                p_bucket["other_runs"] += 1
            if dur_valid and dur is not None:
                p_bucket["_durations"].append(dur)

            for bucket_map, key in ((dataset_buckets, r.dataset), (schema_buckets, row_schema)):
                b = bucket_map.setdefault(
                    key,
                    {
                        "key": key,
                        "total_runs": 0,
                        "completed_runs": 0,
                        "failed_runs": 0,
                        "_durations": [],
                    },
                )
                b["total_runs"] += 1
                if r.status == "completed":
                    b["completed_runs"] += 1
                elif r.status == "failed":
                    b["failed_runs"] += 1
                if dur_valid and dur is not None:
                    b["_durations"].append(dur)

        period_trend = []
        for p_key in sorted(period_buckets.keys()):
            b = period_buckets[p_key]
            durs = b.pop("_durations")
            finished = b["completed_runs"] + b["failed_runs"]
            b["failure_rate"] = compute_rate(b["failed_runs"], finished)
            b["average_duration_ms"] = compute_average(durs)
            b["duration_sample_count"] = len(durs)
            period_trend.append(b)

        def _finalize_group(bucket_map: dict[str, dict[str, Any]], key_field: str):
            out = []
            for k in sorted(bucket_map.keys()):
                b = bucket_map[k]
                durs = b.pop("_durations")
                key_val = b.pop("key")
                finished = b["completed_runs"] + b["failed_runs"]
                out.append(
                    {
                        key_field: key_val,
                        **b,
                        "success_rate": compute_rate(b["completed_runs"], finished),
                        "failure_rate": compute_rate(b["failed_runs"], finished),
                        "average_duration_ms": compute_average(durs),
                        "duration_sample_count": len(durs),
                    }
                )
            return out

        eligible_finished = completed_count + failed_count
        return {
            "granularity": norm_gran,
            "rate_denominator_definition": RATE_DENOMINATOR_DEFINITION,
            "volume_summary": {
                "total_runs_in_window": total_in_window,
                "completed_runs": completed_count,
                "failed_runs": failed_count,
                "running_runs": running_count,
                "other_runs": other_count,
                "eligible_finished_runs": eligible_finished,
                "success_rate": compute_rate(completed_count, eligible_finished),
                "failure_rate": compute_rate(failed_count, eligible_finished),
                "average_duration_ms": compute_average(overall_durations),
                "duration_sample_count": len(overall_durations),
                "truncated": total_matching > limit,
            },
            "period_trend": period_trend,
            "run_durations": run_durations[-50:],
            "dataset_performance": _finalize_group(dataset_buckets, "dataset"),
            "schema_performance": _finalize_group(schema_buckets, "schema"),
        }
    finally:
        db.close()


# ------------------------------------------------------------------
# 5. PIPELINE FAILURE ANALYSIS
# ------------------------------------------------------------------

def get_monitoring_failures(
    *,
    page: int = 1,
    page_size: int = 10,
    dataset: str | None = None,
    category: str | None = None,
    start_date: date | None = None,
    end_date: date | None = None,
) -> dict[str, Any]:
    """Return paginated failed pipeline runs with safe redacted error summaries."""
    db = SessionLocal()
    try:
        query = _apply_common_filters(
            db.query(
                DataOpsRun.run_id,
                DataOpsRun.dataset,
                DataOpsRun.status,
                DataOpsRun.error,
                DataOpsRun.started_at,
                DataOpsRun.completed_at,
                DataOpsRun.duration_ms,
                DataOpsRun.stages,
                DataOpsRun.result,
            ),
            status="failed",
            dataset=dataset,
            start_date=start_date,
            end_date=end_date,
        )

        records = (
            query.order_by(DataOpsRun.started_at.desc())
            .limit(MAX_FAILURE_RUN_SCAN)
            .all()
        )

        normalized_category = category.strip().lower() if category else None
        category_counts: Counter[str] = Counter()
        stage_counts: Counter[str] = Counter()
        all_failures: list[dict[str, Any]] = []

        for r in records:
            failed_stages = get_failed_stages(r.stages)
            err_cat, recommendation = classify_failure(r.error, failed_stages)
            category_counts[err_cat] += 1

            if normalized_category and err_cat.lower() != normalized_category:
                continue

            for st in failed_stages:
                stage_counts[st] += 1

            duration_ms, duration_valid = compute_effective_duration_ms(
                r.started_at, r.completed_at, r.duration_ms
            )
            metrics = _extract_result_metrics(r.result)
            stages_dict = r.stages if isinstance(r.stages, dict) else {}
            is_stale_timeout = (
                isinstance(stages_dict.get("recovery"), dict)
                and stages_dict["recovery"].get("reason") == "stale_execution"
            )

            all_failures.append(
                {
                    "run_id": r.run_id,
                    "original_filename": r.dataset,
                    "dataset": r.dataset,
                    "schema": metrics["schema"],
                    "status": r.status,
                    "started_at": _iso_utc(r.started_at),
                    "completed_at": _iso_utc(r.completed_at),
                    "duration_ms": duration_ms,
                    "duration_available": duration_valid,
                    "failed_stages": failed_stages,
                    "error_category": err_cat,
                    "safe_error_summary": sanitize_error_summary(r.error),
                    "recommendation": recommendation,
                    "is_stale_timeout": is_stale_timeout,
                }
            )

        total = len(all_failures)
        total_pages = (total + page_size - 1) // page_size if total else 0
        start_idx = (page - 1) * page_size
        paginated = all_failures[start_idx : start_idx + page_size]

        return {
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": total_pages,
            "category_counts": dict(category_counts),
            "failed_stage_counts": dict(stage_counts),
            "failures": paginated,
        }
    finally:
        db.close()
