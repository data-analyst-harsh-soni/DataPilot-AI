from __future__ import annotations

from collections import Counter, defaultdict
import csv
from datetime import date, datetime, time, timedelta, timezone
import io
import json
import re
from typing import Any

from sqlalchemy.orm import sessionmaker

from app.database import engine
from app.models import DataOpsRun, QualityRun
from app.services.intelligence_reporting import (
    _extract_run_intelligence,
    _split_columns,
)


SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)

VALID_GRANULARITIES = {"daily", "weekly"}
VALID_EXPORT_FORMATS = {"csv", "json"}
MAX_ANALYTICS_RUN_SCAN = 1000


def _to_utc_datetime(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _period_bucket(dt: datetime | None, granularity: str) -> tuple[str, str]:
    """Return (period_label, period_start_iso) for daily or weekly grouping."""
    utc_dt = _to_utc_datetime(dt)
    if utc_dt is None:
        return "unknown", "unknown"

    day = utc_dt.date()
    if granularity == "weekly":
        iso_year, iso_week, _ = day.isocalendar()
        week_start = day - timedelta(days=day.weekday())
        return f"{iso_year}-W{iso_week:02d}", week_start.isoformat()

    day_iso = day.isoformat()
    return day_iso, day_iso


def _date_bounds(
    start_date: date | None,
    end_date: date | None,
) -> tuple[datetime | None, datetime | None]:
    start_dt = (
        datetime.combine(start_date, time.min, tzinfo=timezone.utc)
        if start_date is not None
        else None
    )
    end_dt = (
        datetime.combine(end_date, time.max, tzinfo=timezone.utc)
        if end_date is not None
        else None
    )
    return start_dt, end_dt


def _sanitize_filename_part(value: str | None) -> str:
    if not value:
        return ""
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", value.strip())
    return cleaned.strip("_")[:40]


def get_quality_trends(
    *,
    dataset: str | None = None,
    start_date: date | None = None,
    end_date: date | None = None,
    granularity: str = "daily",
    top_n: int = 10,
) -> dict[str, Any]:
    """Compute historical data quality trends from persisted QualityRun rows."""
    norm_granularity = granularity.strip().lower()
    dataset_filter = dataset.strip() if dataset and dataset.strip() else None
    start_dt, end_dt = _date_bounds(start_date, end_date)

    db = SessionLocal()
    try:
        query = db.query(
            QualityRun.id,
            QualityRun.dataset,
            QualityRun.total_records,
            QualityRun.valid_records,
            QualityRun.invalid_records,
            QualityRun.quality_score,
            QualityRun.issues,
            QualityRun.created_at,
        )

        if dataset_filter:
            query = query.filter(QualityRun.dataset.ilike(f"%{dataset_filter}%"))
        if start_dt is not None:
            query = query.filter(QualityRun.created_at >= start_dt)
        if end_dt is not None:
            query = query.filter(QualityRun.created_at <= end_dt)

        if hasattr(query, "limit"):
            records = list(
                reversed(
                    query.order_by(QualityRun.created_at.desc())
                    .limit(MAX_ANALYTICS_RUN_SCAN)
                    .all()
                )
            )
        else:
            records = query.order_by(QualityRun.created_at.asc()).all()
    finally:
        db.close()

    if not records:
        return {
            "filters": {
                "dataset": dataset_filter,
                "start_date": start_date.isoformat() if start_date else None,
                "end_date": end_date.isoformat() if end_date else None,
                "granularity": norm_granularity,
            },
            "total_quality_runs": 0,
            "average_quality_score": 0.0,
            "highest_quality_score": None,
            "lowest_quality_score": None,
            "total_records": 0,
            "valid_records": 0,
            "invalid_records": 0,
            "quality_score_trend": [],
            "dataset_quality_scores": [],
            "most_frequent_quality_issues": [],
        }

    scores: list[float] = []
    total_records_sum = 0
    valid_records_sum = 0
    invalid_records_sum = 0

    period_buckets: dict[tuple[str, str], dict[str, Any]] = {}
    dataset_buckets: dict[str, dict[str, Any]] = {}
    issue_run_counts: Counter[str] = Counter()
    issue_affected_records: defaultdict[str, int] = defaultdict(int)

    for row in records:
        score = float(row.quality_score)
        scores.append(score)
        total_rec = int(row.total_records or 0)
        valid_rec = int(row.valid_records or 0)
        invalid_rec = int(row.invalid_records or 0)

        total_records_sum += total_rec
        valid_records_sum += valid_rec
        invalid_records_sum += invalid_rec

        period_label, period_start = _period_bucket(row.created_at, norm_granularity)
        p_key = (period_start, period_label)
        p_bucket = period_buckets.setdefault(
            p_key,
            {
                "period": period_label,
                "period_start": period_start,
                "scores": [],
                "total_records": 0,
                "valid_records": 0,
                "invalid_records": 0,
            },
        )
        p_bucket["scores"].append(score)
        p_bucket["total_records"] += total_rec
        p_bucket["valid_records"] += valid_rec
        p_bucket["invalid_records"] += invalid_rec

        ds_name = row.dataset
        ds_bucket = dataset_buckets.setdefault(
            ds_name,
            {
                "dataset": ds_name,
                "scores": [],
                "total_records": 0,
                "valid_records": 0,
                "invalid_records": 0,
                "latest_quality_score": score,
                "latest_total_records": total_rec,
                "latest_valid_records": valid_rec,
                "latest_invalid_records": invalid_rec,
                "latest_created_at": _to_utc_datetime(row.created_at),
            },
        )
        ds_bucket["scores"].append(score)
        ds_bucket["total_records"] += total_rec
        ds_bucket["valid_records"] += valid_rec
        ds_bucket["invalid_records"] += invalid_rec
        row_dt = _to_utc_datetime(row.created_at)
        latest_dt = ds_bucket["latest_created_at"]
        if latest_dt is None or (row_dt is not None and row_dt >= latest_dt):
            ds_bucket["latest_quality_score"] = score
            ds_bucket["latest_total_records"] = total_rec
            ds_bucket["latest_valid_records"] = valid_rec
            ds_bucket["latest_invalid_records"] = invalid_rec
            ds_bucket["latest_created_at"] = row_dt

        if isinstance(row.issues, dict):
            for issue_name, count in row.issues.items():
                if isinstance(count, (int, float)) and not isinstance(count, bool) and count > 0:
                    issue_run_counts[str(issue_name)] += 1
                    issue_affected_records[str(issue_name)] += int(count)

    quality_score_trend = [
        {
            "period": bucket["period"],
            "period_start": bucket["period_start"],
            "run_count": len(bucket["scores"]),
            "average_quality_score": round(
                sum(bucket["scores"]) / len(bucket["scores"]), 2
            ),
            "min_quality_score": min(bucket["scores"]),
            "max_quality_score": max(bucket["scores"]),
            "total_records": bucket["total_records"],
            "valid_records": bucket["valid_records"],
            "invalid_records": bucket["invalid_records"],
        }
        for _, bucket in sorted(period_buckets.items(), key=lambda item: item[0])
    ]

    dataset_quality_scores = [
        {
            "dataset": ds_name,
            "run_count": len(bucket["scores"]),
            "average_quality_score": round(
                sum(bucket["scores"]) / len(bucket["scores"]), 2
            ),
            "min_quality_score": min(bucket["scores"]),
            "max_quality_score": max(bucket["scores"]),
            "latest_quality_score": bucket["latest_quality_score"],
            "latest_total_records": bucket["latest_total_records"],
            "latest_valid_records": bucket["latest_valid_records"],
            "latest_invalid_records": bucket["latest_invalid_records"],
            "total_records": bucket["total_records"],
            "valid_records": bucket["valid_records"],
            "invalid_records": bucket["invalid_records"],
            "cumulative_total_records": bucket["total_records"],
            "cumulative_valid_records": bucket["valid_records"],
            "cumulative_invalid_records": bucket["invalid_records"],
        }
        for ds_name, bucket in sorted(
            dataset_buckets.items(),
            key=lambda item: (-len(item[1]["scores"]), item[0]),
        )
    ]

    most_frequent_quality_issues = [
        {
            "issue": issue_name,
            "run_count": count,
            "total_affected_records": issue_affected_records[issue_name],
        }
        for issue_name, count in sorted(
            issue_run_counts.items(),
            key=lambda item: (-item[1], -issue_affected_records[item[0]], item[0]),
        )[:top_n]
    ]

    return {
        "filters": {
            "dataset": dataset_filter,
            "start_date": start_date.isoformat() if start_date else None,
            "end_date": end_date.isoformat() if end_date else None,
            "granularity": norm_granularity,
        },
        "total_quality_runs": len(records),
        "average_quality_score": round(sum(scores) / len(scores), 2),
        "highest_quality_score": max(scores),
        "lowest_quality_score": min(scores),
        "total_records": total_records_sum,
        "valid_records": valid_records_sum,
        "invalid_records": invalid_records_sum,
        "quality_score_trend": quality_score_trend,
        "dataset_quality_scores": dataset_quality_scores,
        "most_frequent_quality_issues": most_frequent_quality_issues,
    }


def _fetch_completed_dataops_runs(
    *,
    dataset: str | None = None,
    start_date: date | None = None,
    end_date: date | None = None,
    ascending: bool = True,
) -> list[Any]:
    dataset_filter = dataset.strip() if dataset and dataset.strip() else None
    start_dt, end_dt = _date_bounds(start_date, end_date)

    db = SessionLocal()
    try:
        query = db.query(
            DataOpsRun.run_id,
            DataOpsRun.dataset,
            DataOpsRun.status,
            DataOpsRun.result,
            DataOpsRun.started_at,
            DataOpsRun.completed_at,
            DataOpsRun.duration_ms,
        ).filter(DataOpsRun.status == "completed")

        if dataset_filter:
            query = query.filter(DataOpsRun.dataset.ilike(f"%{dataset_filter}%"))
        if start_dt is not None:
            query = query.filter(DataOpsRun.started_at >= start_dt)
        if end_dt is not None:
            query = query.filter(DataOpsRun.started_at <= end_dt)

        if hasattr(query, "limit"):
            rows = (
                query.order_by(DataOpsRun.started_at.desc())
                .limit(MAX_ANALYTICS_RUN_SCAN)
                .all()
            )
            return list(reversed(rows)) if ascending else rows
        order_clause = (
            DataOpsRun.started_at.asc() if ascending else DataOpsRun.started_at.desc()
        )
        return query.order_by(order_clause).all()
    finally:
        db.close()


def get_root_cause_trends(
    *,
    dataset: str | None = None,
    schema: str | None = None,
    severity: str | None = None,
    start_date: date | None = None,
    end_date: date | None = None,
    granularity: str = "daily",
    top_n: int = 10,
) -> dict[str, Any]:
    """Compute root cause trends across persisted completed DataOpsRun records."""
    norm_granularity = granularity.strip().lower()
    norm_schema = schema.strip().lower() if schema and schema.strip() else None
    norm_severity = severity.strip().lower() if severity and severity.strip() else None
    dataset_filter = dataset.strip() if dataset and dataset.strip() else None

    records = _fetch_completed_dataops_runs(
        dataset=dataset_filter,
        start_date=start_date,
        end_date=end_date,
        ascending=True,
    )

    status_counts = {"completed": 0, "skipped": 0, "unavailable": 0}
    severity_totals = {"high": 0, "medium": 0, "low": 0}
    total_findings = 0

    period_buckets: dict[tuple[str, str], dict[str, Any]] = {}
    schema_buckets: dict[str, dict[str, Any]] = {}
    dataset_buckets: dict[str, dict[str, Any]] = {}

    rule_finding_counts: Counter[str] = Counter()
    rule_affected_records: defaultdict[str, int] = defaultdict(int)
    rule_runs: defaultdict[str, set[str]] = defaultdict(set)
    rule_datasets: defaultdict[str, set[str]] = defaultdict(set)
    rule_schemas: defaultdict[str, set[str]] = defaultdict(set)

    column_finding_counts: Counter[str] = Counter()
    column_affected_records: defaultdict[str, int] = defaultdict(int)

    for row in records:
        extracted = _extract_run_intelligence(
            run_id=row.run_id,
            dataset=row.dataset,
            pipeline_status=row.status,
            result=row.result,
            started_at=row.started_at,
            completed_at=row.completed_at,
            duration_ms=row.duration_ms,
        )

        run_schema = extracted["schema"]
        if norm_schema and run_schema.lower() != norm_schema:
            continue

        rc_status = extracted["root_cause_analysis_status"]
        status_counts[rc_status] = status_counts.get(rc_status, 0) + 1

        if rc_status != "completed":
            continue

        period_label, period_start = _period_bucket(row.started_at, norm_granularity)
        p_key = (period_start, period_label)
        p_bucket = period_buckets.setdefault(
            p_key,
            {
                "period": period_label,
                "period_start": period_start,
                "analyzed_runs": 0,
                "finding_count": 0,
                "affected_records": 0,
                "severity_breakdown": {"high": 0, "medium": 0, "low": 0},
            },
        )
        p_bucket["analyzed_runs"] += 1

        sc_bucket = schema_buckets.setdefault(
            run_schema,
            {
                "schema": run_schema,
                "analyzed_runs": 0,
                "finding_count": 0,
                "affected_records": 0,
                "severity_breakdown": {"high": 0, "medium": 0, "low": 0},
                "period_counts": defaultdict(int),
            },
        )
        sc_bucket["analyzed_runs"] += 1

        ds_name = extracted["dataset"]
        ds_bucket = dataset_buckets.setdefault(
            ds_name,
            {
                "dataset": ds_name,
                "analyzed_runs": 0,
                "finding_count": 0,
                "affected_records": 0,
                "severity_breakdown": {"high": 0, "medium": 0, "low": 0},
                "period_counts": defaultdict(int),
            },
        )
        ds_bucket["analyzed_runs"] += 1

        for finding in extracted["root_cause_findings"]:
            f_sev = finding["severity"]
            if norm_severity and f_sev != norm_severity:
                continue

            affected_count = int(finding["affected_records"] or 0)
            rule_name = finding["rule_name"]

            total_findings += 1
            severity_totals[f_sev] = severity_totals.get(f_sev, 0) + 1

            p_bucket["finding_count"] += 1
            p_bucket["affected_records"] += affected_count
            p_bucket["severity_breakdown"][f_sev] = (
                p_bucket["severity_breakdown"].get(f_sev, 0) + 1
            )

            sc_bucket["finding_count"] += 1
            sc_bucket["affected_records"] += affected_count
            sc_bucket["severity_breakdown"][f_sev] = (
                sc_bucket["severity_breakdown"].get(f_sev, 0) + 1
            )
            sc_bucket["period_counts"][p_key] += 1

            ds_bucket["finding_count"] += 1
            ds_bucket["affected_records"] += affected_count
            ds_bucket["severity_breakdown"][f_sev] = (
                ds_bucket["severity_breakdown"].get(f_sev, 0) + 1
            )
            ds_bucket["period_counts"][p_key] += 1

            rule_finding_counts[rule_name] += 1
            rule_affected_records[rule_name] += affected_count
            rule_runs[rule_name].add(row.run_id)
            rule_datasets[rule_name].add(ds_name)
            rule_schemas[rule_name].add(run_schema)

            for col in _split_columns(finding["affected_column"]):
                column_finding_counts[col] += 1
                column_affected_records[col] += affected_count

    ordered_periods = sorted(period_buckets.items(), key=lambda item: item[0])

    findings_over_time = [
        {
            "period": bucket["period"],
            "period_start": bucket["period_start"],
            "analyzed_runs": bucket["analyzed_runs"],
            "finding_count": bucket["finding_count"],
            "affected_records": bucket["affected_records"],
            "severity_breakdown": bucket["severity_breakdown"],
        }
        for _, bucket in ordered_periods
    ]

    severity_trends = [
        {
            "period": bucket["period"],
            "period_start": bucket["period_start"],
            "high": bucket["severity_breakdown"].get("high", 0),
            "medium": bucket["severity_breakdown"].get("medium", 0),
            "low": bucket["severity_breakdown"].get("low", 0),
            "total": bucket["finding_count"],
        }
        for _, bucket in ordered_periods
    ]

    schema_trends = [
        {
            "schema": bucket["schema"],
            "analyzed_runs": bucket["analyzed_runs"],
            "finding_count": bucket["finding_count"],
            "affected_records": bucket["affected_records"],
            "severity_breakdown": bucket["severity_breakdown"],
            "trend": [
                {
                    "period": pk[1],
                    "period_start": pk[0],
                    "finding_count": count,
                }
                for pk, count in sorted(
                    bucket["period_counts"].items(), key=lambda item: item[0]
                )
            ],
        }
        for _, bucket in sorted(
            schema_buckets.items(),
            key=lambda item: (-item[1]["finding_count"], item[0]),
        )
    ]

    dataset_trends = [
        {
            "dataset": bucket["dataset"],
            "analyzed_runs": bucket["analyzed_runs"],
            "finding_count": bucket["finding_count"],
            "affected_records": bucket["affected_records"],
            "severity_breakdown": bucket["severity_breakdown"],
            "trend": [
                {
                    "period": pk[1],
                    "period_start": pk[0],
                    "finding_count": count,
                }
                for pk, count in sorted(
                    bucket["period_counts"].items(), key=lambda item: item[0]
                )
            ],
        }
        for _, bucket in sorted(
            dataset_buckets.items(),
            key=lambda item: (-item[1]["finding_count"], item[0]),
        )
    ]

    most_frequent_rules = [
        {
            "rule_name": rule_name,
            "finding_count": count,
            "runs_affected": len(rule_runs[rule_name]),
            "total_affected_records": rule_affected_records[rule_name],
        }
        for rule_name, count in sorted(
            rule_finding_counts.items(),
            key=lambda item: (-item[1], -rule_affected_records[item[0]], item[0]),
        )[:top_n]
    ]

    most_affected_columns = [
        {
            "column": column,
            "finding_count": count,
            "total_affected_records": column_affected_records[column],
        }
        for column, count in sorted(
            column_finding_counts.items(),
            key=lambda item: (-item[1], -column_affected_records[item[0]], item[0]),
        )[:top_n]
    ]

    recurring_problems = [
        {
            "rule_name": rule_name,
            "runs_affected": len(run_ids),
            "finding_count": rule_finding_counts[rule_name],
            "total_affected_records": rule_affected_records[rule_name],
            "datasets_affected": sorted(rule_datasets[rule_name]),
            "schemas_affected": sorted(rule_schemas[rule_name]),
        }
        for rule_name, run_ids in sorted(
            rule_runs.items(),
            key=lambda item: (-len(item[1]), -rule_finding_counts[item[0]], item[0]),
        )
        if len(run_ids) >= 2
    ][:top_n]

    return {
        "filters": {
            "dataset": dataset_filter,
            "schema": norm_schema,
            "severity": norm_severity,
            "start_date": start_date.isoformat() if start_date else None,
            "end_date": end_date.isoformat() if end_date else None,
            "granularity": norm_granularity,
        },
        "total_completed_runs": sum(status_counts.values()),
        "total_analyzed_runs": status_counts["completed"],
        "analysis_status_breakdown": status_counts,
        "total_root_cause_findings": total_findings,
        "findings_by_severity": severity_totals,
        "findings_over_time": findings_over_time,
        "severity_trends": severity_trends,
        "schema_trends": schema_trends,
        "dataset_trends": dataset_trends,
        "most_frequent_root_cause_rules": most_frequent_rules,
        "most_affected_columns": most_affected_columns,
        "recurring_problems": recurring_problems,
    }


def get_executive_summary(
    *,
    dataset: str | None = None,
    schema: str | None = None,
    start_date: date | None = None,
    end_date: date | None = None,
    granularity: str = "daily",
) -> dict[str, Any]:
    """Combine quality trends and root cause trends for executive reporting."""
    quality = get_quality_trends(
        dataset=dataset,
        start_date=start_date,
        end_date=end_date,
        granularity=granularity,
    )
    root_cause = get_root_cause_trends(
        dataset=dataset,
        schema=schema,
        start_date=start_date,
        end_date=end_date,
        granularity=granularity,
    )

    return {
        "filters": {
            "dataset": quality["filters"]["dataset"],
            "schema": root_cause["filters"]["schema"],
            "start_date": quality["filters"]["start_date"],
            "end_date": quality["filters"]["end_date"],
            "granularity": quality["filters"]["granularity"],
        },
        "quality_overview": {
            "total_quality_runs": quality["total_quality_runs"],
            "average_quality_score": quality["average_quality_score"],
            "highest_quality_score": quality["highest_quality_score"],
            "lowest_quality_score": quality["lowest_quality_score"],
            "total_records": quality["total_records"],
            "valid_records": quality["valid_records"],
            "invalid_records": quality["invalid_records"],
            "quality_score_trend": quality["quality_score_trend"],
            "dataset_quality_scores": quality["dataset_quality_scores"],
            "top_quality_issues": quality["most_frequent_quality_issues"],
        },
        "root_cause_overview": {
            "total_completed_runs": root_cause["total_completed_runs"],
            "total_analyzed_runs": root_cause["total_analyzed_runs"],
            "analysis_status_breakdown": root_cause["analysis_status_breakdown"],
            "total_root_cause_findings": root_cause["total_root_cause_findings"],
            "findings_by_severity": root_cause["findings_by_severity"],
            "findings_over_time": root_cause["findings_over_time"],
            "severity_trends": root_cause["severity_trends"],
            "schema_trends": root_cause["schema_trends"],
            "top_root_cause_rules": root_cause["most_frequent_root_cause_rules"],
            "top_affected_columns": root_cause["most_affected_columns"],
            "recurring_problems": root_cause["recurring_problems"],
        },
    }


def export_intelligence_report(
    *,
    export_format: str = "json",
    dataset: str | None = None,
    schema: str | None = None,
    severity: str | None = None,
    start_date: date | None = None,
    end_date: date | None = None,
) -> dict[str, Any]:
    """Build a read-only CSV or JSON intelligence findings export payload."""
    fmt = export_format.strip().lower()
    norm_schema = schema.strip().lower() if schema and schema.strip() else None
    norm_severity = severity.strip().lower() if severity and severity.strip() else None
    dataset_filter = dataset.strip() if dataset and dataset.strip() else None

    records = _fetch_completed_dataops_runs(
        dataset=dataset_filter,
        start_date=start_date,
        end_date=end_date,
        ascending=False,
    )

    exported_rows: list[dict[str, Any]] = []
    for row in records:
        extracted = _extract_run_intelligence(
            run_id=row.run_id,
            dataset=row.dataset,
            pipeline_status=row.status,
            result=row.result,
            started_at=row.started_at,
            completed_at=row.completed_at,
            duration_ms=row.duration_ms,
        )

        run_schema = extracted["schema"]
        if norm_schema and run_schema.lower() != norm_schema:
            continue

        if extracted["root_cause_analysis_status"] != "completed":
            continue

        for finding in extracted["root_cause_findings"]:
            if norm_severity and finding["severity"] != norm_severity:
                continue

            exported_rows.append({
                "run_id": extracted["run_id"],
                "dataset": extracted["dataset"],
                "schema": run_schema,
                "pipeline_status": extracted["pipeline_status"],
                "root_cause_analysis_status": extracted["root_cause_analysis_status"],
                "started_at": extracted["started_at"],
                "completed_at": extracted["completed_at"],
                "duration_ms": extracted["duration_ms"],
                "rule_name": finding["rule_name"],
                "severity": finding["severity"],
                "affected_column": finding["affected_column"],
                "affected_records": finding["affected_records"],
                "affected_row_numbers": finding["affected_row_numbers"],
                "observed_value": finding["observed_value"],
                "issue_description": finding["issue_description"],
                "recommended_action": finding["recommended_action"],
            })

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    parts = ["datapilot_intelligence_report"]
    for part in (_sanitize_filename_part(norm_schema), _sanitize_filename_part(norm_severity)):
        if part:
            parts.append(part)
    parts.append(stamp)
    filename = f"{'_'.join(parts)}.{fmt}"

    if fmt == "csv":
        fieldnames = [
            "run_id",
            "dataset",
            "schema",
            "pipeline_status",
            "root_cause_analysis_status",
            "started_at",
            "completed_at",
            "duration_ms",
            "rule_name",
            "severity",
            "affected_column",
            "affected_records",
            "affected_row_numbers",
            "observed_value",
            "issue_description",
            "recommended_action",
        ]
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=fieldnames)
        writer.writeheader()
        for item in exported_rows:
            csv_row = dict(item)
            csv_row["affected_row_numbers"] = json.dumps(item["affected_row_numbers"])
            csv_row["observed_value"] = json.dumps(item["observed_value"])
            writer.writerow(csv_row)

        return {
            "content": buffer.getvalue(),
            "media_type": "text/csv; charset=utf-8",
            "filename": filename,
        }

    payload = {
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "filters": {
            "dataset": dataset_filter,
            "schema": norm_schema,
            "severity": norm_severity,
            "start_date": start_date.isoformat() if start_date else None,
            "end_date": end_date.isoformat() if end_date else None,
        },
        "total_findings": len(exported_rows),
        "findings": exported_rows,
    }
    return {
        "content": json.dumps(payload, indent=2),
        "media_type": "application/json; charset=utf-8",
        "filename": filename,
    }
