from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from sqlalchemy.orm import sessionmaker

from app.database import engine
from app.models import DataOpsRun


SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)

VALID_SEVERITIES = {"high", "medium", "low"}
MAX_INTELLIGENCE_RUN_SCAN = 1000

_LEGACY_RULE_COLUMNS = {
    "negative_revenue": "revenue",
    "invalid_quantity": "quantity",
}


def _extract_schema(record_result: dict[str, Any]) -> str:
    """Resolve dataset schema across current and historical result payloads."""
    intelligence = record_result.get("intelligence")
    if isinstance(intelligence, dict):
        intel_schema = intelligence.get("schema")
        if isinstance(intel_schema, str) and intel_schema.strip():
            return intel_schema.strip()

    quality = record_result.get("quality")
    if isinstance(quality, dict):
        report = quality.get("report")
        if isinstance(report, dict):
            q_schema = report.get("schema")
            if isinstance(q_schema, str) and q_schema.strip():
                return q_schema.strip()

    return "unknown"


def _normalize_legacy_row_investigations(
    investigations: list[Any],
) -> list[dict[str, Any]]:
    """Convert pre-6.11 row-level Sales investigations into normalized findings."""
    grouped: dict[str, dict[str, Any]] = {}

    for row_entry in investigations:
        if not isinstance(row_entry, dict):
            continue

        row_index = row_entry.get("row_index")
        row_findings = row_entry.get("findings")
        if not isinstance(row_findings, list):
            continue

        for item in row_findings:
            if not isinstance(item, dict):
                continue

            rule_name = str(
                item.get("rule_name")
                or item.get("type")
                or "unknown_rule"
            )
            severity = str(item.get("severity") or "medium").lower()
            column = (
                item.get("column")
                or _LEGACY_RULE_COLUMNS.get(rule_name)
                or "unknown"
            )

            bucket = grouped.setdefault(
                rule_name,
                {
                    "rule_name": rule_name,
                    "issue_description": (
                        item.get("description")
                        or item.get("evidence")
                        or f"Rule violation detected for {rule_name}."
                    ),
                    "severity": severity,
                    "affected_row_numbers": [],
                    "affected_column": str(column),
                    "observed_value": [],
                    "recommended_action": item.get("recommended_action"),
                    "affected_records": 0,
                },
            )

            if isinstance(row_index, int) and row_index not in bucket["affected_row_numbers"]:
                bucket["affected_row_numbers"].append(row_index)

            if "observed_value" in item:
                bucket["observed_value"].append(item["observed_value"])
            elif "evidence" in item:
                bucket["observed_value"].append(item["evidence"])

    normalized = []
    for bucket in grouped.values():
        bucket["affected_row_numbers"].sort()
        bucket["affected_records"] = len(bucket["affected_row_numbers"])
        normalized.append(bucket)

    return normalized


def _normalize_finding_entry(item: dict[str, Any]) -> dict[str, Any]:
    """Ensure a persisted finding dict has consistent safe keys."""
    affected_rows = item.get("affected_row_numbers")
    if not isinstance(affected_rows, list):
        affected_rows = []

    affected_records = item.get("affected_records")
    if not isinstance(affected_records, int):
        affected_records = len(affected_rows)

    return {
        "rule_name": str(item.get("rule_name") or item.get("type") or "unknown_rule"),
        "issue_description": str(item.get("issue_description") or ""),
        "severity": str(item.get("severity") or "medium").lower(),
        "affected_row_numbers": affected_rows,
        "affected_column": str(item.get("affected_column") or "unknown"),
        "observed_value": item.get("observed_value"),
        "recommended_action": item.get("recommended_action"),
        "affected_records": affected_records,
    }


def _extract_run_intelligence(
    *,
    run_id: str,
    dataset: str,
    pipeline_status: str,
    result: Any,
    started_at: Any,
    completed_at: Any,
    duration_ms: float | None,
) -> dict[str, Any]:
    """Normalize persisted JSONB intelligence from a DataOpsRun row (read-only)."""
    if not isinstance(result, dict):
        return {
            "run_id": run_id,
            "dataset": dataset,
            "schema": "unknown",
            "pipeline_status": pipeline_status,
            "root_cause_analysis_status": "unavailable",
            "root_cause_skip_reason": (
                "No persisted pipeline result available for this run."
            ),
            "total_anomalous_rows": None,
            "confirmed_rule_violations": 0,
            "total_root_cause_findings": 0,
            "severity_breakdown": {"high": 0, "medium": 0, "low": 0},
            "root_cause_findings": [],
            "anomaly_analysis": [],
            "recommended_actions": [],
            "started_at": started_at.isoformat() if started_at else None,
            "completed_at": completed_at.isoformat() if completed_at else None,
            "duration_ms": duration_ms,
        }

    schema = _extract_schema(result)
    intelligence = result.get("intelligence")

    if not isinstance(intelligence, dict):
        return {
            "run_id": run_id,
            "dataset": dataset,
            "schema": schema,
            "pipeline_status": pipeline_status,
            "root_cause_analysis_status": "unavailable",
            "root_cause_skip_reason": (
                "Intelligence stage output is not present in persisted results."
            ),
            "total_anomalous_rows": None,
            "confirmed_rule_violations": 0,
            "total_root_cause_findings": 0,
            "severity_breakdown": {"high": 0, "medium": 0, "low": 0},
            "root_cause_findings": [],
            "anomaly_analysis": [],
            "recommended_actions": [],
            "started_at": started_at.isoformat() if started_at else None,
            "completed_at": completed_at.isoformat() if completed_at else None,
            "duration_ms": duration_ms,
        }

    summary = intelligence.get("summary")
    summary = summary if isinstance(summary, dict) else {}

    anomaly_analysis = intelligence.get("anomaly_analysis")
    if not isinstance(anomaly_analysis, list):
        anomaly_analysis = []

    total_anomalous_rows = summary.get("total_anomalous_rows")
    if not isinstance(total_anomalous_rows, int):
        total_anomalous_rows = len(anomaly_analysis)

    raw_rc_analysis = intelligence.get("root_cause_analysis")
    raw_rc_findings = intelligence.get("root_cause_findings")
    explicit_rc_status = summary.get("root_cause_status")

    skip_reason: str | None = None
    findings: list[dict[str, Any]] = []

    if (
        isinstance(raw_rc_analysis, dict)
        and raw_rc_analysis.get("status") == "skipped"
    ) or explicit_rc_status == "skipped":
        rc_status = "skipped"
        if isinstance(raw_rc_analysis, dict):
            skip_reason = raw_rc_analysis.get("reason")
        skip_reason = skip_reason or "Root cause analysis was skipped for this schema."
    elif isinstance(raw_rc_findings, list):
        rc_status = "completed"
        findings = [
            _normalize_finding_entry(item)
            for item in raw_rc_findings
            if isinstance(item, dict)
        ]
    elif isinstance(raw_rc_analysis, list):
        # Legacy Sales format (pre-6.11): derive findings once from row investigations
        rc_status = "completed"
        findings = _normalize_legacy_row_investigations(raw_rc_analysis)
    elif explicit_rc_status == "completed":
        rc_status = "completed"
    else:
        rc_status = "unavailable"
        skip_reason = "Root cause analysis data is unavailable in persisted results."

    confirmed_rule_violations = summary.get("confirmed_rule_violations")
    if not isinstance(confirmed_rule_violations, int):
        if isinstance(raw_rc_analysis, list):
            confirmed_rule_violations = len(raw_rc_analysis)
        else:
            unique_rows = {
                row_num
                for finding in findings
                for row_num in finding.get("affected_row_numbers", [])
                if isinstance(row_num, int)
            }
            confirmed_rule_violations = len(unique_rows)

    severity_breakdown: dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    recommended_actions: list[str] = []
    seen_actions: set[str] = set()

    for finding in findings:
        sev = finding["severity"]
        severity_breakdown[sev] = severity_breakdown.get(sev, 0) + 1

        action = finding.get("recommended_action")
        if isinstance(action, str):
            cleaned_action = action.strip()
            if cleaned_action and cleaned_action not in seen_actions:
                seen_actions.add(cleaned_action)
                recommended_actions.append(cleaned_action)

    return {
        "run_id": run_id,
        "dataset": intelligence.get("dataset") or dataset,
        "schema": schema,
        "pipeline_status": pipeline_status,
        "root_cause_analysis_status": rc_status,
        "root_cause_skip_reason": skip_reason,
        "total_anomalous_rows": total_anomalous_rows,
        "confirmed_rule_violations": confirmed_rule_violations,
        "total_root_cause_findings": len(findings),
        "severity_breakdown": severity_breakdown,
        "root_cause_findings": findings,
        "anomaly_analysis": anomaly_analysis,
        "recommended_actions": recommended_actions,
        "started_at": started_at.isoformat() if started_at else None,
        "completed_at": completed_at.isoformat() if completed_at else None,
        "duration_ms": duration_ms,
    }


def get_run_intelligence(run_id: str) -> dict[str, Any] | None:
    """Retrieve persisted intelligence and root cause findings for a single DataOps run."""
    db = SessionLocal()

    try:
        record = (
            db.query(DataOpsRun)
            .filter(DataOpsRun.run_id == run_id)
            .first()
        )

        if not record:
            return None

        return _extract_run_intelligence(
            run_id=record.run_id,
            dataset=record.dataset,
            pipeline_status=record.status,
            result=record.result,
            started_at=record.started_at,
            completed_at=record.completed_at,
            duration_ms=record.duration_ms,
        )

    finally:
        db.close()


def _split_columns(affected_column: str) -> list[str]:
    """Split comma-separated column names without double-counting within a finding."""
    seen: set[str] = set()
    columns: list[str] = []
    for part in str(affected_column).split(","):
        cleaned = part.strip()
        if cleaned and cleaned != "unknown" and cleaned not in seen:
            seen.add(cleaned)
            columns.append(cleaned)
    return columns


def get_intelligence_summary(
    *,
    dataset: str | None = None,
    schema: str | None = None,
    severity: str | None = None,
    page: int = 1,
    page_size: int = 10,
    top_n: int = 10,
) -> dict[str, Any]:
    """Aggregate cross-run root cause intelligence from completed DataOps runs."""
    normalized_schema = schema.strip().lower() if schema and schema.strip() else None
    normalized_severity = (
        severity.strip().lower() if severity and severity.strip() else None
    )
    dataset_filter = dataset.strip() if dataset and dataset.strip() else None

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

        ordered = query.order_by(DataOpsRun.started_at.desc())
        records = (
            ordered.limit(MAX_INTELLIGENCE_RUN_SCAN).all()
            if hasattr(ordered, "limit")
            else ordered.all()
        )

    finally:
        db.close()

    status_counts = {"completed": 0, "skipped": 0, "unavailable": 0}
    severity_counts: dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    schema_counts: Counter[str] = Counter()
    rule_finding_counts: Counter[str] = Counter()
    rule_affected_records: defaultdict[str, int] = defaultdict(int)
    column_finding_counts: Counter[str] = Counter()
    column_affected_records: defaultdict[str, int] = defaultdict(int)
    action_counts: Counter[str] = Counter()
    all_recent_findings: list[dict[str, Any]] = []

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
        if normalized_schema and run_schema.lower() != normalized_schema:
            continue

        rc_status = extracted["root_cause_analysis_status"]
        status_counts[rc_status] = status_counts.get(rc_status, 0) + 1

        # Exclude runs without applicable root cause analysis
        if rc_status != "completed":
            continue

        for finding in extracted["root_cause_findings"]:
            finding_sev = finding["severity"]
            if normalized_severity and finding_sev != normalized_severity:
                continue

            affected_count = finding["affected_records"]
            rule_name = finding["rule_name"]

            severity_counts[finding_sev] = severity_counts.get(finding_sev, 0) + 1
            schema_counts[run_schema] += 1
            rule_finding_counts[rule_name] += 1
            rule_affected_records[rule_name] += affected_count

            for col in _split_columns(finding["affected_column"]):
                column_finding_counts[col] += 1
                column_affected_records[col] += affected_count

            action = finding.get("recommended_action")
            if isinstance(action, str) and action.strip():
                action_counts[action.strip()] += 1

            all_recent_findings.append({
                "run_id": extracted["run_id"],
                "dataset": extracted["dataset"],
                "schema": run_schema,
                "started_at": extracted["started_at"],
                "rule_name": rule_name,
                "severity": finding_sev,
                "affected_column": finding["affected_column"],
                "affected_records": affected_count,
                "affected_row_numbers": finding["affected_row_numbers"],
                "observed_value": finding["observed_value"],
                "issue_description": finding["issue_description"],
                "recommended_action": action,
            })

    most_frequent_rules = [
        {
            "rule_name": rule_name,
            "finding_count": count,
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

    most_common_actions = [
        {
            "recommended_action": action,
            "count": count,
        }
        for action, count in sorted(
            action_counts.items(),
            key=lambda item: (-item[1], item[0]),
        )[:top_n]
    ]

    total_recent = len(all_recent_findings)
    total_pages = (total_recent + page_size - 1) // page_size if total_recent else 0
    start = (page - 1) * page_size
    paged_recent = all_recent_findings[start : start + page_size]

    return {
        "filters": {
            "dataset": dataset_filter,
            "schema": normalized_schema,
            "severity": normalized_severity,
        },
        "total_completed_runs": sum(status_counts.values()),
        "total_analyzed_runs": status_counts["completed"],
        "analysis_status_breakdown": status_counts,
        "total_root_cause_findings": total_recent,
        "findings_by_severity": severity_counts,
        "findings_by_schema": dict(
            sorted(schema_counts.items(), key=lambda item: (-item[1], item[0]))
        ),
        "most_frequent_root_cause_rules": most_frequent_rules,
        "most_affected_columns": most_affected_columns,
        "most_common_recommended_actions": most_common_actions,
        "recent_findings": {
            "total": total_recent,
            "page": page,
            "page_size": page_size,
            "total_pages": total_pages,
            "items": paged_recent,
        },
    }
