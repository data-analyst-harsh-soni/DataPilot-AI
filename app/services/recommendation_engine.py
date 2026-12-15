from __future__ import annotations

from collections import Counter
from typing import Any

from sqlalchemy.orm import sessionmaker

from app.database import engine
from app.models import DataOpsRun
from app.services.intelligence_reporting import (
    VALID_SEVERITIES,
    _extract_run_intelligence,
)


SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)

VALID_REMEDIATION_TYPES = {
    "manual_review",
    "standardization",
    "duplicate_review",
    "missing_value_review",
    "business_rule_review",
}

VALID_RISK_LEVELS = {"high", "medium", "low"}

# Canonical mapping from DataQuality `issues` keys -> recommendation rule keys.
# Schema-specific overrides are resolved via _resolve_quality_rule_name().
_QUALITY_ISSUE_ALIAS_BASE = {
    "duplicate_employee_ids": "duplicate_employee_id",
    "missing_employee_id": "missing_employee_id",
    "missing_employee_name": "missing_employee_name",
    "missing_joining_date": "invalid_joining_date",
    "invalid_joining_dates": "invalid_joining_date",
    "invalid_salary": "invalid_annual_salary",
    "missing_order_id": "missing_order_id",
    "missing_product_name": "missing_product_name",
    "invalid_quantity": "invalid_quantity",
    "invalid_unit_price": "negative_unit_price",
    "invalid_gross_sales_inr": "negative_gross_sales",
    "invalid_net_sales_inr": "negative_net_sales",
    "invalid_discount": "invalid_discount",
    "invalid_revenue": "negative_revenue",
    "missing_customer_ids": "missing_customer_ids",
    "invalid_dates": "invalid_dates",
    "duplicate_rows": "duplicate_rows",
    "rows_with_missing_values": "missing_values",
    "missing_required_columns": "missing_required_columns",
}


def _resolve_quality_rule_name(issue_key: str, schema: str) -> str:
    if issue_key == "duplicate_orders":
        if schema in {"retail_sales_basic", "retail_sales_complete"}:
            return "duplicate_order_id"
        return "duplicate_orders"
    return _QUALITY_ISSUE_ALIAS_BASE.get(issue_key, issue_key)


_RECOMMENDATION_CATALOG: dict[str, dict[str, Any]] = {
    # Retail Sales
    "duplicate_order_id": {
        "default_column": "order_id",
        "default_severity": "high",
        "default_description": "Duplicate non-empty order_id values detected across multiple rows.",
        "recommended_action": "Verify whether duplicate order_id rows represent repeated ingestion or split line items.",
        "suggested_resolution": (
            "Review business keys (order_id, order_date, product_name, customer) in the upstream "
            "order system to distinguish split line items from repeated ingestion before deduplication."
        ),
        "remediation_type": "duplicate_review",
        "risk_level": "high",
        "requires_human_approval": True,
    },
    "missing_order_id": {
        "default_column": "order_id",
        "default_severity": "high",
        "default_description": "Missing or empty order_id values detected.",
        "recommended_action": "Populate missing order_id values from the upstream POS or order source.",
        "suggested_resolution": (
            "Check the upstream POS/e-commerce order source to recover authoritative order_id values "
            "or quarantine unidentifiable rows; do not auto-generate order identifiers."
        ),
        "remediation_type": "missing_value_review",
        "risk_level": "high",
        "requires_human_approval": True,
    },
    "missing_product_name": {
        "default_column": "product_name",
        "default_severity": "high",
        "default_description": "Missing or empty product_name values detected.",
        "recommended_action": "Enrich missing product_name values from the product catalog.",
        "suggested_resolution": (
            "Check the upstream product catalog and order-entry system for unmapped SKUs; "
            "backfill product_name from the source catalog without guessing missing names."
        ),
        "remediation_type": "missing_value_review",
        "risk_level": "medium",
        "requires_human_approval": True,
    },
    "invalid_quantity": {
        "default_column": "quantity",
        "default_severity": "high",
        "default_description": "Non-positive, missing, or non-numeric quantity values detected.",
        "recommended_action": "Inspect order line items with quantity <= 0 or non-numeric values.",
        "suggested_resolution": (
            "Review affected order lines in the source OMS/ERP to separate returns or cancellations "
            "from standard sales and verify valid positive quantities."
        ),
        "remediation_type": "business_rule_review",
        "risk_level": "high",
        "requires_human_approval": True,
    },
    "negative_unit_price": {
        "default_column": "unit_price_inr",
        "default_severity": "high",
        "default_description": "Negative unit_price_inr values detected.",
        "recommended_action": "Audit SKU pricing tables and upstream ingestion transforms.",
        "suggested_resolution": (
            "Inspect pricing master records and upstream ETL transformations to determine why "
            "unit_price_inr is negative and correct invalid pricing entries at the source."
        ),
        "remediation_type": "business_rule_review",
        "risk_level": "high",
        "requires_human_approval": True,
    },
    "negative_gross_sales": {
        "default_column": "gross_sales_inr",
        "default_severity": "high",
        "default_description": "Negative gross_sales_inr values detected.",
        "recommended_action": "Review gross_sales_inr calculations and credit memo entries.",
        "suggested_resolution": (
            "Reconcile gross_sales_inr against quantity * unit_price_inr and credit/refund logs "
            "in the billing system before modifying source figures."
        ),
        "remediation_type": "business_rule_review",
        "risk_level": "high",
        "requires_human_approval": True,
    },
    "negative_net_sales": {
        "default_column": "net_sales_inr",
        "default_severity": "high",
        "default_description": "Negative net_sales_inr values detected.",
        "recommended_action": "Inspect net_sales_inr for over-applied discounts or reversals.",
        "suggested_resolution": (
            "Reconcile net_sales_inr against gross_sales_inr, discount deductions, and refund "
            "adjustments in the source billing ledger."
        ),
        "remediation_type": "business_rule_review",
        "risk_level": "high",
        "requires_human_approval": True,
    },
    "invalid_discount": {
        "default_column": "discount_pct",
        "default_severity": "high",
        "default_description": "Discount values outside the accepted 0 to 1 range detected.",
        "recommended_action": "Standardize discount_pct to decimal proportions between 0 and 1.",
        "suggested_resolution": (
            "Verify whether discount_pct is stored as a percentage (0-100) instead of a decimal "
            "(0-1) or contains erroneous negative discounts, then standardize in the upstream feed."
        ),
        "remediation_type": "standardization",
        "risk_level": "medium",
        "requires_human_approval": True,
    },
    "net_sales_exceeds_gross_sales": {
        "default_column": "net_sales_inr, gross_sales_inr",
        "default_severity": "high",
        "default_description": "Net sales exceeds gross sales where both values are present.",
        "recommended_action": "Reconcile net_sales_inr against gross_sales_inr and discount/tax logic.",
        "suggested_resolution": (
            "Audit billing/ERP calculation rules for taxes, surcharges, and discounts on rows "
            "where net_sales_inr is greater than gross_sales_inr."
        ),
        "remediation_type": "business_rule_review",
        "risk_level": "high",
        "requires_human_approval": True,
    },
    # Employee
    "duplicate_employee_id": {
        "default_column": "employee_id",
        "default_severity": "high",
        "default_description": "Duplicate non-empty employee_id values detected across rows.",
        "recommended_action": "Resolve duplicate employee_id assignments in HRIS records.",
        "suggested_resolution": (
            "Review HRIS primary employee keys and employment change logs before merging or "
            "removing duplicate employee records."
        ),
        "remediation_type": "duplicate_review",
        "risk_level": "high",
        "requires_human_approval": True,
    },
    "missing_employee_id": {
        "default_column": "employee_id",
        "default_severity": "high",
        "default_description": "Missing or empty employee_id values detected.",
        "recommended_action": "Backfill missing employee_id values from the HR master directory.",
        "suggested_resolution": (
            "Check the HR master directory and onboarding system to locate authoritative "
            "employee_id values; do not fabricate missing identifiers."
        ),
        "remediation_type": "missing_value_review",
        "risk_level": "high",
        "requires_human_approval": True,
    },
    "missing_employee_name": {
        "default_column": "employee_name",
        "default_severity": "high",
        "default_description": "Missing or empty employee_name values detected.",
        "recommended_action": "Populate missing employee_name values from onboarding records.",
        "suggested_resolution": (
            "Check employee onboarding documents and HRIS profiles to restore missing "
            "employee_name values in the source dataset."
        ),
        "remediation_type": "missing_value_review",
        "risk_level": "medium",
        "requires_human_approval": True,
    },
    "invalid_joining_date": {
        "default_column": "joining_date",
        "default_severity": "high",
        "default_description": "Missing or unparseable joining_date values detected.",
        "recommended_action": "Correct invalid or missing joining_date entries to valid ISO dates.",
        "suggested_resolution": (
            "Verify employment start dates against signed HR contracts and standardize "
            "joining_date values to ISO format (YYYY-MM-DD) in the source HRIS export."
        ),
        "remediation_type": "standardization",
        "risk_level": "medium",
        "requires_human_approval": True,
    },
    "invalid_annual_salary": {
        "default_column": "annual_salary_inr",
        "default_severity": "high",
        "default_description": "Missing, non-numeric, or negative annual_salary_inr values detected.",
        "recommended_action": "Verify annual_salary_inr in payroll master records.",
        "suggested_resolution": (
            "Check payroll source records and compensation feeds to confirm valid non-negative "
            "annual_salary_inr figures; do not estimate or auto-fill compensation data."
        ),
        "remediation_type": "business_rule_review",
        "risk_level": "high",
        "requires_human_approval": True,
    },
    "future_joining_date": {
        "default_column": "joining_date",
        "default_severity": "medium",
        "default_description": "Joining date is strictly in the future.",
        "recommended_action": "Confirm pre-boarding status or correct joining_date typo.",
        "suggested_resolution": (
            "Verify with HR whether the employee is an approved future pre-boarding hire or "
            "whether joining_date contains a data-entry year/month error."
        ),
        "remediation_type": "manual_review",
        "risk_level": "low",
        "requires_human_approval": True,
    },
    # Sales (Standard)
    "negative_revenue": {
        "default_column": "revenue",
        "default_severity": "high",
        "default_description": "Negative revenue values detected where revenue < 0.",
        "recommended_action": "Verify billing, refund, or credit memo entries in the source system.",
        "suggested_resolution": (
            "Reconcile negative revenue records against refund, chargeback, and credit memo "
            "transactions in the billing system before modifying source revenue figures."
        ),
        "remediation_type": "business_rule_review",
        "risk_level": "high",
        "requires_human_approval": True,
    },
    "duplicate_orders": {
        "default_column": "order_id",
        "default_severity": "high",
        "default_description": "Duplicate order_id entries detected in Sales data.",
        "recommended_action": "Review order_id business keys before deduplicating records.",
        "suggested_resolution": (
            "Inspect duplicate order_id rows in the sales source feed to confirm whether they "
            "represent multi-item orders or duplicate ingestion before removing rows."
        ),
        "remediation_type": "duplicate_review",
        "risk_level": "high",
        "requires_human_approval": True,
    },
    "missing_customer_ids": {
        "default_column": "customer_id",
        "default_severity": "medium",
        "default_description": "Missing or empty customer_id values detected.",
        "recommended_action": "Check source CRM/order records for missing customer identifiers.",
        "suggested_resolution": (
            "Verify missing customer_id values against the source CRM/order system or guest "
            "checkout logs; do not infer or fabricate customer identifiers."
        ),
        "remediation_type": "missing_value_review",
        "risk_level": "medium",
        "requires_human_approval": True,
    },
    "invalid_dates": {
        "default_column": "order_date",
        "default_severity": "medium",
        "default_description": "Missing or unparseable order_date values detected.",
        "recommended_action": "Standardize order_date values in the source export.",
        "suggested_resolution": (
            "Inspect malformed or missing order_date entries in the source order feed and "
            "standardize date formats to ISO-8601 (YYYY-MM-DD)."
        ),
        "remediation_type": "standardization",
        "risk_level": "medium",
        "requires_human_approval": True,
    },
    # Generic / Partial schemas
    "duplicate_rows": {
        "default_column": "all_columns",
        "default_severity": "medium",
        "default_description": "Exact duplicate rows detected across all columns.",
        "recommended_action": "Review duplicate rows with the dataset owner before deduplication.",
        "suggested_resolution": (
            "Confirm with the upstream data producer whether exact duplicate rows represent "
            "valid repeated events or ingestion retries before deleting any records."
        ),
        "remediation_type": "duplicate_review",
        "risk_level": "medium",
        "requires_human_approval": True,
    },
    "missing_values": {
        "default_column": "multiple_columns",
        "default_severity": "medium",
        "default_description": "Rows containing null or missing values detected.",
        "recommended_action": "Inspect source columns with missing values for backfill or optionality.",
        "suggested_resolution": (
            "Check the source extraction query or upstream system for missing fields; confirm "
            "which columns are optional and backfill required fields from authoritative sources."
        ),
        "remediation_type": "missing_value_review",
        "risk_level": "medium",
        "requires_human_approval": True,
    },
    "missing_required_columns": {
        "default_column": "schema_columns",
        "default_severity": "high",
        "default_description": "Dataset is missing required columns for the matched schema profile.",
        "recommended_action": "Verify column mappings and upstream export schema.",
        "suggested_resolution": (
            "Review column naming aliases and upstream export definitions with the data owner "
            "to include all required schema columns."
        ),
        "remediation_type": "manual_review",
        "risk_level": "high",
        "requires_human_approval": True,
    },
}


def _build_recommendation(
    *,
    run_id: str,
    dataset: str,
    schema: str,
    rule_name: str,
    affected_records: int,
    issue_description: str | None = None,
    severity: str | None = None,
    affected_column: str | None = None,
    recommended_action: str | None = None,
) -> dict[str, Any]:
    spec = _RECOMMENDATION_CATALOG.get(rule_name)

    if spec is None:
        return {
            "recommendation_id": f"rec-{run_id}-{rule_name}",
            "rule_name": rule_name,
            "dataset": dataset,
            "schema": schema,
            "issue_description": issue_description or f"Data quality issue detected: {rule_name}.",
            "severity": (severity or "medium").lower(),
            "affected_records": int(affected_records),
            "affected_column": affected_column or "unknown",
            "recommended_action": (
                recommended_action
                or f"Review records flagged for {rule_name} in the source system."
            ),
            "suggested_resolution": (
                f"Inspect source records associated with {rule_name} and validate expected "
                "business or schema constraints with the data owner."
            ),
            "remediation_type": "manual_review",
            "risk_level": "medium",
            "requires_human_approval": True,
        }

    return {
        "recommendation_id": f"rec-{run_id}-{rule_name}",
        "rule_name": rule_name,
        "dataset": dataset,
        "schema": schema,
        "issue_description": issue_description or spec["default_description"],
        "severity": (severity or spec["default_severity"]).lower(),
        "affected_records": int(affected_records),
        "affected_column": affected_column or spec["default_column"],
        "recommended_action": recommended_action or spec["recommended_action"],
        "suggested_resolution": spec["suggested_resolution"],
        "remediation_type": spec["remediation_type"],
        "risk_level": spec["risk_level"],
        "requires_human_approval": spec["requires_human_approval"],
    }


def _generate_recommendations_for_run(
    *,
    run_id: str,
    dataset: str,
    pipeline_status: str,
    result: Any,
    started_at: Any,
    completed_at: Any,
) -> dict[str, Any]:
    """Derive deduplicated, read-only recommendations from persisted DataOpsRun JSONB."""
    extracted = _extract_run_intelligence(
        run_id=run_id,
        dataset=dataset,
        pipeline_status=pipeline_status,
        result=result,
        started_at=started_at,
        completed_at=completed_at,
        duration_ms=None,
    )

    resolved_dataset = extracted["dataset"]
    resolved_schema = extracted["schema"]
    rc_status = extracted["root_cause_analysis_status"]
    rc_skip_reason = extracted["root_cause_skip_reason"]

    recommendations: list[dict[str, Any]] = []
    seen_rules: set[str] = set()

    # 1. Prioritize explainable root cause findings (already normalized across current & legacy JSONB)
    for finding in extracted["root_cause_findings"]:
        rule_name = finding["rule_name"]
        if rule_name in seen_rules:
            continue
        seen_rules.add(rule_name)

        recommendations.append(
            _build_recommendation(
                run_id=run_id,
                dataset=resolved_dataset,
                schema=resolved_schema,
                rule_name=rule_name,
                affected_records=int(finding.get("affected_records") or 0),
                issue_description=finding.get("issue_description") or None,
                severity=finding.get("severity"),
                affected_column=finding.get("affected_column") or None,
                recommended_action=finding.get("recommended_action"),
            )
        )

    # 2. Convert non-zero persisted QualityRun/validation issues not already covered by root cause
    if isinstance(result, dict):
        quality_report = (result.get("quality") or {}).get("report")
        if isinstance(quality_report, dict):
            issues = quality_report.get("issues")
            if isinstance(issues, dict):
                for raw_issue, count in issues.items():
                    if not isinstance(count, (int, float)) or isinstance(count, bool) or count <= 0:
                        continue

                    canonical_rule = _resolve_quality_rule_name(
                        str(raw_issue),
                        resolved_schema,
                    )
                    if canonical_rule in seen_rules:
                        continue
                    seen_rules.add(canonical_rule)

                    recommendations.append(
                        _build_recommendation(
                            run_id=run_id,
                            dataset=resolved_dataset,
                            schema=resolved_schema,
                            rule_name=canonical_rule,
                            affected_records=int(count),
                        )
                    )

    by_severity: dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    by_remediation_type: Counter[str] = Counter()
    by_risk_level: dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    approval_count = 0

    for rec in recommendations:
        sev = rec["severity"]
        by_severity[sev] = by_severity.get(sev, 0) + 1
        by_remediation_type[rec["remediation_type"]] += 1
        risk = rec["risk_level"]
        by_risk_level[risk] = by_risk_level.get(risk, 0) + 1
        if rec["requires_human_approval"]:
            approval_count += 1

    return {
        "run_id": run_id,
        "dataset": resolved_dataset,
        "schema": resolved_schema,
        "pipeline_status": pipeline_status,
        "root_cause_analysis_status": rc_status,
        "root_cause_skip_reason": rc_skip_reason,
        "total_recommendations": len(recommendations),
        "summary": {
            "by_severity": by_severity,
            "by_remediation_type": dict(by_remediation_type),
            "by_risk_level": by_risk_level,
            "requires_human_approval_count": approval_count,
        },
        "recommendations": recommendations,
        "started_at": extracted["started_at"],
        "completed_at": extracted["completed_at"],
    }


def get_run_recommendations(run_id: str) -> dict[str, Any] | None:
    """Retrieve persisted DataOpsRun JSONB and generate read-only recommendations."""
    db = SessionLocal()
    try:
        record = (
            db.query(DataOpsRun)
            .filter(DataOpsRun.run_id == run_id)
            .first()
        )
        if not record:
            return None

        return _generate_recommendations_for_run(
            run_id=record.run_id,
            dataset=record.dataset,
            pipeline_status=record.status,
            result=record.result,
            started_at=record.started_at,
            completed_at=record.completed_at,
        )
    finally:
        db.close()


def get_recommendations_summary(
    *,
    dataset: str | None = None,
    schema: str | None = None,
    severity: str | None = None,
    remediation_type: str | None = None,
    risk_level: str | None = None,
    page: int = 1,
    page_size: int = 10,
) -> dict[str, Any]:
    """Aggregate read-only recommendations across completed DataOps runs."""
    dataset_filter = dataset.strip() if dataset and dataset.strip() else None
    norm_schema = schema.strip().lower() if schema and schema.strip() else None
    norm_severity = severity.strip().lower() if severity and severity.strip() else None
    norm_rem_type = (
        remediation_type.strip().lower()
        if remediation_type and remediation_type.strip()
        else None
    )
    norm_risk = risk_level.strip().lower() if risk_level and risk_level.strip() else None

    db = SessionLocal()
    try:
        query = db.query(
            DataOpsRun.run_id,
            DataOpsRun.dataset,
            DataOpsRun.status,
            DataOpsRun.result,
            DataOpsRun.started_at,
            DataOpsRun.completed_at,
        ).filter(DataOpsRun.status == "completed")

        if dataset_filter:
            query = query.filter(DataOpsRun.dataset.ilike(f"%{dataset_filter}%"))

        ordered = query.order_by(DataOpsRun.started_at.desc())
        records = ordered.limit(1000).all() if hasattr(ordered, "limit") else ordered.all()
    finally:
        db.close()

    status_counts = {"completed": 0, "skipped": 0, "unavailable": 0}
    by_severity: dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    by_dataset: Counter[str] = Counter()
    by_schema: Counter[str] = Counter()
    by_remediation_type: Counter[str] = Counter()
    by_risk_level: dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    approval_count = 0
    runs_with_recommendations = 0
    matched_recommendations: list[dict[str, Any]] = []

    for row in records:
        run_recs = _generate_recommendations_for_run(
            run_id=row.run_id,
            dataset=row.dataset,
            pipeline_status=row.status,
            result=row.result,
            started_at=row.started_at,
            completed_at=row.completed_at,
        )

        if norm_schema and run_recs["schema"].lower() != norm_schema:
            continue

        rc_status = run_recs["root_cause_analysis_status"]
        status_counts[rc_status] = status_counts.get(rc_status, 0) + 1

        run_matched = False
        for rec in run_recs["recommendations"]:
            if norm_severity and rec["severity"] != norm_severity:
                continue
            if norm_rem_type and rec["remediation_type"] != norm_rem_type:
                continue
            if norm_risk and rec["risk_level"] != norm_risk:
                continue

            run_matched = True
            sev = rec["severity"]
            by_severity[sev] = by_severity.get(sev, 0) + 1
            by_dataset[rec["dataset"]] += 1
            by_schema[rec["schema"]] += 1
            by_remediation_type[rec["remediation_type"]] += 1
            risk = rec["risk_level"]
            by_risk_level[risk] = by_risk_level.get(risk, 0) + 1
            if rec["requires_human_approval"]:
                approval_count += 1

            matched_recommendations.append({
                "run_id": run_recs["run_id"],
                "started_at": run_recs["started_at"],
                **rec,
            })

        if run_matched:
            runs_with_recommendations += 1

    total = len(matched_recommendations)
    total_pages = (total + page_size - 1) // page_size if total else 0
    start = (page - 1) * page_size
    paged_items = matched_recommendations[start : start + page_size]

    return {
        "filters": {
            "dataset": dataset_filter,
            "schema": norm_schema,
            "severity": norm_severity,
            "remediation_type": norm_rem_type,
            "risk_level": norm_risk,
        },
        "total_completed_runs": sum(status_counts.values()),
        "runs_with_recommendations": runs_with_recommendations,
        "analysis_status_breakdown": status_counts,
        "total_recommendations": total,
        "requires_human_approval_count": approval_count,
        "by_severity": by_severity,
        "by_dataset": dict(
            sorted(by_dataset.items(), key=lambda item: (-item[1], item[0]))
        ),
        "by_schema": dict(
            sorted(by_schema.items(), key=lambda item: (-item[1], item[0]))
        ),
        "by_remediation_type": dict(
            sorted(by_remediation_type.items(), key=lambda item: (-item[1], item[0]))
        ),
        "by_risk_level": by_risk_level,
        "recommendations": {
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": total_pages,
            "items": paged_items,
        },
    }
