from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from typing import Any

from app.services.approval_workflow import get_approval_details
from app.services.intelligence_reporting import _split_columns


SUPPORTED_SCHEMA_PROFILES = {
    "sales",
    "retail_sales_basic",
    "retail_sales_complete",
    "employee",
    "generic",
}


class RemediationPlanNotFoundError(Exception):
    """Raised when the requested approval record does not exist."""


class RemediationPlanEligibilityError(Exception):
    """Raised when an approval record is not in 'approved' status."""


class RemediationPlanMissingRecommendationError(Exception):
    """Raised when the linked recommendation cannot be resolved."""


# Declarative, non-executable planning templates keyed by canonical rule_name.
# Zero SQL/Python execution; actions describe manual/steward governance steps only.
_RULE_PLAN_TEMPLATES: dict[str, list[dict[str, Any]]] = {
    "duplicate_order_id": [
        {
            "action_type": "review_business_keys",
            "description": (
                "Compare duplicate order_id records against upstream POS/order keys "
                "(order_date, product_name, customer) to distinguish multi-line orders from duplicate ingestion."
            ),
            "parameters": {"key_column": "order_id", "deduplication_scope": "steward_verified"},
        },
        {
            "action_type": "stage_duplicate_resolution_signoff",
            "description": (
                "Document confirmed duplicate order_id rows for upstream source correction "
                "prior to any future execution phase."
            ),
            "parameters": {"preserve_first_record_check": True},
        },
    ],
    "duplicate_orders": [
        {
            "action_type": "review_business_keys",
            "description": (
                "Inspect duplicate order_id rows in the sales feed to confirm whether rows "
                "represent split transactions or duplicate ingestion."
            ),
            "parameters": {"key_column": "order_id"},
        },
    ],
    "missing_order_id": [
        {
            "action_type": "trace_upstream_identifier",
            "description": (
                "Trace records with missing order_id back to the upstream order capture system; "
                "do not fabricate synthetic identifiers."
            ),
            "parameters": {"allow_synthetic_generation": False},
        },
    ],
    "missing_product_name": [
        {
            "action_type": "verify_catalog_reference",
            "description": (
                "Cross-reference affected transactions with the authoritative product master "
                "catalog to recover missing product_name labels."
            ),
            "parameters": {"allow_auto_imputation": False},
        },
    ],
    "invalid_quantity": [
        {
            "action_type": "validate_business_rule_boundary",
            "description": (
                "Inspect line items with quantity <= 0 or non-numeric values in the source OMS "
                "to separate returns/cancellations from invalid quantities."
            ),
            "parameters": {"expected_condition": "quantity > 0"},
        },
    ],
    "negative_unit_price": [
        {
            "action_type": "audit_pricing_master",
            "description": (
                "Verify SKU pricing master tables and upstream ETL mappings for rows with "
                "negative unit_price_inr."
            ),
            "parameters": {"expected_condition": "unit_price_inr >= 0"},
        },
    ],
    "negative_gross_sales": [
        {
            "action_type": "reconcile_financial_totals",
            "description": (
                "Reconcile gross_sales_inr against quantity * unit_price_inr and credit memo "
                "logs in the source billing system."
            ),
            "parameters": {"expected_condition": "gross_sales_inr >= 0"},
        },
    ],
    "negative_net_sales": [
        {
            "action_type": "reconcile_financial_totals",
            "description": (
                "Inspect net_sales_inr deductions, discounts, and refund adjustments in the "
                "source billing ledger."
            ),
            "parameters": {"expected_condition": "net_sales_inr >= 0"},
        },
    ],
    "invalid_discount": [
        {
            "action_type": "verify_scale_convention",
            "description": (
                "Verify with the data producer whether discount_pct values outside [0, 1] "
                "represent percentage points (0-100) or data corruption before standardizing."
            ),
            "parameters": {"accepted_range": [0.0, 1.0]},
        },
    ],
    "net_sales_exceeds_gross_sales": [
        {
            "action_type": "reconcile_cross_column_rule",
            "description": (
                "Audit tax, surcharge, and discount calculations on records where "
                "net_sales_inr exceeds gross_sales_inr."
            ),
            "parameters": {"expected_relation": "net_sales_inr <= gross_sales_inr"},
        },
    ],
    "duplicate_employee_id": [
        {
            "action_type": "review_business_keys",
            "description": (
                "Review HRIS master employee identifiers and employment history before "
                "planning any merge or removal."
            ),
            "parameters": {"key_column": "employee_id"},
        },
    ],
    "missing_employee_id": [
        {
            "action_type": "trace_upstream_identifier",
            "description": (
                "Check the HR master directory to recover authoritative employee_id values; "
                "do not auto-generate IDs."
            ),
            "parameters": {"allow_synthetic_generation": False},
        },
    ],
    "missing_employee_name": [
        {
            "action_type": "verify_hris_profile",
            "description": (
                "Check onboarding documentation and HRIS profiles to restore missing "
                "employee_name values in the source dataset."
            ),
            "parameters": {"allow_auto_imputation": False},
        },
    ],
    "invalid_joining_date": [
        {
            "action_type": "verify_date_format_standardization",
            "description": (
                "Confirm employee start dates in HR contracts and plan ISO-8601 (YYYY-MM-DD) "
                "standardization in the source HRIS export."
            ),
            "parameters": {"target_format": "YYYY-MM-DD"},
        },
    ],
    "invalid_annual_salary": [
        {
            "action_type": "audit_payroll_source",
            "description": (
                "Verify annual_salary_inr values against payroll source records to resolve "
                "missing, non-numeric, or negative entries."
            ),
            "parameters": {"expected_condition": "annual_salary_inr >= 0"},
        },
    ],
    "future_joining_date": [
        {
            "action_type": "confirm_preboarding_status",
            "description": (
                "Confirm with HR whether affected employees are approved pre-boarding hires "
                "or have a date-entry year/month error."
            ),
            "parameters": {"review_type": "hr_confirmation"},
        },
    ],
    "negative_revenue": [
        {
            "action_type": "reconcile_refund_credit_memos",
            "description": (
                "Reconcile negative revenue records against refund, chargeback, and credit "
                "memo entries in the billing system."
            ),
            "parameters": {"expected_condition": "revenue >= 0"},
        },
    ],
    "missing_customer_ids": [
        {
            "action_type": "verify_crm_identifier",
            "description": (
                "Check source CRM/order records to confirm whether missing customer_id "
                "entries belong to guest checkouts or require upstream backfill."
            ),
            "parameters": {"allow_auto_imputation": False},
        },
    ],
    "invalid_dates": [
        {
            "action_type": "verify_date_format_standardization",
            "description": (
                "Inspect malformed or missing order_date entries in the sales feed and "
                "standardize date export formatting to ISO-8601."
            ),
            "parameters": {"target_format": "YYYY-MM-DD"},
        },
    ],
    "duplicate_rows": [
        {
            "action_type": "review_exact_duplicate_rows",
            "description": (
                "Confirm with the dataset owner whether identical rows represent valid "
                "repeated observations or ingestion retries."
            ),
            "parameters": {"scope": "all_columns"},
        },
    ],
    "missing_values": [
        {
            "action_type": "assess_column_optionality",
            "description": (
                "Review columns containing null or blank values with the data owner to "
                "separate optional fields from required backfills."
            ),
            "parameters": {"allow_auto_imputation": False},
        },
    ],
    "missing_required_columns": [
        {
            "action_type": "verify_schema_contract",
            "description": (
                "Align upstream export column names and schema definitions with the "
                "expected dataset profile."
            ),
            "parameters": {"schema_alignment_required": True},
        },
    ],
}


def _deterministic_plan_id(
    *,
    approval_id: str,
    recommendation_id: str,
    rule_name: str,
    schema: str,
) -> str:
    seed = f"{approval_id}|{recommendation_id}|{rule_name}|{schema}"
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:24]
    return f"plan-{digest}"


def _deterministic_action_id(plan_id: str, step_order: int, action_type: str) -> str:
    seed = f"{plan_id}|{step_order}|{action_type}"
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]
    return f"act-{step_order}-{digest}"


def _normalize_affected_columns(
    recommendation: dict[str, Any],
    warnings: list[str],
) -> list[str]:
    raw_col = recommendation.get("affected_column")
    if isinstance(raw_col, list):
        cols = [str(c).strip() for c in raw_col if str(c).strip() and str(c).strip() != "unknown"]
    elif isinstance(raw_col, str) and raw_col.strip():
        cols = _split_columns(raw_col)
    else:
        cols = []

    if not cols:
        warnings.append(
            "Affected column metadata is missing or unspecified; manual column scoping "
            "is required before any future remediation."
        )
    return cols


def build_remediation_plan(
    *,
    approval_record: dict[str, Any],
    recommendation: dict[str, Any] | None,
    requested_by: str | None = None,
) -> dict[str, Any]:
    """Build a deterministic, non-executable remediation plan for an approved recommendation."""
    if not approval_record:
        raise RemediationPlanNotFoundError("Approval record not found.")

    approval_status = str(approval_record.get("approval_status") or "").strip().lower()
    if approval_status != "approved":
        raise RemediationPlanEligibilityError(
            f"Remediation plan cannot be generated: approval status is "
            f"'{approval_status or 'unknown'}' (must be 'approved')."
        )

    if not recommendation or not isinstance(recommendation, dict):
        raise RemediationPlanMissingRecommendationError(
            "Corresponding recommendation could not be resolved for this approval record."
        )

    approval_id = str(approval_record["approval_id"])
    recommendation_id = str(
        recommendation.get("recommendation_id") or approval_record.get("recommendation_id")
    )
    dataset = str(recommendation.get("dataset") or approval_record.get("dataset") or "unknown")
    schema = str(
        recommendation.get("schema") or approval_record.get("schema") or "unknown"
    ).strip()
    rule_name = str(
        recommendation.get("rule_name") or approval_record.get("rule_name") or "unknown_rule"
    ).strip()

    warnings: list[str] = []

    if schema.startswith("partial_"):
        warnings.append(
            f"Dataset matched partial schema profile '{schema}'; confirm required column "
            "mappings before acting on this plan."
        )
    elif schema == "generic":
        warnings.append(
            "Dataset uses the generic schema profile without domain-specific business rules; "
            "proposed actions are limited to structural quality review."
        )
    elif schema not in SUPPORTED_SCHEMA_PROFILES:
        warnings.append(
            f"Schema profile '{schema}' is missing or unrecognized in historical metadata; "
            "verify target schema manually."
        )

    affected_columns = _normalize_affected_columns(recommendation, warnings)

    raw_affected_records = recommendation.get("affected_records")
    if isinstance(raw_affected_records, int) and not isinstance(raw_affected_records, bool):
        affected_records = max(0, raw_affected_records)
        if affected_records == 0:
            warnings.append(
                "Affected record count is 0; confirm whether the underlying issue still exists."
            )
    else:
        affected_records = 0
        warnings.append(
            "Affected record count metadata is missing; verify scope from persisted run details."
        )

    remediation_type = str(
        recommendation.get("remediation_type") or "manual_review"
    ).strip().lower()
    risk_level = str(recommendation.get("risk_level") or "medium").strip().lower()
    severity = str(recommendation.get("severity") or "medium").strip().lower()

    if not recommendation.get("suggested_resolution"):
        warnings.append(
            "Suggested resolution text was missing from historical recommendation metadata."
        )

    description = str(
        recommendation.get("suggested_resolution")
        or recommendation.get("recommended_action")
        or recommendation.get("issue_description")
        or f"Manual review plan for rule '{rule_name}'."
    )

    plan_id = _deterministic_plan_id(
        approval_id=approval_id,
        recommendation_id=recommendation_id,
        rule_name=rule_name,
        schema=schema,
    )

    template_actions = _RULE_PLAN_TEMPLATES.get(rule_name)
    if template_actions is None:
        warnings.append(
            f"Rule '{rule_name}' has no specialized remediation template; fallback manual "
            "review plan generated."
        )
        template_actions = [
            {
                "action_type": "manual_steward_investigation",
                "description": (
                    recommendation.get("recommended_action")
                    or f"Inspect persisted findings for rule '{rule_name}' with the data owner."
                ),
                "parameters": {"rule_name": rule_name},
            }
        ]

    # Deduplicate proposed actions deterministically
    proposed_actions: list[dict[str, Any]] = []
    seen_action_keys: set[tuple[str, tuple[str, ...], str]] = set()
    target_cols_tuple = tuple(affected_columns)

    for step in template_actions:
        action_type = str(step["action_type"])
        action_desc = str(step["description"])
        dedup_key = (action_type, target_cols_tuple, action_desc)
        if dedup_key in seen_action_keys:
            continue
        seen_action_keys.add(dedup_key)

        step_order = len(proposed_actions) + 1
        proposed_actions.append({
            "action_id": _deterministic_action_id(plan_id, step_order, action_type),
            "step_order": step_order,
            "action_type": action_type,
            "target_columns": list(affected_columns),
            "description": action_desc,
            "parameters": dict(step.get("parameters") or {}),
            "execution_mode": "manual_plan_only",
        })

    created_at = (
        approval_record.get("reviewed_at")
        or approval_record.get("created_at")
        or datetime.now(timezone.utc).isoformat()
    )

    return {
        "plan_id": plan_id,
        "recommendation_id": recommendation_id,
        "approval_id": approval_id,
        "run_id": approval_record.get("run_id"),
        "dataset": dataset,
        "schema": schema,
        "rule_name": rule_name,
        "plan_status": "proposed_not_executed",
        "remediation_type": remediation_type,
        "description": description,
        "affected_records": affected_records,
        "affected_columns": affected_columns,
        "proposed_actions": proposed_actions,
        "risk_level": risk_level,
        "severity": severity,
        "requires_human_approval": True,
        "execution_allowed": False,
        "approved_by": approval_record.get("reviewer_id"),
        "requested_by": requested_by,
        "warnings": warnings,
        "created_at": created_at,
    }


def generate_remediation_plan_for_approval(
    approval_id: str,
    *,
    requested_by: str | None = None,
) -> dict[str, Any]:
    """Load persisted approval and recommendation data (read-only) and build a plan."""
    details = get_approval_details(approval_id)
    if not details:
        raise RemediationPlanNotFoundError(f"Approval record not found: {approval_id}")

    recommendation = details.get("recommendation_details")
    return build_remediation_plan(
        approval_record=details,
        recommendation=recommendation,
        requested_by=requested_by,
    )
