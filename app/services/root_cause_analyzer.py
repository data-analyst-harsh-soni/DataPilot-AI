from __future__ import annotations

from datetime import datetime
import math
from pathlib import Path
from typing import Any, Callable

import numpy as np
import pandas as pd

from app.services.data_quality import detect_schema
from app.services.file_loader import load_dataset


SUPPORTED_ROOT_CAUSE_SCHEMAS = {
    "sales",
    "retail_sales_basic",
    "retail_sales_complete",
    "employee",
}


def _to_json_safe(value: Any) -> Any:
    """Convert pandas/numpy values into JSON-safe Python primitives."""
    if value is None:
        return None

    if isinstance(value, dict):
        return {str(k): _to_json_safe(v) for k, v in value.items()}

    if isinstance(value, (list, tuple)):
        return [_to_json_safe(v) for v in value]

    try:
        if pd.isna(value):
            return None
    except (TypeError, ValueError):
        pass

    if isinstance(value, (bool, np.bool_)):
        return bool(value)

    if isinstance(value, (int, np.integer)):
        return int(value)

    if isinstance(value, (float, np.floating)):
        numeric = float(value)
        if math.isnan(numeric) or math.isinf(numeric):
            return None
        if numeric.is_integer():
            return int(numeric)
        return numeric

    if isinstance(value, (pd.Timestamp, datetime)):
        return value.isoformat()

    if isinstance(value, str):
        return value

    return str(value)


def _is_missing_series(series: pd.Series) -> pd.Series:
    """Identify null, NaN/NaT, or blank whitespace-only string values."""
    return series.isna() | series.map(
        lambda val: isinstance(val, str) and val.strip() == ""
    )


def _normalize_id_for_duplicates(value: Any) -> str:
    """Normalize non-missing identifier values consistently for duplicate checks."""
    if isinstance(value, (int, np.integer)) and not isinstance(value, bool):
        return str(int(value))
    if isinstance(value, (float, np.floating)):
        numeric = float(value)
        if not math.isnan(numeric) and numeric.is_integer():
            return str(int(numeric))
    return str(value).strip()


def _duplicate_non_missing_mask(series: pd.Series) -> pd.Series:
    """Return True for all rows sharing a duplicated non-missing identifier."""
    missing = _is_missing_series(series)
    result = pd.Series(False, index=series.index)
    non_missing = series.loc[~missing]

    if non_missing.empty:
        return result

    normalized = non_missing.map(_normalize_id_for_duplicates)
    dup_mask = normalized.duplicated(keep=False)
    result.loc[non_missing.index] = dup_mask
    return result


def _parse_dates_utc(series: pd.Series) -> pd.Series:
    """Safely parse date strings/timestamps to UTC without numeric-epoch false positives."""
    missing = _is_missing_series(series)
    cleaned = series.where(~missing).map(
        lambda val: None if pd.isna(val) else str(val).strip()
    )
    return pd.to_datetime(cleaned, errors="coerce", format="mixed", utc=True)


class _RuleFindingsCollector:
    """Collect consistent rule-level explainable findings and row-level investigations."""

    def __init__(self, df: pd.DataFrame):
        self.df = df
        self.findings: list[dict[str, Any]] = []
        self.row_findings: dict[int, list[dict[str, Any]]] = {}

    def add_rule_violation(
        self,
        *,
        mask: pd.Series,
        rule_name: str,
        issue_description: str,
        severity: str,
        affected_column: str,
        recommended_action: str,
        observed_extractor: Callable[[Any], Any],
        evidence_extractor: Callable[[Any, Any], str],
    ) -> None:
        clean_mask = mask.fillna(False).astype(bool)
        if not clean_mask.any():
            return

        affected_rows: list[int] = []
        observed_values: list[Any] = []

        for pos, (idx, flag) in enumerate(clean_mask.items()):
            if not flag:
                continue

            row_num = int(idx) if isinstance(idx, (int, np.integer)) else pos
            raw_obs = observed_extractor(idx)
            safe_obs = _to_json_safe(raw_obs)
            evidence = evidence_extractor(idx, safe_obs)

            affected_rows.append(row_num)
            observed_values.append(safe_obs)

            self.row_findings.setdefault(row_num, []).append({
                "type": rule_name,
                "rule_name": rule_name,
                "column": affected_column,
                "observed_value": safe_obs,
                "evidence": evidence,
                "description": issue_description,
                "severity": severity,
                "recommended_action": recommended_action,
            })

        self.findings.append({
            "rule_name": rule_name,
            "issue_description": issue_description,
            "severity": severity,
            "affected_row_numbers": affected_rows,
            "affected_column": affected_column,
            "observed_value": observed_values,
            "recommended_action": recommended_action,
            "affected_records": len(affected_rows),
        })

    def build_investigations(self) -> list[dict[str, Any]]:
        return [
            {
                "row_index": row_num,
                "findings": self.row_findings[row_num],
            }
            for row_num in sorted(self.row_findings)
        ]


def _evaluate_sales_rules(
    df: pd.DataFrame,
    col_map: dict[str, Any],
) -> _RuleFindingsCollector:
    """Evaluate existing Sales root-cause rules while preserving behavior."""
    collector = _RuleFindingsCollector(df)

    if "revenue" in col_map:
        rev_col = col_map["revenue"]
        revenue = pd.to_numeric(df[rev_col], errors="coerce")
        neg_rev_mask = revenue.notna() & (revenue < 0)

        collector.add_rule_violation(
            mask=neg_rev_mask,
            rule_name="negative_revenue",
            issue_description=(
                "Negative revenue values detected where revenue is less than 0."
            ),
            severity="high",
            affected_column=str(rev_col),
            recommended_action=(
                "Verify billing, refund, or credit memo entries in the source "
                "system to confirm whether negative revenue is a reversal or error."
            ),
            observed_extractor=lambda idx: revenue.loc[idx],
            evidence_extractor=lambda _idx, obs: f"Revenue is {obs}",
        )

    if "quantity" in col_map:
        qty_col = col_map["quantity"]
        quantity = pd.to_numeric(df[qty_col], errors="coerce")
        invalid_qty_mask = quantity.notna() & (quantity <= 0)

        collector.add_rule_violation(
            mask=invalid_qty_mask,
            rule_name="invalid_quantity",
            issue_description=(
                "Non-positive quantity values detected where quantity is <= 0."
            ),
            severity="high",
            affected_column=str(qty_col),
            recommended_action=(
                "Inspect order line items for zero or negative quantities and "
                "correct or separate returns from standard sales transactions."
            ),
            observed_extractor=lambda idx: quantity.loc[idx],
            evidence_extractor=lambda _idx, obs: f"Quantity is {obs}",
        )

    return collector


def _evaluate_retail_sales_rules(
    df: pd.DataFrame,
    col_map: dict[str, Any],
) -> _RuleFindingsCollector:
    """Evaluate explainable business rules for Retail Sales Basic and Complete schemas."""
    collector = _RuleFindingsCollector(df)

    # 1. Missing order IDs (checked before duplicates so missing IDs are not double-reported)
    if "order_id" in col_map:
        order_col = col_map["order_id"]
        missing_order_mask = _is_missing_series(df[order_col])

        collector.add_rule_violation(
            mask=missing_order_mask,
            rule_name="missing_order_id",
            issue_description="Missing or empty order_id detected.",
            severity="high",
            affected_column=str(order_col),
            recommended_action=(
                "Populate missing order_id values from the upstream POS or "
                "e-commerce order source, or quarantine unidentifiable records."
            ),
            observed_extractor=lambda idx: df.at[idx, order_col],
            evidence_extractor=lambda _idx, obs: f"order_id is missing ({obs!r})",
        )

        # 2. Duplicate order IDs (non-missing only)
        dup_order_mask = _duplicate_non_missing_mask(df[order_col])
        collector.add_rule_violation(
            mask=dup_order_mask,
            rule_name="duplicate_order_id",
            issue_description=(
                "Duplicate non-empty order_id values detected across multiple rows."
            ),
            severity="high",
            affected_column=str(order_col),
            recommended_action=(
                "Verify whether duplicate order_id rows represent repeated ingestion, "
                "split order line items, or upstream primary-key collisions."
            ),
            observed_extractor=lambda idx: df.at[idx, order_col],
            evidence_extractor=lambda _idx, obs: f"Duplicate order_id '{obs}'",
        )

    # 3. Missing product names
    if "product_name" in col_map:
        prod_col = col_map["product_name"]
        missing_prod_mask = _is_missing_series(df[prod_col])

        collector.add_rule_violation(
            mask=missing_prod_mask,
            rule_name="missing_product_name",
            issue_description="Missing or empty product_name detected.",
            severity="high",
            affected_column=str(prod_col),
            recommended_action=(
                "Enrich missing product_name values from the product master catalog "
                "or fix upstream catalog synchronization."
            ),
            observed_extractor=lambda idx: df.at[idx, prod_col],
            evidence_extractor=lambda _idx, obs: f"product_name is missing ({obs!r})",
        )

    # 4. Invalid or non-positive quantities (null, non-numeric, or <= 0)
    if "quantity" in col_map:
        qty_col = col_map["quantity"]
        quantity = pd.to_numeric(df[qty_col], errors="coerce")
        invalid_qty_mask = quantity.isna() | (quantity <= 0)

        collector.add_rule_violation(
            mask=invalid_qty_mask,
            rule_name="invalid_quantity",
            issue_description=(
                "Invalid, missing, non-numeric, or non-positive quantity detected "
                "(quantity must be a numeric value > 0)."
            ),
            severity="high",
            affected_column=str(qty_col),
            recommended_action=(
                "Ensure quantity is a positive number (> 0) and separate returned or "
                "cancelled line items from valid sales orders."
            ),
            observed_extractor=lambda idx: df.at[idx, qty_col],
            evidence_extractor=lambda _idx, obs: f"Invalid quantity value: {obs!r}",
        )

    # 5. Negative unit prices
    if "unit_price_inr" in col_map:
        price_col = col_map["unit_price_inr"]
        unit_price = pd.to_numeric(df[price_col], errors="coerce")
        neg_price_mask = unit_price.notna() & (unit_price < 0)

        collector.add_rule_violation(
            mask=neg_price_mask,
            rule_name="negative_unit_price",
            issue_description=(
                "Negative unit_price_inr values detected where unit price is < 0."
            ),
            severity="high",
            affected_column=str(price_col),
            recommended_action=(
                "Audit SKU pricing tables and upstream ingestion transforms to "
                "correct negative unit prices."
            ),
            observed_extractor=lambda idx: unit_price.loc[idx],
            evidence_extractor=lambda _idx, obs: f"unit_price_inr is {obs}",
        )

    # 6. Negative gross sales (optional financial column)
    gross_sales = None
    gross_col = col_map.get("gross_sales_inr")
    if gross_col is not None:
        gross_sales = pd.to_numeric(df[gross_col], errors="coerce")
        neg_gross_mask = gross_sales.notna() & (gross_sales < 0)

        collector.add_rule_violation(
            mask=neg_gross_mask,
            rule_name="negative_gross_sales",
            issue_description=(
                "Negative gross_sales_inr values detected where gross sales is < 0."
            ),
            severity="high",
            affected_column=str(gross_col),
            recommended_action=(
                "Review gross_sales_inr calculations and confirm whether negative "
                "totals stem from data corruption or unseparated credit memos."
            ),
            observed_extractor=lambda idx: gross_sales.loc[idx],
            evidence_extractor=lambda _idx, obs: f"gross_sales_inr is {obs}",
        )

    # 7. Negative net sales (optional financial column)
    net_sales = None
    net_col = col_map.get("net_sales_inr")
    if net_col is not None:
        net_sales = pd.to_numeric(df[net_col], errors="coerce")
        neg_net_mask = net_sales.notna() & (net_sales < 0)

        collector.add_rule_violation(
            mask=neg_net_mask,
            rule_name="negative_net_sales",
            issue_description=(
                "Negative net_sales_inr values detected where net sales is < 0."
            ),
            severity="high",
            affected_column=str(net_col),
            recommended_action=(
                "Inspect net_sales_inr for over-applied discounts, tax reversals, "
                "or invalid negative line-item adjustments."
            ),
            observed_extractor=lambda idx: net_sales.loc[idx],
            evidence_extractor=lambda _idx, obs: f"net_sales_inr is {obs}",
        )

    # 8. Invalid discount values outside [0, 1] (optional column)
    if "discount_pct" in col_map:
        disc_col = col_map["discount_pct"]
        discount = pd.to_numeric(df[disc_col], errors="coerce")
        invalid_disc_mask = discount.notna() & ((discount < 0) | (discount > 1))

        collector.add_rule_violation(
            mask=invalid_disc_mask,
            rule_name="invalid_discount",
            issue_description=(
                "Discount values detected outside the accepted range of 0 to 1."
            ),
            severity="high",
            affected_column=str(disc_col),
            recommended_action=(
                "Normalize discount_pct to a decimal proportion between 0 and 1 "
                "(for example, 0.15 instead of 15) and reject negative discounts."
            ),
            observed_extractor=lambda idx: discount.loc[idx],
            evidence_extractor=(
                lambda _idx, obs: f"discount_pct is {obs} (accepted range: 0 to 1)"
            ),
        )

    # 9. Net sales greater than gross sales, where both values are available
    if net_sales is not None and gross_sales is not None:
        net_gt_gross_mask = (
            net_sales.notna()
            & gross_sales.notna()
            & (net_sales > gross_sales)
        )

        collector.add_rule_violation(
            mask=net_gt_gross_mask,
            rule_name="net_sales_exceeds_gross_sales",
            issue_description=(
                "Net sales exceeds gross sales on records where both values are present."
            ),
            severity="high",
            affected_column=f"{net_col}, {gross_col}",
            recommended_action=(
                "Reconcile net_sales_inr against gross_sales_inr and discount/tax "
                "logic; net sales should not exceed gross sales."
            ),
            observed_extractor=lambda idx: {
                str(net_col): net_sales.loc[idx],
                str(gross_col): gross_sales.loc[idx],
            },
            evidence_extractor=lambda _idx, obs: (
                f"{net_col} ({obs[str(net_col)]}) > {gross_col} ({obs[str(gross_col)]})"
            ),
        )

    return collector


def _evaluate_employee_rules(
    df: pd.DataFrame,
    col_map: dict[str, Any],
) -> _RuleFindingsCollector:
    """Evaluate explainable business rules for the Employee schema."""
    collector = _RuleFindingsCollector(df)

    # 1. Missing employee IDs
    if "employee_id" in col_map:
        emp_id_col = col_map["employee_id"]
        missing_emp_id_mask = _is_missing_series(df[emp_id_col])

        collector.add_rule_violation(
            mask=missing_emp_id_mask,
            rule_name="missing_employee_id",
            issue_description="Missing or empty employee_id detected.",
            severity="high",
            affected_column=str(emp_id_col),
            recommended_action=(
                "Backfill missing employee_id values from the HR master directory "
                "before payroll or workforce reporting."
            ),
            observed_extractor=lambda idx: df.at[idx, emp_id_col],
            evidence_extractor=lambda _idx, obs: f"employee_id is missing ({obs!r})",
        )

        # 2. Duplicate employee IDs (non-missing only)
        dup_emp_id_mask = _duplicate_non_missing_mask(df[emp_id_col])
        collector.add_rule_violation(
            mask=dup_emp_id_mask,
            rule_name="duplicate_employee_id",
            issue_description=(
                "Duplicate non-empty employee_id values detected across multiple rows."
            ),
            severity="high",
            affected_column=str(emp_id_col),
            recommended_action=(
                "Audit HRIS source records to resolve duplicate employee_id "
                "assignments and ensure unique employee identifiers."
            ),
            observed_extractor=lambda idx: df.at[idx, emp_id_col],
            evidence_extractor=lambda _idx, obs: f"Duplicate employee_id '{obs}'",
        )

    # 3. Missing employee names
    if "employee_name" in col_map:
        emp_name_col = col_map["employee_name"]
        missing_name_mask = _is_missing_series(df[emp_name_col])

        collector.add_rule_violation(
            mask=missing_name_mask,
            rule_name="missing_employee_name",
            issue_description="Missing or empty employee_name detected.",
            severity="high",
            affected_column=str(emp_name_col),
            recommended_action=(
                "Populate missing employee_name values from official employee "
                "onboarding records."
            ),
            observed_extractor=lambda idx: df.at[idx, emp_name_col],
            evidence_extractor=lambda _idx, obs: f"employee_name is missing ({obs!r})",
        )

    # 4 & 6. Missing/invalid joining dates and future joining dates
    if "joining_date" in col_map:
        join_col = col_map["joining_date"]
        missing_join_mask = _is_missing_series(df[join_col])
        parsed_dates = _parse_dates_utc(df[join_col])
        invalid_join_mask = missing_join_mask | parsed_dates.isna()

        collector.add_rule_violation(
            mask=invalid_join_mask,
            rule_name="invalid_joining_date",
            issue_description=(
                "Missing or unparseable joining_date values detected."
            ),
            severity="high",
            affected_column=str(join_col),
            recommended_action=(
                "Replace missing or invalid joining_date entries with valid ISO "
                "dates (YYYY-MM-DD) from HR employment contracts."
            ),
            observed_extractor=lambda idx: df.at[idx, join_col],
            evidence_extractor=lambda _idx, obs: f"Invalid joining_date: {obs!r}",
        )

        today_date = datetime.now().date()
        valid_dates_mask = ~invalid_join_mask
        future_mask = pd.Series(False, index=df.index)
        if valid_dates_mask.any():
            future_mask.loc[valid_dates_mask] = (
                parsed_dates.loc[valid_dates_mask].dt.date > today_date
            )

        collector.add_rule_violation(
            mask=future_mask,
            rule_name="future_joining_date",
            issue_description=(
                f"Joining date is in the future (after {today_date.isoformat()})."
            ),
            severity="medium",
            affected_column=str(join_col),
            recommended_action=(
                "Confirm whether the employee is a pre-boarding hire with a future "
                "start date or correct a data-entry year/month typo."
            ),
            observed_extractor=lambda idx: df.at[idx, join_col],
            evidence_extractor=lambda _idx, obs: (
                f"Future joining_date '{obs}' is after {today_date.isoformat()}"
            ),
        )

    # 5. Negative or invalid annual salaries (unusual valid salaries are NOT errors)
    if "annual_salary_inr" in col_map:
        sal_col = col_map["annual_salary_inr"]
        salary = pd.to_numeric(df[sal_col], errors="coerce")
        invalid_salary_mask = salary.isna() | (salary < 0)

        collector.add_rule_violation(
            mask=invalid_salary_mask,
            rule_name="invalid_annual_salary",
            issue_description=(
                "Missing, non-numeric, or negative annual_salary_inr values detected."
            ),
            severity="high",
            affected_column=str(sal_col),
            recommended_action=(
                "Verify annual_salary_inr in payroll master records and ensure "
                "values are valid non-negative numeric amounts."
            ),
            observed_extractor=lambda idx: df.at[idx, sal_col],
            evidence_extractor=lambda _idx, obs: f"Invalid annual_salary_inr: {obs!r}",
        )

    return collector


def investigate_anomalies(
    file_path: str,
    df: pd.DataFrame | None = None,
    schema: str | None = None,
) -> dict[str, Any]:
    """Run read-only, schema-aware root cause analysis on a dataset."""
    path = Path(file_path)
    dataset_df = df if df is not None else load_dataset(str(path))
    detected_schema = schema or detect_schema(dataset_df)["schema"]

    if detected_schema not in SUPPORTED_ROOT_CAUSE_SCHEMAS:
        return {
            "dataset": path.name,
            "file_format": path.suffix.lower(),
            "schema": detected_schema,
            "status": "skipped",
            "reason": (
                "No dataset-specific root cause rules configured for "
                f"schema '{detected_schema}'"
            ),
            "records_investigated": int(len(dataset_df)),
            "confirmed_rule_violations": 0,
            "total_findings": 0,
            "findings": [],
            "investigations": [],
        }

    col_map = {str(col).strip().lower(): col for col in dataset_df.columns}

    if detected_schema == "sales":
        collector = _evaluate_sales_rules(dataset_df, col_map)
    elif detected_schema in {"retail_sales_basic", "retail_sales_complete"}:
        collector = _evaluate_retail_sales_rules(dataset_df, col_map)
    else:
        collector = _evaluate_employee_rules(dataset_df, col_map)

    investigations = collector.build_investigations()

    return {
        "dataset": path.name,
        "file_format": path.suffix.lower(),
        "schema": detected_schema,
        "status": "completed",
        "reason": None,
        "records_investigated": int(len(dataset_df)),
        "confirmed_rule_violations": len(investigations),
        "total_findings": len(collector.findings),
        "findings": collector.findings,
        "investigations": investigations,
    }
