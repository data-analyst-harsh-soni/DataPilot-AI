
from pathlib import Path
from uuid import uuid4

import pandas as pd

from app.services.file_loader import load_dataset


SALES_COLUMNS = {
    "order_id", "customer_id", "product",
    "revenue", "quantity", "order_date",
}

RETAIL_BASIC_COLUMNS = {
    "order_id", "order_date", "product_name",
    "quantity", "unit_price_inr",
}

RETAIL_FINANCIAL_COLUMNS = {
    "gross_sales_inr", "net_sales_inr",
}

RETAIL_EXTENDED_COLUMNS = {
    "order_id", "order_date", "customer_id",
    "product", "quantity", "unit_price_inr",
    "sales_amount_inr",
}

RETAIL_EXTENDED_OPTIONAL_COLUMNS = {
    "discount_percent", "cost_amount_inr", "profit_inr",
    "sales_channel", "category", "payment_method",
    "order_status", "customer_age",
}

EMPLOYEE_COLUMNS = {
    "employee_id", "employee_name",
    "annual_salary_inr", "joining_date",
}

COLUMN_ALIASES = {
    "customer_name": "customer_id",
    "product_name": "product",
    "net_sales_inr": "revenue",
    "sales_amount_inr": "revenue",
    "discount_percent": "discount_pct",
    "total_revenue": "revenue",
    "salary": "annual_salary_inr",
    "employee": "employee_name",
    "date_of_joining": "joining_date",
}


def suggest_column_mappings(columns, expected_columns):
    suggestions = []

    for column in columns:
        normalized = str(column).strip().lower()
        suggested = COLUMN_ALIASES.get(normalized)

        if suggested and suggested in expected_columns:
            suggestions.append({
                "uploaded_column": column,
                "suggested_column": suggested,
                "automatic_mapping": False,
            })

    return suggestions


def detect_schema(df: pd.DataFrame) -> dict:
    columns = {
        str(column).strip().lower()
        for column in df.columns
    }

    if SALES_COLUMNS.issubset(columns):
        return {
            "schema": "sales",
            "confidence": 100.0,
            "missing_columns": [],
            "matched_columns": sorted(SALES_COLUMNS),
            "required_columns": sorted(SALES_COLUMNS),
            "optional_columns": [],
        }

    if RETAIL_BASIC_COLUMNS.issubset(columns):
        has_financial_columns = RETAIL_FINANCIAL_COLUMNS.issubset(
            columns
        )

        if has_financial_columns:
            schema = "retail_sales_complete"
            missing_optional = []
        else:
            schema = "retail_sales_basic"
            missing_optional = sorted(
                RETAIL_FINANCIAL_COLUMNS - columns
            )

        return {
            "schema": schema,
            "confidence": 100.0,
            "missing_columns": [],
            "matched_columns": sorted(
                RETAIL_BASIC_COLUMNS
                | (RETAIL_FINANCIAL_COLUMNS & columns)
            ),
            "required_columns": sorted(RETAIL_BASIC_COLUMNS),
            "optional_columns": sorted(
                RETAIL_FINANCIAL_COLUMNS
            ),
            "missing_optional_columns": missing_optional,
        }

    if RETAIL_EXTENDED_COLUMNS.issubset(columns):
        missing_optional = sorted(RETAIL_EXTENDED_OPTIONAL_COLUMNS - columns)
        return {
            "schema": "retail_sales_extended",
            "confidence": 100.0,
            "missing_columns": [],
            "matched_columns": sorted(
                RETAIL_EXTENDED_COLUMNS | (RETAIL_EXTENDED_OPTIONAL_COLUMNS & columns)
            ),
            "required_columns": sorted(RETAIL_EXTENDED_COLUMNS),
            "optional_columns": sorted(RETAIL_EXTENDED_OPTIONAL_COLUMNS),
            "missing_optional_columns": missing_optional,
        }

    if EMPLOYEE_COLUMNS.issubset(columns):
        return {
            "schema": "employee",
            "confidence": 100.0,
            "missing_columns": [],
            "matched_columns": sorted(EMPLOYEE_COLUMNS),
            "required_columns": sorted(EMPLOYEE_COLUMNS),
            "optional_columns": [],
        }

    profiles = [
        ("sales", SALES_COLUMNS),
        ("retail_sales", RETAIL_BASIC_COLUMNS),
        ("employee", EMPLOYEE_COLUMNS),
    ]

    matches = []

    for name, required in profiles:
        matched = columns & required
        confidence = len(matched) / len(required) * 100

        matches.append({
            "schema": name,
            "confidence": round(confidence, 2),
            "missing_columns": sorted(required - columns),
            "matched_columns": sorted(matched),
            "required_columns": sorted(required),
            "optional_columns": [],
        })

    best = max(matches, key=lambda item: item["confidence"])

    if best["confidence"] >= 30:
        best["schema"] = f"partial_{best['schema']}"
        return best

    return {
        "schema": "generic",
        "confidence": 0.0,
        "missing_columns": [],
        "matched_columns": [],
        "required_columns": [],
        "optional_columns": [],
    }


def evaluate_dataframe_quality(
    df: pd.DataFrame,
    *,
    dataset_name: str = "dataset",
) -> dict:
    """Evaluate schema-aware data quality rules in-memory without writing output files."""
    detection = detect_schema(df)
    schema = detection["schema"]
    col_lookup = {
        str(col).strip().lower(): col
        for col in df.columns
    }

    invalid_mask = pd.Series(False, index=df.index)
    issues: dict[str, int] = {}
    warnings: dict[str, int] = {}
    issue_row_indices: dict[str, list[int]] = {}
    warning_row_indices: dict[str, list[int]] = {}

    def has_col(column_key: str) -> bool:
        return column_key in col_lookup

    def get_col(column_key: str) -> pd.Series:
        return df[col_lookup[column_key]]

    def mark_invalid(name, mask):
        nonlocal invalid_mask

        clean = mask.fillna(False).astype(bool)
        issues[name] = int(clean.sum())
        issue_row_indices[name] = [pos for pos, flag in enumerate(clean.tolist()) if flag]
        invalid_mask = invalid_mask | clean

    def mark_warning(name, mask):
        clean = mask.fillna(False).astype(bool)
        warnings[name] = int(clean.sum())
        warning_row_indices[name] = [pos for pos, flag in enumerate(clean.tolist()) if flag]

    def missing_mask(column_key):
        series = get_col(column_key)
        return (
            series.isna()
            | series.astype(str).str.strip().eq("")
        )

    def _to_pct_numeric(series: pd.Series) -> pd.Series:
        cleaned = series.astype(str).str.strip().str.rstrip("%").str.strip()
        vals = pd.to_numeric(cleaned, errors="coerce")
        return vals.where(~(series.isna() | series.astype(str).str.strip().eq("")))

    def validate_common():
        mark_invalid(
            "duplicate_rows",
            df.duplicated(keep="first"),
        )

        mark_invalid(
            "rows_with_missing_values",
            df.isna().any(axis=1),
        )

    # STANDARD SALES
    if schema == "sales":
        mark_invalid(
            "duplicate_orders",
            df.duplicated(subset=[col_lookup["order_id"]], keep="first"),
        )

        mark_invalid(
            "missing_customer_ids",
            missing_mask("customer_id"),
        )

        revenue = pd.to_numeric(get_col("revenue"), errors="coerce")
        quantity = pd.to_numeric(get_col("quantity"), errors="coerce")
        dates = pd.to_datetime(get_col("order_date"), errors="coerce")

        mark_invalid(
            "invalid_revenue",
            revenue.isna() | (revenue < 0),
        )

        mark_invalid(
            "invalid_quantity",
            quantity.isna() | (quantity <= 0),
        )

        mark_invalid("invalid_dates", dates.isna())

    # RETAIL SALES: BASIC AND COMPLETE
    elif schema in {
        "retail_sales_basic",
        "retail_sales_complete",
    }:
        mark_invalid(
            "duplicate_orders",
            df.duplicated(subset=[col_lookup["order_id"]], keep="first"),
        )

        for column in ["order_id", "product_name"]:
            mark_invalid(
                f"missing_{column}",
                missing_mask(column),
            )

        quantity = pd.to_numeric(
            get_col("quantity"), errors="coerce"
        )

        unit_price = pd.to_numeric(
            get_col("unit_price_inr"), errors="coerce"
        )

        dates = pd.to_datetime(
            get_col("order_date"), errors="coerce"
        )

        mark_invalid(
            "invalid_quantity",
            quantity.isna() | (quantity <= 0),
        )

        mark_invalid(
            "invalid_unit_price",
            unit_price.isna() | (unit_price < 0),
        )

        mark_invalid("invalid_dates", dates.isna())

        # Financial columns are validated when supplied.
        for column in RETAIL_FINANCIAL_COLUMNS:
            if has_col(column):
                values = pd.to_numeric(
                    get_col(column), errors="coerce"
                )

                mark_invalid(
                    f"invalid_{column}",
                    values.notna() & (values < 0),
                )

                mark_warning(
                    f"missing_values_{column}",
                    values.isna(),
                )

        if has_col("discount_pct"):
            discount = _to_pct_numeric(get_col("discount_pct"))

            mark_invalid(
                "invalid_discount",
                discount.notna()
                & (
                    (discount < 0)
                    | (discount > 1)
                ),
            )

            mark_warning(
                "missing_discount_values",
                discount.isna(),
            )

        # Optional text fields are warnings, not automatic rejection.
        for column in [
            "customer_name",
            "category",
            "city",
            "sales_channel",
            "order_status",
        ]:
            if has_col(column):
                mark_warning(
                    f"missing_values_{column}",
                    missing_mask(column),
                )

    # EXTENDED RETAIL / ENTERPRISE SALES (e.g. Order_ID..Order_Status 18-col datasets)
    elif schema == "retail_sales_extended":
        mark_invalid(
            "duplicate_orders",
            df.duplicated(subset=[col_lookup["order_id"]], keep="first"),
        )

        for column in ["order_id", "customer_id", "product"]:
            mark_invalid(
                f"missing_{column}",
                missing_mask(column),
            )

        quantity = pd.to_numeric(get_col("quantity"), errors="coerce")
        unit_price = pd.to_numeric(get_col("unit_price_inr"), errors="coerce")
        sales_amount = pd.to_numeric(get_col("sales_amount_inr"), errors="coerce")
        dates = pd.to_datetime(get_col("order_date"), errors="coerce")

        mark_invalid("invalid_quantity", quantity.isna() | (quantity <= 0))
        mark_invalid("invalid_unit_price", unit_price.isna() | (unit_price < 0))
        mark_invalid("invalid_sales_amount", sales_amount.isna() | (sales_amount < 0))
        mark_invalid("invalid_dates", dates.isna())

        if has_col("cost_amount_inr"):
            cost_vals = pd.to_numeric(get_col("cost_amount_inr"), errors="coerce")
            mark_invalid("invalid_cost_amount", cost_vals.notna() & (cost_vals < 0))
            mark_warning("missing_values_cost_amount_inr", cost_vals.isna())

        if has_col("discount_percent"):
            disc_vals = _to_pct_numeric(get_col("discount_percent"))
            mark_invalid(
                "invalid_discount_percent",
                disc_vals.notna() & ((disc_vals < 0) | (disc_vals > 100)),
            )
            mark_warning("missing_discount_values", disc_vals.isna())
        elif has_col("discount_pct"):
            disc_vals = _to_pct_numeric(get_col("discount_pct"))
            mark_invalid(
                "invalid_discount",
                disc_vals.notna() & ((disc_vals < 0) | (disc_vals > 1)),
            )
            mark_warning("missing_discount_values", disc_vals.isna())

        if has_col("customer_age"):
            age_vals = pd.to_numeric(get_col("customer_age"), errors="coerce")
            mark_invalid("invalid_customer_age", age_vals.notna() & ((age_vals < 0) | (age_vals > 120)))

        for column in [
            "sales_channel",
            "category",
            "payment_method",
            "order_status",
            "region",
            "state",
            "gender",
        ]:
            if has_col(column):
                mark_warning(
                    f"missing_values_{column}",
                    missing_mask(column),
                )

    # EMPLOYEE
    elif schema == "employee":
        mark_invalid(
            "duplicate_employee_ids",
            df.duplicated(subset=[col_lookup["employee_id"]], keep="first"),
        )

        for column in [
            "employee_id",
            "employee_name",
            "joining_date",
        ]:
            mark_invalid(
                f"missing_{column}",
                missing_mask(column),
            )

        salary = pd.to_numeric(
            get_col("annual_salary_inr"), errors="coerce"
        )

        dates = pd.to_datetime(
            get_col("joining_date"), errors="coerce"
        )

        mark_invalid(
            "invalid_salary",
            salary.isna() | (salary < 0),
        )

        mark_invalid(
            "invalid_joining_dates",
            dates.isna(),
        )

    # PARTIAL KNOWN SCHEMAS
    elif schema.startswith("partial_"):
        validate_common()

        issues["missing_required_columns"] = len(
            detection["missing_columns"]
        )
        issue_row_indices["missing_required_columns"] = []

    # UNKNOWN DATASETS
    else:
        validate_common()

    valid_data = df.loc[~invalid_mask].copy()
    quarantine_data = df.loc[invalid_mask].copy()

    total_records = len(df)
    valid_records = len(valid_data)
    invalid_records = len(quarantine_data)

    quality_score = (
        round(valid_records / total_records * 100, 2)
        if total_records else 100.0
    )

    if schema.startswith("partial_"):
        validation_status = "needs_review"
    elif schema == "generic":
        validation_status = "generic_checks_only"
    elif schema == "retail_sales_basic" and detection.get(
        "missing_optional_columns"
    ):
        validation_status = "validated_with_warnings"
    else:
        validation_status = "validated"

    expected_columns = set(detection["required_columns"])

    extra_columns = sorted(
        {str(c).strip().lower() for c in df.columns} - expected_columns
    )

    missing_cell_count = int(
        sum(int(missing_mask(str(col).strip().lower()).sum()) for col in df.columns)
    ) if len(df.columns) > 0 else 0
    rows_with_missing = int(df.isna().any(axis=1).sum()) if len(df) > 0 else 0
    exact_duplicate_rows = int(df.duplicated(keep="first").sum()) if len(df) > 0 else 0

    report = {
        "dataset": dataset_name,
        "schema": schema,
        "schema_confidence": detection["confidence"],
        "validation_status": validation_status,
        "missing_columns": detection["missing_columns"],
        "missing_optional_columns": detection.get(
            "missing_optional_columns", []
        ),
        "matched_columns": detection["matched_columns"],
        "column_suggestions": suggest_column_mappings(
            df.columns,
            expected_columns,
        ),
        "extra_columns": extra_columns,
        "total_records": total_records,
        "valid_records": valid_records,
        "invalid_records": invalid_records,
        "quality_score": quality_score,
        "issues": issues,
        "warnings": warnings,
    }

    return {
        "report": report,
        "valid_data": valid_data,
        "quarantine_data": quarantine_data,
        "invalid_row_mask": [bool(x) for x in invalid_mask.tolist()],
        "issue_row_indices": issue_row_indices,
        "warning_row_indices": warning_row_indices,
        "missing_cell_count": missing_cell_count,
        "rows_with_missing_values": rows_with_missing,
        "exact_duplicate_rows": exact_duplicate_rows,
    }


def validate_dataset(
    file_path: str,
    run_id: str | None = None,
    *,
    df: pd.DataFrame | None = None,
) -> dict:
    path = Path(file_path)
    dataset_df = df if df is not None else load_dataset(str(path))

    run_id = run_id or uuid4().hex

    evaluated = evaluate_dataframe_quality(dataset_df, dataset_name=path.name)
    valid_data = evaluated["valid_data"]
    quarantine_data = evaluated["quarantine_data"]

    project_root = Path(__file__).resolve().parents[2]

    processed_dir = (
        project_root / "data" / "processed" / run_id
    )

    quarantine_dir = (
        project_root / "data" / "quarantine" / run_id
    )

    processed_dir.mkdir(parents=True, exist_ok=True)
    quarantine_dir.mkdir(parents=True, exist_ok=True)

    valid_path = processed_dir / "valid.csv"
    quarantine_path = quarantine_dir / "invalid.csv"

    valid_data.to_csv(valid_path, index=False)
    quarantine_data.to_csv(quarantine_path, index=False)

    report = dict(evaluated["report"])
    report["output_files"] = {
        "valid": str(valid_path),
        "quarantine": str(quarantine_path),
    }
    return report


def validate_sales_data(file_path: str) -> dict:
    report = validate_dataset(file_path)

    if report["schema"] != "sales":
        raise ValueError(
            "Dataset does not match the standard Sales schema. "
            f"Detected schema: {report['schema']}"
        )

    return report
