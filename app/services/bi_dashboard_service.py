from __future__ import annotations

from datetime import date, datetime, time, timezone
import json
import math
import re
from typing import Any
from uuid import uuid4

from sqlalchemy import func, text
from sqlalchemy.orm import sessionmaker

from app.core.auth import ROLE_PERMISSIONS, VALID_ROLES, AuthenticatedPrincipal
from app.database import engine
from app.models import Dataset, DatasetRecord, IngestionBatch, SavedChartConfig
from app.services import bi_ingestion_service, ecom_analytics_service


SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)

VALID_CHART_TYPES = {"bar", "line", "area", "pie", "donut", "scatter", "histogram", "kpi", "table"}
VALID_AGGREGATIONS = {"SUM", "COUNT", "AVG", "MIN", "MAX"}
VALID_FILTER_OPS = {"eq", "neq", "contains", "gt", "gte", "lt", "lte", "in"}
VALID_CHART_SOURCE_KINDS = {"uploaded_dataset", "canonical_ecom"}
MAX_RECORD_SCAN = 10000
MAX_LIMIT_ROWS = 2000
MAX_CANONICAL_LIMIT_ROWS = 200
MAX_CANONICAL_DATE_SPAN_DAYS = 366
_CURRENCY_ISO_RE = re.compile(r"^[A-Z]{3}$")
_PII_FORBIDDEN_CANONICAL_FIELDS = {
    "customer_email",
    "email",
    "phone",
    "mobile",
    "address",
    "street",
    "postal_code",
}


_CANONICAL_CHART_CATALOG: dict[str, dict[str, Any]] = {
    "ecom_daily_revenue_trend": {
        "metric_id": "ecom_daily_revenue_trend",
        "title": "Daily Net Revenue & Gross Sales Trend",
        "description": "Daily revenue trajectory in Asia/Kolkata from Phase 6 qualifying purchases.",
        "default_chart_type": "line",
        "allowed_chart_types": ["line", "area", "bar", "table"],
        "default_aggregation": "SUM",
        "allowed_aggregations": ["SUM"],
        "default_x_field": "date",
        "allowed_x_fields": ["date"],
        "default_y_field": "net_revenue",
        "allowed_y_fields": ["net_revenue", "gross_sales", "refund_amount", "net_profit"],
        "allowed_group_by_fields": [],
        "allowed_filter_fields": ["currency"],
        "population_label": ecom_analytics_service.QUALIFYING_PURCHASE_LABEL,
    },
    "ecom_category_revenue_share": {
        "metric_id": "ecom_category_revenue_share",
        "title": "Category Net Sales Share",
        "description": "Net item sales grouped by product category within a single currency.",
        "default_chart_type": "bar",
        "allowed_chart_types": ["bar", "pie", "donut", "table"],
        "default_aggregation": "SUM",
        "allowed_aggregations": ["SUM"],
        "default_x_field": "category_name",
        "allowed_x_fields": ["category_name"],
        "default_y_field": "net_sales",
        "allowed_y_fields": ["net_sales"],
        "allowed_group_by_fields": [],
        "allowed_filter_fields": ["currency", "category_name"],
        "population_label": ecom_analytics_service.QUALIFYING_PURCHASE_LABEL,
    },
    "ecom_top_products_revenue": {
        "metric_id": "ecom_top_products_revenue",
        "title": "Top Products by Net Sales, Units, or Return Rate",
        "description": "SKU ranking with full returns-coverage guard on return rate.",
        "default_chart_type": "bar",
        "allowed_chart_types": ["bar", "table"],
        "default_aggregation": "SUM",
        "allowed_aggregations": ["SUM", "AVG"],
        "default_x_field": "product_name",
        "allowed_x_fields": ["product_name", "sku"],
        "default_y_field": "net_sales",
        "allowed_y_fields": ["net_sales", "units_sold", "return_rate"],
        "allowed_group_by_fields": [],
        "allowed_filter_fields": ["currency", "category_name"],
        "population_label": ecom_analytics_service.QUALIFYING_PURCHASE_LABEL,
    },
    "ecom_region_revenue_breakdown": {
        "metric_id": "ecom_region_revenue_breakdown",
        "title": "Geography / Region Revenue Breakdown",
        "description": "Order shipping region revenue with customer region fallback.",
        "default_chart_type": "bar",
        "allowed_chart_types": ["bar", "pie", "donut", "table"],
        "default_aggregation": "SUM",
        "allowed_aggregations": ["SUM", "COUNT"],
        "default_x_field": "region",
        "allowed_x_fields": ["region"],
        "default_y_field": "net_revenue",
        "allowed_y_fields": ["net_revenue", "qualifying_purchases"],
        "allowed_group_by_fields": [],
        "allowed_filter_fields": ["currency", "region"],
        "population_label": ecom_analytics_service.QUALIFYING_PURCHASE_LABEL,
    },
    "ecom_payment_method_split": {
        "metric_id": "ecom_payment_method_split",
        "title": "Payment Method Captured Volume & Attempts",
        "description": "Payment capture volume and attempts segmented by payment method.",
        "default_chart_type": "pie",
        "allowed_chart_types": ["pie", "donut", "bar", "table"],
        "default_aggregation": "SUM",
        "allowed_aggregations": ["SUM", "COUNT"],
        "default_x_field": "payment_method",
        "allowed_x_fields": ["payment_method"],
        "default_y_field": "captured_amount",
        "allowed_y_fields": ["captured_amount", "attempts"],
        "allowed_group_by_fields": [],
        "allowed_filter_fields": ["currency", "payment_method"],
        "population_label": "Payment Attempts (Single Currency)",
    },
    "ecom_shipment_sla_status": {
        "metric_id": "ecom_shipment_sla_status",
        "title": "Shipment SLA Status (S1-S12)",
        "description": "Mutually exclusive shipment SLA classification across qualifying purchases.",
        "default_chart_type": "bar",
        "allowed_chart_types": ["bar", "pie", "donut", "table"],
        "default_aggregation": "COUNT",
        "allowed_aggregations": ["COUNT"],
        "default_x_field": "sla_bucket",
        "allowed_x_fields": ["sla_bucket"],
        "default_y_field": "shipments_count",
        "allowed_y_fields": ["shipments_count"],
        "allowed_group_by_fields": [],
        "allowed_filter_fields": ["currency", "sla_bucket"],
        "population_label": ecom_analytics_service.QUALIFYING_PURCHASE_LABEL,
    },
    "ecom_order_sla_phase6_status": {
        "metric_id": "ecom_order_sla_phase6_status",
        "title": "Order Fulfillment SLA (Phase 6 Qualifying Purchases O1-O14)",
        "description": "Order SLA buckets evaluated strictly on confirmed qualifying purchases.",
        "default_chart_type": "bar",
        "allowed_chart_types": ["bar", "pie", "donut", "table"],
        "default_aggregation": "COUNT",
        "allowed_aggregations": ["COUNT"],
        "default_x_field": "order_sla_bucket",
        "allowed_x_fields": ["order_sla_bucket"],
        "default_y_field": "orders_count",
        "allowed_y_fields": ["orders_count"],
        "allowed_group_by_fields": [],
        "allowed_filter_fields": ["currency", "order_sla_bucket"],
        "population_label": ecom_analytics_service.QUALIFYING_PURCHASE_LABEL,
    },
    "ecom_order_sla_phase5_status": {
        "metric_id": "ecom_order_sla_phase5_status",
        "title": "Order Fulfillment SLA (Phase 5 Qualifying Orders O1-O14)",
        "description": "Order SLA buckets evaluated strictly on Phase 5 non-cancelled qualifying orders.",
        "default_chart_type": "bar",
        "allowed_chart_types": ["bar", "pie", "donut", "table"],
        "default_aggregation": "COUNT",
        "allowed_aggregations": ["COUNT"],
        "default_x_field": "order_sla_bucket",
        "allowed_x_fields": ["order_sla_bucket"],
        "default_y_field": "orders_count",
        "allowed_y_fields": ["orders_count"],
        "allowed_group_by_fields": [],
        "allowed_filter_fields": ["currency", "order_sla_bucket"],
        "population_label": ecom_analytics_service.PHASE5_QUALIFYING_ORDER_LABEL,
    },
    "ecom_customer_cohort_retention": {
        "metric_id": "ecom_customer_cohort_retention",
        "title": "Monthly Customer Cohort Retention",
        "description": "Month+1 retention rate and cohort size by customer acquisition cohort month.",
        "default_chart_type": "table",
        "allowed_chart_types": ["table", "line", "bar"],
        "default_aggregation": "AVG",
        "allowed_aggregations": ["AVG", "SUM"],
        "default_x_field": "cohort_month",
        "allowed_x_fields": ["cohort_month"],
        "default_y_field": "retention_pct",
        "allowed_y_fields": ["retention_pct", "cohort_size"],
        "allowed_group_by_fields": [],
        "allowed_filter_fields": ["currency"],
        "population_label": ecom_analytics_service.QUALIFYING_PURCHASE_LABEL,
    },
    "ecom_aov_by_channel": {
        "metric_id": "ecom_aov_by_channel",
        "title": "AOV & Net Revenue by Sales Channel",
        "description": "Average order value, net revenue, and qualifying purchases by sales channel.",
        "default_chart_type": "bar",
        "allowed_chart_types": ["bar", "line", "table"],
        "default_aggregation": "AVG",
        "allowed_aggregations": ["AVG", "SUM", "COUNT"],
        "default_x_field": "sales_channel",
        "allowed_x_fields": ["sales_channel"],
        "default_y_field": "avg_order_value",
        "allowed_y_fields": ["avg_order_value", "net_revenue", "qualifying_purchases"],
        "allowed_group_by_fields": [],
        "allowed_filter_fields": ["currency", "sales_channel"],
        "population_label": ecom_analytics_service.QUALIFYING_PURCHASE_LABEL,
    },
    "ecom_daily_cancellation_rate": {
        "metric_id": "ecom_daily_cancellation_rate",
        "title": "Daily Cancellation Rate & Cancelled Orders",
        "description": "Daily cancellation rate (cancelled_orders / total_orders) in Asia/Kolkata.",
        "default_chart_type": "line",
        "allowed_chart_types": ["line", "bar", "table"],
        "default_aggregation": "AVG",
        "allowed_aggregations": ["AVG", "SUM"],
        "default_x_field": "date",
        "allowed_x_fields": ["date"],
        "default_y_field": "cancellation_rate",
        "allowed_y_fields": ["cancellation_rate", "cancelled_orders"],
        "allowed_group_by_fields": [],
        "allowed_filter_fields": ["currency"],
        "population_label": "All Orders (Including Cancelled Denominator)",
    },
    "ecom_executive_kpi_card": {
        "metric_id": "ecom_executive_kpi_card",
        "title": "Canonical Executive KPI Card",
        "description": "Single-metric KPI card preserving strict NULL semantics and currency isolation.",
        "default_chart_type": "kpi",
        "allowed_chart_types": ["kpi"],
        "default_aggregation": "SUM",
        "allowed_aggregations": ["SUM", "COUNT", "AVG"],
        "default_x_field": "kpi_name",
        "allowed_x_fields": ["kpi_name"],
        "default_y_field": "net_revenue",
        "allowed_y_fields": [
            "net_revenue",
            "gross_sales",
            "qualifying_purchases",
            "avg_order_value",
            "net_profit",
            "refund_amount",
        ],
        "allowed_group_by_fields": [],
        "allowed_filter_fields": ["currency"],
        "population_label": ecom_analytics_service.QUALIFYING_PURCHASE_LABEL,
    },
}


def get_canonical_chart_catalog() -> dict[str, Any]:
    """Return curated canonical e-commerce chart metric specifications (non-PII, read-only)."""
    items = [dict(v) for v in _CANONICAL_CHART_CATALOG.values()]
    return {
        "total": len(items),
        "source_kind": "canonical_ecom",
        "population_label": ecom_analytics_service.QUALIFYING_PURCHASE_LABEL,
        "metrics": items,
    }


class BIValidationError(ValueError):
    """Raised when chart fields, aggregations, filters, or dates are invalid."""


class BINotFoundError(LookupError):
    """Raised when a dataset or saved chart config does not exist."""


class BIForbiddenError(PermissionError):
    """Raised when a user lacks RBAC or dataset permission."""


def _to_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _iso_utc(dt: datetime | None) -> str | None:
    utc_dt = _to_utc(dt)
    return utc_dt.isoformat() if utc_dt is not None else None


def _can_view_sensitive(principal: AuthenticatedPrincipal) -> bool:
    return "view_sensitive_columns" in ROLE_PERMISSIONS.get(principal.role, set())


def _ensure_dataset_access(ds: Dataset, principal: AuthenticatedPrincipal) -> None:
    allowed = [str(r).strip().lower() for r in (ds.allowed_roles or VALID_ROLES)]
    if principal.role not in allowed:
        raise BIForbiddenError(
            f"Role '{principal.role}' is not permitted to access dataset '{ds.dataset_id}'."
        )


def _column_map(ds: Dataset) -> dict[str, dict[str, Any]]:
    mapping: dict[str, dict[str, Any]] = {}
    for item in ds.columns_meta or []:
        if isinstance(item, dict) and item.get("name"):
            mapping[str(item["name"])] = item
    return mapping


def _validate_field(
    field_name: str | None,
    col_map: dict[str, dict[str, Any]],
    *,
    required: bool = False,
    label: str = "field",
    allow_sensitive: bool = False,
) -> str | None:
    if not field_name or not str(field_name).strip():
        if required:
            raise BIValidationError(f"Missing required field '{label}'.")
        return None
    clean = str(field_name).strip()
    if clean not in col_map:
        raise BIValidationError(f"Invalid {label} '{clean}': column does not exist on selected dataset.")
    if not allow_sensitive and bool(col_map[clean].get("is_sensitive")):
        raise BIForbiddenError(
            f"Access denied to sensitive column '{clean}' for role without 'view_sensitive_columns'."
        )
    return clean


def _parse_date_boundary(raw: date | datetime | str | None, *, end_of_day: bool = False) -> datetime | None:
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return None
    if isinstance(raw, datetime):
        return _to_utc(raw)
    if isinstance(raw, date):
        return datetime.combine(raw, time.max if end_of_day else time.min, tzinfo=timezone.utc)
    try:
        txt = str(raw).strip()
        if len(txt) == 10 and txt[4] == "-" and txt[7] == "-":
            d = date.fromisoformat(txt)
            return datetime.combine(d, time.max if end_of_day else time.min, tzinfo=timezone.utc)
        dt = datetime.fromisoformat(txt.replace("Z", "+00:00"))
        return _to_utc(dt)
    except ValueError as exc:
        raise BIValidationError(f"Invalid date filter value: '{raw}'. Expected ISO date or timestamp.") from exc


def _parse_filters(filters: Any, col_map: dict[str, dict[str, Any]], *, allow_sensitive: bool) -> list[dict[str, Any]]:
    if filters is None:
        return []
    if isinstance(filters, str):
        if not filters.strip():
            return []
        try:
            filters = json.loads(filters)
        except Exception as exc:
            raise BIValidationError("Invalid JSON in 'filters' parameter.") from exc
    if not isinstance(filters, list):
        raise BIValidationError("'filters' must be a list of filter objects.")
    if len(filters) > 20:
        raise BIValidationError("At most 20 filter clauses are allowed per query.")

    validated: list[dict[str, Any]] = []
    for clause in filters:
        if not isinstance(clause, dict):
            raise BIValidationError("Each filter clause must be an object.")
        field_raw = clause.get("field") if clause.get("field") is not None else clause.get("column")
        field = _validate_field(
            field_raw,
            col_map,
            required=True,
            label="filter.field",
            allow_sensitive=allow_sensitive,
        )
        op = str(clause.get("op") or "eq").strip().lower()
        if op not in VALID_FILTER_OPS:
            raise BIValidationError(f"Unsupported filter operator '{op}'.")
        validated.append({"field": field, "op": op, "value": clause.get("value")})
    return validated


def _matches_filters(row_data: dict[str, Any], filters: list[dict[str, Any]]) -> bool:
    for f in filters:
        val = row_data.get(f["field"])
        op = f["op"]
        target = f["value"]

        if op == "eq":
            if str(val) != str(target):
                return False
        elif op == "neq":
            if str(val) == str(target):
                return False
        elif op == "contains":
            if val is None or str(target).lower() not in str(val).lower():
                return False
        elif op == "in":
            allowed_vals = target if isinstance(target, list) else [str(target)]
            if str(val) not in {str(x) for x in allowed_vals}:
                return False
        elif op in {"gt", "gte", "lt", "lte"}:
            try:
                num_v = float(val)
                num_t = float(target)
                if not (math.isfinite(num_v) and math.isfinite(num_t)):
                    return False
            except (TypeError, ValueError):
                return False
            if op == "gt" and not (num_v > num_t):
                return False
            if op == "gte" and not (num_v >= num_t):
                return False
            if op == "lt" and not (num_v < num_t):
                return False
            if op == "lte" and not (num_v <= num_t):
                return False
    return True


def _row_date_matches(
    row: DatasetRecord,
    date_field: str | None,
    dt_from: datetime | None,
    dt_to: datetime | None,
) -> bool:
    if dt_from is None and dt_to is None:
        return True
    candidate_dt = _to_utc(row.record_date)
    if date_field and isinstance(row.row_data, dict):
        raw_d = row.row_data.get(date_field)
        if not raw_d:
            return False
        try:
            candidate_dt = _parse_date_boundary(str(raw_d), end_of_day=False)
        except BIValidationError:
            return False
    if candidate_dt is None:
        return False
    if dt_from is not None and candidate_dt < dt_from:
        return False
    if dt_to is not None and candidate_dt > dt_to:
        return False
    return True


def _aggregate_values(values: list[float], row_count: int, aggregation: str) -> float:
    if aggregation == "COUNT":
        return float(row_count)
    if not values:
        return 0.0
    if aggregation == "SUM":
        return round(float(sum(values)), 4)
    if aggregation == "AVG":
        return round(float(sum(values) / len(values)), 4)
    if aggregation == "MIN":
        return round(float(min(values)), 4)
    if aggregation == "MAX":
        return round(float(max(values)), 4)
    return float(row_count)


def _evaluate_chart_in_session(
    db,
    *,
    ds: Dataset,
    principal: AuthenticatedPrincipal,
    chart_type: str,
    x_field: str,
    y_field: str | None = None,
    aggregation: str = "COUNT",
    group_by_field: str | None = None,
    filters: Any = None,
    date_field: str | None = None,
    date_from: Any = None,
    date_to: Any = None,
    limit_rows: int = 50,
    include_sensitive: bool = False,
) -> dict[str, Any]:
    norm_type = (chart_type or "").strip().lower()
    if norm_type not in VALID_CHART_TYPES:
        raise BIValidationError(f"Unsupported chart_type '{chart_type}'.")
    norm_agg = (aggregation or "COUNT").strip().upper()
    if norm_agg not in VALID_AGGREGATIONS:
        raise BIValidationError(f"Unsupported aggregation '{aggregation}'.")
    eff_limit = max(1, min(int(limit_rows), MAX_LIMIT_ROWS))

    allow_sens = bool(include_sensitive and _can_view_sensitive(principal))
    col_map = _column_map(ds)
    x_col = _validate_field(x_field, col_map, required=True, label="x_field", allow_sensitive=allow_sens)
    y_col = _validate_field(y_field, col_map, required=False, label="y_field", allow_sensitive=allow_sens)
    grp_col = _validate_field(group_by_field, col_map, required=False, label="group_by_field", allow_sensitive=allow_sens)
    d_col = _validate_field(date_field, col_map, required=False, label="date_field", allow_sensitive=allow_sens)
    parsed_filters = _parse_filters(filters, col_map, allow_sensitive=allow_sens)
    dt_from = _parse_date_boundary(date_from, end_of_day=False)
    dt_to = _parse_date_boundary(date_to, end_of_day=True)

    if norm_agg != "COUNT" and not y_col:
        if norm_type in {"scatter", "histogram"}:
            y_col = y_col or x_col
        else:
            raise BIValidationError(f"Aggregation '{norm_agg}' requires specifying a numeric y_field.")

    q = db.query(DatasetRecord).filter(DatasetRecord.dataset_id == ds.dataset_id)
    if d_col is None and dt_from is not None:
        q = q.filter(DatasetRecord.record_date >= dt_from)
    if d_col is None and dt_to is not None:
        q = q.filter(DatasetRecord.record_date <= dt_to)

    # Bound memory scan to newest records while restoring chronological insertion order
    raw_rows = list(reversed(q.order_by(DatasetRecord.id.desc()).limit(MAX_RECORD_SCAN).all()))
    matched_dicts: list[dict[str, Any]] = []
    for r in raw_rows:
        rdata = dict(r.row_data or {})
        if not _row_date_matches(r, d_col, dt_from, dt_to):
            continue
        if parsed_filters and not _matches_filters(rdata, parsed_filters):
            continue
        matched_dicts.append(rdata)

    total_matched = len(matched_dicts)
    visible_cols = [c["name"] for c in (ds.columns_meta or []) if allow_sens or not c.get("is_sensitive")]

    if norm_type == "table":
        table_rows = [
            {k: row.get(k) for k in visible_cols if k in row}
            for row in matched_dicts[:eff_limit]
        ]
        return {
            "dataset_id": ds.dataset_id,
            "chart_type": norm_type,
            "x_field": x_col,
            "y_field": y_col,
            "aggregation": norm_agg,
            "total_matched_rows": total_matched,
            "columns": visible_cols,
            "rows": table_rows,
            "series": [],
        }

    if norm_type == "scatter":
        y_target = y_col or x_col
        points = []
        for row in matched_dicts[:eff_limit]:
            try:
                xv = float(row.get(x_col))
                yv = float(row.get(y_target))
                if math.isfinite(xv) and math.isfinite(yv):
                    points.append(
                        {
                            "x": round(xv, 4),
                            "y": round(yv, 4),
                            "group": str(row.get(grp_col)) if grp_col and row.get(grp_col) is not None else "default",
                        }
                    )
            except (TypeError, ValueError):
                continue
        return {
            "dataset_id": ds.dataset_id,
            "chart_type": norm_type,
            "x_field": x_col,
            "y_field": y_target,
            "aggregation": norm_agg,
            "group_by_field": grp_col,
            "total_matched_rows": total_matched,
            "points": points,
            "series": [],
        }

    if norm_type == "histogram":
        target_col = y_col or x_col
        vals: list[float] = []
        for row in matched_dicts:
            try:
                nv = float(row.get(target_col))
                if math.isfinite(nv):
                    vals.append(nv)
            except (TypeError, ValueError):
                continue
        if not vals:
            return {
                "dataset_id": ds.dataset_id,
                "chart_type": norm_type,
                "x_field": target_col,
                "y_field": "COUNT",
                "aggregation": "COUNT",
                "total_matched_rows": total_matched,
                "series": [],
            }
        min_v, max_v = min(vals), max(vals)
        bin_count = min(10, max(1, len(set(vals))))
        if math.isclose(min_v, max_v):
            series = [{"x": str(round(min_v, 2)), "y": float(len(vals)), "count": len(vals)}]
        else:
            step = (max_v - min_v) / bin_count
            counts = [0] * bin_count
            for v in vals:
                idx = min(bin_count - 1, max(0, int((v - min_v) / step)))
                counts[idx] += 1
            series = [
                {
                    "x": f"{round(min_v + i * step, 1)}..{round(min_v + (i + 1) * step, 1)}",
                    "y": float(counts[i]),
                    "count": counts[i],
                }
                for i in range(bin_count)
            ]
        return {
            "dataset_id": ds.dataset_id,
            "chart_type": norm_type,
            "x_field": target_col,
            "y_field": "COUNT",
            "aggregation": "COUNT",
            "total_matched_rows": total_matched,
            "series": series,
        }

    if norm_type == "kpi":
        vals = []
        if y_col:
            for row in matched_dicts:
                try:
                    nv = float(row.get(y_col))
                    if math.isfinite(nv):
                        vals.append(nv)
                except (TypeError, ValueError):
                    continue
        agg_val = _aggregate_values(vals, total_matched, norm_agg)
        return {
            "dataset_id": ds.dataset_id,
            "chart_type": norm_type,
            "x_field": x_col,
            "y_field": y_col,
            "aggregation": norm_agg,
            "total_matched_rows": total_matched,
            "kpi_card": {
                "label": f"{norm_agg}({y_col or x_col})",
                "value": agg_val,
                "matched_rows": total_matched,
            },
            "series": [],
        }

    # Grouped aggregation: bar, line, area, pie, donut
    buckets: dict[tuple[str, str], dict[str, Any]] = {}
    for row in matched_dicts:
        x_raw = row.get(x_col)
        x_key = "(missing)" if x_raw is None or str(x_raw).strip() == "" else str(x_raw)
        g_key = str(row.get(grp_col)) if grp_col and row.get(grp_col) is not None else "all"
        entry = buckets.setdefault((x_key, g_key), {"x": x_key, "group": g_key, "values": [], "count": 0})
        entry["count"] += 1
        if y_col:
            try:
                nv = float(row.get(y_col))
                if math.isfinite(nv):
                    entry["values"].append(nv)
            except (TypeError, ValueError):
                pass

    series = [
        {
            "x": item["x"],
            "group": item["group"],
            "y": _aggregate_values(item["values"], item["count"], norm_agg),
            "count": item["count"],
        }
        for item in buckets.values()
    ]
    if norm_type in {"line", "area"}:
        series.sort(key=lambda s: s["x"])
    else:
        series.sort(key=lambda s: (-s["y"], s["x"]))

    return {
        "dataset_id": ds.dataset_id,
        "chart_type": norm_type,
        "x_field": x_col,
        "y_field": y_col or "COUNT",
        "aggregation": norm_agg,
        "group_by_field": grp_col,
        "total_matched_rows": total_matched,
        "series": series[:eff_limit],
    }


def _norm_canonical_currency(value: Any, *, allow_none: bool = False) -> str | None:
    if value is None or str(value).strip() == "":
        if allow_none:
            return None
        return "INR"
    cur = str(value).strip().upper()
    if not _CURRENCY_ISO_RE.match(cur):
        raise BIValidationError(f"Invalid ISO-4217 currency code: {value!r}")
    return cur


def _parse_canonical_filters(
    filters: Any,
    *,
    allowed_fields: set[str],
    default_currency: str | None = None,
) -> tuple[list[dict[str, Any]], str]:
    parsed: list[dict[str, Any]] = []
    explicit_cur: str | None = _norm_canonical_currency(default_currency, allow_none=True)

    if isinstance(filters, dict):
        items = [{"field": k, "op": "eq", "value": v} for k, v in filters.items()]
    elif isinstance(filters, list):
        items = [x for x in filters if isinstance(x, dict)]
    elif filters is None:
        items = []
    else:
        raise BIValidationError("filters must be an object or array of filter rules.")

    for item in items:
        field = str(item.get("field") or "").strip()
        op = str(item.get("op") or "eq").strip().lower()
        val = item.get("value")
        if not field:
            raise BIValidationError("Canonical filter 'field' cannot be empty.")
        if field.lower() in _PII_FORBIDDEN_CANONICAL_FIELDS:
            raise BIForbiddenError(f"PII field '{field}' is prohibited in canonical chart filters.")
        if op not in VALID_FILTER_OPS:
            raise BIValidationError(f"Unsupported filter operator: {op!r}")
        if field == "currency":
            if op != "eq" or isinstance(val, list):
                raise BIValidationError("Canonical charts require single-currency isolation (currency op must be 'eq').")
            cur = _norm_canonical_currency(val, allow_none=False)
            assert cur is not None
            if explicit_cur is not None and cur != explicit_cur:
                raise BIValidationError(f"Conflicting currencies in chart request: {explicit_cur} vs {cur}.")
            explicit_cur = cur
            continue
        if field not in allowed_fields:
            raise BIValidationError(f"Filter field '{field}' is not allowed for this canonical chart metric.")
        parsed.append({"field": field, "op": op, "value": val})

    final_cur = explicit_cur or "INR"
    return parsed, final_cur


def _validate_canonical_chart_inputs(
    *,
    canonical_metric_id: str | None,
    chart_type: str,
    x_field: str | None,
    y_field: str | None,
    aggregation: str | None,
    group_by_field: str | None,
    filters: Any,
    date_from: Any,
    date_to: Any,
    limit_rows: int,
    default_currency: str | None = None,
) -> dict[str, Any]:
    metric_key = str(canonical_metric_id or "").strip()
    spec = _CANONICAL_CHART_CATALOG.get(metric_key)
    if spec is None:
        raise BIValidationError(f"Unknown canonical chart metric: {metric_key!r}")

    norm_type = str(chart_type or spec["default_chart_type"]).strip().lower()
    if norm_type not in VALID_CHART_TYPES or norm_type not in spec["allowed_chart_types"]:
        raise BIValidationError(
            f"Chart type '{norm_type}' is not permitted for metric '{metric_key}'."
        )

    norm_agg = str(aggregation or spec["default_aggregation"]).strip().upper()
    if norm_agg not in VALID_AGGREGATIONS or norm_agg not in spec["allowed_aggregations"]:
        raise BIValidationError(
            f"Aggregation '{norm_agg}' is not permitted for metric '{metric_key}'."
        )

    for cand in (x_field, y_field, group_by_field):
        if isinstance(cand, str) and cand.strip().lower() in _PII_FORBIDDEN_CANONICAL_FIELDS:
            raise BIForbiddenError(f"PII field '{cand.strip()}' cannot be queried in canonical charts.")

    eff_x = str(x_field).strip() if isinstance(x_field, str) and x_field.strip() else spec["default_x_field"]
    if eff_x not in spec["allowed_x_fields"]:
        raise BIValidationError(f"Invalid x_field '{eff_x}' for canonical metric '{metric_key}'.")

    eff_y = str(y_field).strip() if isinstance(y_field, str) and y_field.strip() else spec["default_y_field"]
    if eff_y not in spec["allowed_y_fields"]:
        raise BIValidationError(f"Invalid y_field '{eff_y}' for canonical metric '{metric_key}'.")

    eff_grp = str(group_by_field).strip() if isinstance(group_by_field, str) and group_by_field.strip() else None
    if eff_grp is not None and eff_grp not in spec.get("allowed_group_by_fields", []):
        raise BIValidationError(f"group_by_field '{eff_grp}' is not permitted for canonical metric '{metric_key}'.")

    parsed_filters, clean_currency = _parse_canonical_filters(
        filters,
        allowed_fields=set(spec.get("allowed_filter_fields", [])),
        default_currency=default_currency,
    )

    dt_from = _parse_date_boundary(date_from, end_of_day=False)
    dt_to = _parse_date_boundary(date_to, end_of_day=True)
    d_from = dt_from.date() if dt_from is not None else None
    d_to = dt_to.date() if dt_to is not None else None
    if d_from and d_to:
        if d_from > d_to:
            raise BIValidationError("date_from must be <= date_to.")
        if (d_to - d_from).days + 1 > MAX_CANONICAL_DATE_SPAN_DAYS:
            raise BIValidationError(f"Canonical chart date range cannot exceed {MAX_CANONICAL_DATE_SPAN_DAYS} days.")

    eff_limit = max(1, min(int(limit_rows or 50), MAX_CANONICAL_LIMIT_ROWS))
    return {
        "spec": spec,
        "metric_id": metric_key,
        "chart_type": norm_type,
        "x_field": eff_x,
        "y_field": eff_y,
        "aggregation": norm_agg,
        "group_by_field": eff_grp,
        "filters": parsed_filters,
        "currency": clean_currency,
        "date_from": d_from,
        "date_to": d_to,
        "dt_from": dt_from,
        "dt_to": dt_to,
        "limit_rows": eff_limit,
    }


def _row_matches_canonical_filters(row: dict[str, Any], parsed_filters: list[dict[str, Any]]) -> bool:
    for f in parsed_filters:
        val = row.get(f["field"])
        op = f["op"]
        target = f["value"]
        s_val = "" if val is None else str(val).strip().lower()
        if op == "eq":
            if s_val != str(target or "").strip().lower():
                return False
        elif op == "neq":
            if s_val == str(target or "").strip().lower():
                return False
        elif op == "contains":
            if str(target or "").strip().lower() not in s_val:
                return False
        elif op == "in":
            allowed = {str(x).strip().lower() for x in (target if isinstance(target, list) else [target])}
            if s_val not in allowed:
                return False
        elif op in {"gt", "gte", "lt", "lte"}:
            try:
                nv = float(val)
                nt = float(target)
            except (TypeError, ValueError):
                return False
            if op == "gt" and not (nv > nt):
                return False
            if op == "gte" and not (nv >= nt):
                return False
            if op == "lt" and not (nv < nt):
                return False
            if op == "lte" and not (nv <= nt):
                return False
    return True


def _coerce_canonical_y(val: Any) -> float | None:
    if val is None:
        return None
    try:
        num = float(val)
        return round(num, 4) if math.isfinite(num) else None
    except (TypeError, ValueError):
        return None


def _evaluate_canonical_chart_in_session(
    db,
    *,
    canonical_metric_id: str | None,
    chart_type: str,
    x_field: str | None,
    y_field: str | None,
    aggregation: str | None,
    group_by_field: str | None,
    filters: Any,
    date_from: Any,
    date_to: Any,
    limit_rows: int,
    default_currency: str | None = None,
    query_options: dict[str, Any] | None = None,
    principal: AuthenticatedPrincipal,
) -> dict[str, Any]:
    validated = _validate_canonical_chart_inputs(
        canonical_metric_id=canonical_metric_id,
        chart_type=chart_type,
        x_field=x_field,
        y_field=y_field,
        aggregation=aggregation,
        group_by_field=group_by_field,
        filters=filters,
        date_from=date_from,
        date_to=date_to,
        limit_rows=limit_rows,
        default_currency=default_currency,
    )

    try:
        if db.bind is not None and db.bind.dialect.name == "postgresql":
            db.execute(text("SET LOCAL statement_timeout = '5000'"))
    except Exception:
        pass

    spec = validated["spec"]
    metric_id = validated["metric_id"]
    cur = validated["currency"]
    d_from = validated["date_from"]
    d_to = validated["date_to"]
    eff_x = validated["x_field"]
    eff_y = validated["y_field"]
    eff_limit = validated["limit_rows"]
    norm_type = validated["chart_type"]
    norm_agg = validated["aggregation"]
    pfilters = validated["filters"]
    _ = query_options

    try:
        raw_rows: list[dict[str, Any]] = []
        kpi_value: float | None = None
        kpi_raw: Any = None
        period_start_iso: str | None = d_from.isoformat() if d_from else None
        period_end_iso: str | None = d_to.isoformat() if d_to else None

        if metric_id in {"ecom_daily_revenue_trend", "ecom_daily_cancellation_rate", "ecom_aov_by_channel", "ecom_executive_kpi_card"}:
            res = ecom_analytics_service.get_executive_analytics(
                currency=cur,
                date_from=d_from,
                date_to=d_to,
                principal=principal,
                db=db,
            )
            period_start_iso = res.get("date_from")
            period_end_iso = res.get("date_to")
            if metric_id in {"ecom_daily_revenue_trend", "ecom_daily_cancellation_rate"}:
                raw_rows = list(res.get("daily_trend") or [])
            elif metric_id == "ecom_aov_by_channel":
                raw_rows = list(res.get("channel_breakdown") or [])
            else:
                kpis = res.get("kpis") or {}
                kpi_raw = kpis.get(eff_y)
                kpi_value = _coerce_canonical_y(kpi_raw)
        elif metric_id == "ecom_category_revenue_share":
            res = ecom_analytics_service.get_category_analytics(currency=cur, date_from=d_from, date_to=d_to, db=db)
            period_start_iso = res.get("period_start")
            period_end_iso = res.get("period_end")
            raw_rows = list(res.get("categories") or [])
        elif metric_id == "ecom_top_products_revenue":
            res = ecom_analytics_service.get_product_analytics(
                currency=cur, date_from=d_from, date_to=d_to, limit=eff_limit, page=1, page_size=eff_limit, db=db
            )
            period_start_iso = res.get("period_start")
            period_end_iso = res.get("period_end")
            raw_rows = list(res.get("items") or [])
        elif metric_id == "ecom_region_revenue_breakdown":
            res = ecom_analytics_service.get_geography_analytics(currency=cur, date_from=d_from, date_to=d_to, db=db)
            period_start_iso = res.get("period_start")
            period_end_iso = res.get("period_end")
            raw_rows = list(res.get("regions") or [])
        elif metric_id == "ecom_payment_method_split":
            res = ecom_analytics_service.get_payment_analytics(currency=cur, date_from=d_from, date_to=d_to, db=db)
            period_start_iso = res.get("period_start")
            period_end_iso = res.get("period_end")
            raw_rows = list(res.get("method_breakdown") or [])
        elif metric_id in {"ecom_shipment_sla_status", "ecom_order_sla_phase6_status", "ecom_order_sla_phase5_status"}:
            res = ecom_analytics_service.get_shipment_sla_analytics(currency=cur, date_from=d_from, date_to=d_to, db=db)
            period_start_iso = res.get("period_start")
            period_end_iso = res.get("period_end")
            if metric_id == "ecom_shipment_sla_status":
                buckets = (res.get("shipment_sla_phase6_qualifying_purchases") or {}).get("buckets") or {}
                raw_rows = [{"sla_bucket": k, "shipments_count": int(v)} for k, v in buckets.items()]
            elif metric_id == "ecom_order_sla_phase6_status":
                buckets = (res.get("order_sla_phase6_qualifying_purchases") or {}).get("buckets") or {}
                raw_rows = [{"order_sla_bucket": k, "orders_count": int(v)} for k, v in buckets.items()]
            else:
                buckets = (res.get("order_sla_phase5_qualifying_orders") or {}).get("buckets") or {}
                raw_rows = [{"order_sla_bucket": k, "orders_count": int(v)} for k, v in buckets.items()]
        elif metric_id == "ecom_customer_cohort_retention":
            res = ecom_analytics_service.get_customer_analytics(
                currency=cur, date_from=d_from, date_to=d_to, principal=principal, db=db
            )
            period_start_iso = res.get("period_start")
            period_end_iso = res.get("period_end")
            for c_row in res.get("monthly_cohort_retention") or []:
                ret = list(c_row.get("retention") or [])
                m1 = ret[1]["retention_pct"] if len(ret) > 1 else None
                raw_rows.append(
                    {
                        "cohort_month": c_row.get("cohort_month"),
                        "cohort_size": c_row.get("cohort_size"),
                        "retention_pct": m1,
                    }
                )
    except ecom_analytics_service.EcomAnalyticsValidationError as exc:
        raise BIValidationError(str(exc)) from exc

    if norm_type == "kpi":
        return {
            "source_kind": "canonical_ecom",
            "canonical_metric_id": metric_id,
            "dataset_id": None,
            "currency": cur,
            "population_label": spec["population_label"],
            "period_start": period_start_iso,
            "period_end": period_end_iso,
            "chart_type": norm_type,
            "x_field": eff_x,
            "y_field": eff_y,
            "aggregation": norm_agg,
            "total_matched_rows": 1 if kpi_value is not None else 0,
            "kpi_card": {
                "label": f"{eff_y} ({cur})",
                "value": kpi_value,
                "raw_value": kpi_raw,
                "data_status": "available" if kpi_value is not None else "unavailable_null",
            },
            "series": [],
        }

    filtered = [r for r in raw_rows if _row_matches_canonical_filters(r, pfilters)]
    if norm_type == "table":
        if not filtered:
            return {
                "source_kind": "canonical_ecom",
                "canonical_metric_id": metric_id,
                "dataset_id": None,
                "currency": cur,
                "population_label": spec["population_label"],
                "period_start": period_start_iso,
                "period_end": period_end_iso,
                "chart_type": norm_type,
                "x_field": eff_x,
                "y_field": eff_y,
                "aggregation": norm_agg,
                "total_matched_rows": 0,
                "columns": [],
                "rows": [],
                "series": [],
            }
        cols = list(filtered[0].keys())
        return {
            "source_kind": "canonical_ecom",
            "canonical_metric_id": metric_id,
            "dataset_id": None,
            "currency": cur,
            "population_label": spec["population_label"],
            "period_start": period_start_iso,
            "period_end": period_end_iso,
            "chart_type": norm_type,
            "x_field": eff_x,
            "y_field": eff_y,
            "aggregation": norm_agg,
            "total_matched_rows": len(filtered),
            "columns": cols,
            "rows": filtered[:eff_limit],
            "series": [],
        }

    series: list[dict[str, Any]] = []
    for row in filtered[:eff_limit]:
        x_val = row.get(eff_x)
        y_num = _coerce_canonical_y(row.get(eff_y))
        series.append(
            {
                "x": "(missing)" if x_val is None or str(x_val).strip() == "" else str(x_val),
                "group": cur,
                "y": y_num,
                "raw_y": row.get(eff_y),
                "count": 1,
            }
        )

    return {
        "source_kind": "canonical_ecom",
        "canonical_metric_id": metric_id,
        "dataset_id": None,
        "currency": cur,
        "population_label": spec["population_label"],
        "period_start": period_start_iso,
        "period_end": period_end_iso,
        "chart_type": norm_type,
        "x_field": eff_x,
        "y_field": eff_y,
        "aggregation": norm_agg,
        "group_by_field": None,
        "total_matched_rows": len(filtered),
        "series": series,
    }


def query_chart_data(
    *,
    dataset_id: str | None = None,
    source_kind: str = "uploaded_dataset",
    canonical_metric_id: str | None = None,
    chart_type: str,
    x_field: str | None = None,
    y_field: str | None = None,
    aggregation: str | None = None,
    group_by_field: str | None = None,
    filters: Any = None,
    date_field: str | None = None,
    date_from: Any = None,
    date_to: Any = None,
    limit_rows: int = 50,
    include_sensitive: bool = False,
    default_currency: str | None = None,
    query_options: dict[str, Any] | None = None,
    principal: AuthenticatedPrincipal,
) -> dict[str, Any]:
    norm_kind = str(source_kind or "uploaded_dataset").strip().lower()
    if norm_kind not in VALID_CHART_SOURCE_KINDS:
        raise BIValidationError(f"Unsupported chart source_kind: {source_kind!r}")

    db = SessionLocal()
    try:
        if norm_kind == "canonical_ecom":
            if dataset_id:
                raise BIValidationError("dataset_id must not be specified when source_kind is 'canonical_ecom'.")
            return _evaluate_canonical_chart_in_session(
                db,
                canonical_metric_id=canonical_metric_id,
                chart_type=chart_type,
                x_field=x_field,
                y_field=y_field,
                aggregation=aggregation,
                group_by_field=group_by_field,
                filters=filters,
                date_from=date_from,
                date_to=date_to,
                limit_rows=limit_rows,
                default_currency=default_currency,
                query_options=query_options,
                principal=principal,
            )

        if not dataset_id or not str(dataset_id).strip():
            raise BIValidationError("dataset_id is required when source_kind is 'uploaded_dataset'.")
        if not x_field or not str(x_field).strip():
            raise BIValidationError("x_field is required for uploaded_dataset charts.")
        ds = db.query(Dataset).filter(Dataset.dataset_id == dataset_id).first()
        if ds is None:
            raise BINotFoundError(f"Dataset not found: {dataset_id}")
        _ensure_dataset_access(ds, principal)
        out = _evaluate_chart_in_session(
            db,
            ds=ds,
            principal=principal,
            chart_type=chart_type,
            x_field=x_field,
            y_field=y_field,
            aggregation=_evaluate_uploaded_or_default_agg(aggregation),
            group_by_field=group_by_field,
            filters=filters,
            date_field=date_field,
            date_from=date_from,
            date_to=date_to,
            limit_rows=limit_rows,
            include_sensitive=include_sensitive,
        )
        out["source_kind"] = "uploaded_dataset"
        out["canonical_metric_id"] = None
        return out
    finally:
        db.close()


def serialize_chart_config(cfg: SavedChartConfig) -> dict[str, Any]:
    return {
        "chart_id": cfg.chart_id,
        "source_kind": getattr(cfg, "source_kind", None) or "uploaded_dataset",
        "dataset_id": cfg.dataset_id,
        "canonical_metric_id": getattr(cfg, "canonical_metric_id", None),
        "default_currency": getattr(cfg, "default_currency", None),
        "query_options": dict(getattr(cfg, "query_options", None) or {}),
        "title": cfg.title,
        "description": cfg.description,
        "chart_type": cfg.chart_type,
        "x_field": cfg.x_field,
        "y_field": cfg.y_field,
        "aggregation": cfg.aggregation,
        "group_by_field": cfg.group_by_field,
        "filters": list(cfg.filters or []),
        "date_field": cfg.date_field,
        "date_from": _iso_utc(cfg.date_from),
        "date_to": _iso_utc(cfg.date_to),
        "limit_rows": int(cfg.limit_rows),
        "is_pinned_to_dashboard": bool(cfg.is_pinned_to_dashboard),
        "display_order": int(cfg.display_order),
        "owner_id": cfg.owner_id,
        "allowed_roles": list(cfg.allowed_roles or VALID_ROLES),
        "created_at": _iso_utc(cfg.created_at),
        "updated_at": _iso_utc(cfg.updated_at),
    }


def _evaluate_uploaded_or_default_agg(aggregation: str | None) -> str:
    return (aggregation or "COUNT").strip().upper()


def create_saved_chart(
    *,
    dataset_id: str | None = None,
    source_kind: str = "uploaded_dataset",
    canonical_metric_id: str | None = None,
    title: str,
    chart_type: str,
    x_field: str | None = None,
    y_field: str | None = None,
    aggregation: str | None = None,
    group_by_field: str | None = None,
    filters: Any = None,
    date_field: str | None = None,
    date_from: Any = None,
    date_to: Any = None,
    description: str | None = None,
    limit_rows: int = 50,
    is_pinned_to_dashboard: bool = True,
    display_order: int = 0,
    default_currency: str | None = None,
    query_options: dict[str, Any] | None = None,
    principal: AuthenticatedPrincipal,
) -> dict[str, Any]:
    clean_title = (title or "").strip()
    if not clean_title or len(clean_title) > 160:
        raise BIValidationError("Chart title must be 1..160 characters.")
    norm_kind = str(source_kind or "uploaded_dataset").strip().lower()
    if norm_kind not in VALID_CHART_SOURCE_KINDS:
        raise BIValidationError(f"Unsupported chart source_kind: {source_kind!r}")

    db = SessionLocal()
    try:
        now = datetime.now(timezone.utc)
        if norm_kind == "canonical_ecom":
            if dataset_id:
                raise BIValidationError("dataset_id must be omitted when saving a canonical_ecom chart.")
            validated = _validate_canonical_chart_inputs(
                canonical_metric_id=canonical_metric_id,
                chart_type=chart_type,
                x_field=x_field,
                y_field=y_field,
                aggregation=aggregation,
                group_by_field=group_by_field,
                filters=filters,
                date_from=date_from,
                date_to=date_to,
                limit_rows=limit_rows,
                default_currency=default_currency,
            )
            preview = _evaluate_canonical_chart_in_session(
                db,
                canonical_metric_id=validated["metric_id"],
                chart_type=validated["chart_type"],
                x_field=validated["x_field"],
                y_field=validated["y_field"],
                aggregation=validated["aggregation"],
                group_by_field=validated["group_by_field"],
                filters=validated["filters"],
                date_from=date_from,
                date_to=date_to,
                limit_rows=validated["limit_rows"],
                default_currency=validated["currency"],
                query_options=query_options,
                principal=principal,
            )
            cfg = SavedChartConfig(
                chart_id=f"chart-{uuid4().hex[:14]}",
                dataset_id=None,
                source_kind="canonical_ecom",
                canonical_metric_id=validated["metric_id"],
                default_currency=validated["currency"],
                query_options=dict(query_options or {}),
                title=clean_title,
                description=description.strip()[:1000] if isinstance(description, str) and description.strip() else None,
                chart_type=validated["chart_type"],
                x_field=validated["x_field"],
                y_field=validated["y_field"],
                aggregation=validated["aggregation"],
                group_by_field=validated["group_by_field"],
                filters=validated["filters"],
                date_field="order_date",
                date_from=validated["dt_from"],
                date_to=validated["dt_to"],
                limit_rows=validated["limit_rows"],
                is_pinned_to_dashboard=bool(is_pinned_to_dashboard),
                display_order=int(display_order),
                owner_id=principal.reviewer_id,
                allowed_roles=list(VALID_ROLES),
                created_at=now,
                updated_at=now,
            )
            db.add(cfg)
            db.commit()
            db.refresh(cfg)
            out = serialize_chart_config(cfg)
            out["data"] = preview
            return out

        if not dataset_id or not str(dataset_id).strip():
            raise BIValidationError("dataset_id is required when source_kind is 'uploaded_dataset'.")
        if canonical_metric_id:
            raise BIValidationError("canonical_metric_id must be omitted for 'uploaded_dataset' charts.")
        if not x_field or not str(x_field).strip():
            raise BIValidationError("x_field is required for uploaded_dataset charts.")

        ds = db.query(Dataset).filter(Dataset.dataset_id == dataset_id).first()
        if ds is None:
            raise BINotFoundError(f"Dataset not found: {dataset_id}")
        _ensure_dataset_access(ds, principal)

        preview = _evaluate_chart_in_session(
            db,
            ds=ds,
            principal=principal,
            chart_type=chart_type,
            x_field=x_field,
            y_field=y_field,
            aggregation=_evaluate_uploaded_or_default_agg(aggregation),
            group_by_field=group_by_field,
            filters=filters,
            date_field=date_field,
            date_from=date_from,
            date_to=date_to,
            limit_rows=limit_rows,
            include_sensitive=_can_view_sensitive(principal),
        )
        preview["source_kind"] = "uploaded_dataset"
        preview["canonical_metric_id"] = None
        parsed_filters = _parse_filters(filters, _column_map(ds), allow_sensitive=_can_view_sensitive(principal))
        dt_from = _parse_date_boundary(date_from, end_of_day=False)
        dt_to = _parse_date_boundary(date_to, end_of_day=True)

        cfg = SavedChartConfig(
            chart_id=f"chart-{uuid4().hex[:14]}",
            dataset_id=ds.dataset_id,
            source_kind="uploaded_dataset",
            canonical_metric_id=None,
            default_currency=None,
            query_options=dict(query_options or {}),
            title=clean_title,
            description=description.strip()[:1000] if isinstance(description, str) and description.strip() else None,
            chart_type=chart_type.strip().lower(),
            x_field=preview["x_field"],
            y_field=preview.get("y_field") if y_field else None,
            aggregation=_evaluate_uploaded_or_default_agg(aggregation),
            group_by_field=group_by_field.strip() if isinstance(group_by_field, str) and group_by_field.strip() else None,
            filters=parsed_filters,
            date_field=date_field.strip() if isinstance(date_field, str) and date_field.strip() else None,
            date_from=dt_from,
            date_to=dt_to,
            limit_rows=max(1, min(int(limit_rows), MAX_LIMIT_ROWS)),
            is_pinned_to_dashboard=bool(is_pinned_to_dashboard),
            display_order=int(display_order),
            owner_id=principal.reviewer_id,
            allowed_roles=list(ds.allowed_roles or VALID_ROLES),
            created_at=now,
            updated_at=now,
        )
        db.add(cfg)
        db.commit()
        db.refresh(cfg)
        out = serialize_chart_config(cfg)
        out["data"] = preview
        return out
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def list_saved_charts(
    *,
    dataset_id: str | None = None,
    source_kind: str | None = None,
    include_data: bool = True,
    principal: AuthenticatedPrincipal,
) -> dict[str, Any]:
    norm_kind: str | None = None
    if source_kind is not None and str(source_kind).strip():
        norm_kind = str(source_kind).strip().lower()
        if norm_kind not in VALID_CHART_SOURCE_KINDS:
            raise BIValidationError(f"Unsupported chart source_kind filter: {source_kind!r}")

    db = SessionLocal()
    try:
        datasets_by_id = {d.dataset_id: d for d in db.query(Dataset).all()}
        if dataset_id:
            ds = datasets_by_id.get(dataset_id)
            if ds is None:
                raise BINotFoundError(f"Dataset not found: {dataset_id}")
            _ensure_dataset_access(ds, principal)

        q = db.query(SavedChartConfig)
        if dataset_id:
            q = q.filter(SavedChartConfig.dataset_id == dataset_id)
        if norm_kind:
            q = q.filter(SavedChartConfig.source_kind == norm_kind)
        rows = q.order_by(SavedChartConfig.display_order.asc(), SavedChartConfig.created_at.desc()).all()

        items = []
        for cfg in rows:
            cfg_kind = (getattr(cfg, "source_kind", None) or "uploaded_dataset").strip().lower()
            cfg_roles = [str(r).strip().lower() for r in (cfg.allowed_roles or VALID_ROLES)]
            if principal.role not in cfg_roles:
                continue

            if cfg_kind == "canonical_ecom":
                item = serialize_chart_config(cfg)
                if include_data:
                    try:
                        # Execution-time revalidation on persisted canonical chart configs
                        item["data"] = _evaluate_canonical_chart_in_session(
                            db,
                            canonical_metric_id=getattr(cfg, "canonical_metric_id", None),
                            chart_type=cfg.chart_type,
                            x_field=cfg.x_field,
                            y_field=cfg.y_field,
                            aggregation=cfg.aggregation,
                            group_by_field=cfg.group_by_field,
                            filters=cfg.filters,
                            date_from=cfg.date_from,
                            date_to=cfg.date_to,
                            limit_rows=cfg.limit_rows,
                            default_currency=getattr(cfg, "default_currency", None),
                            query_options=getattr(cfg, "query_options", None),
                            principal=principal,
                        )
                    except (BIValidationError, BIForbiddenError) as exc:
                        item["data"] = {"error": str(exc), "series": []}
                items.append(item)
                continue

            ds = datasets_by_id.get(cfg.dataset_id)
            if ds is None:
                continue
            ds_roles = [str(r).strip().lower() for r in (ds.allowed_roles or VALID_ROLES)]
            if principal.role not in ds_roles:
                continue
            item = serialize_chart_config(cfg)
            if include_data:
                try:
                    data_res = _evaluate_chart_in_session(
                        db,
                        ds=ds,
                        principal=principal,
                        chart_type=cfg.chart_type,
                        x_field=cfg.x_field,
                        y_field=cfg.y_field,
                        aggregation=cfg.aggregation,
                        group_by_field=cfg.group_by_field,
                        filters=cfg.filters,
                        date_field=cfg.date_field,
                        date_from=cfg.date_from,
                        date_to=cfg.date_to,
                        limit_rows=cfg.limit_rows,
                        include_sensitive=False,
                    )
                    data_res["source_kind"] = "uploaded_dataset"
                    data_res["canonical_metric_id"] = None
                    item["data"] = data_res
                except (BIValidationError, BIForbiddenError) as exc:
                    item["data"] = {"error": str(exc), "series": []}
            items.append(item)

        return {"total": len(items), "charts": items}
    finally:
        db.close()


def update_saved_chart(
    chart_id: str,
    *,
    updates: dict[str, Any],
    principal: AuthenticatedPrincipal,
) -> dict[str, Any]:
    db = SessionLocal()
    try:
        cfg = db.query(SavedChartConfig).filter(SavedChartConfig.chart_id == chart_id).first()
        if cfg is None:
            raise BINotFoundError(f"Saved chart not found: {chart_id}")
        if cfg.owner_id != principal.reviewer_id and principal.role not in {"admin", "data_steward"}:
            raise BIForbiddenError("Only the chart creator or data steward/admin can modify this chart.")

        cfg_kind = (getattr(cfg, "source_kind", None) or "uploaded_dataset").strip().lower()
        if "source_kind" in updates and updates["source_kind"] is not None:
            req_kind = str(updates["source_kind"]).strip().lower()
            if req_kind != cfg_kind:
                raise BIValidationError("Cannot mutate source_kind of an existing saved chart.")

        next_title = updates.get("title", cfg.title)
        clean_title = str(next_title or "").strip()
        if not clean_title or len(clean_title) > 160:
            raise BIValidationError("Chart title must be 1..160 characters.")
        next_type = updates.get("chart_type", cfg.chart_type)
        next_x = updates.get("x_field", cfg.x_field)
        next_y = updates.get("y_field", cfg.y_field)
        next_agg = updates.get("aggregation", cfg.aggregation)
        next_grp = updates.get("group_by_field", cfg.group_by_field)
        next_filters = updates.get("filters", cfg.filters)
        next_dfrom = updates.get("date_from", cfg.date_from)
        next_dto = updates.get("date_to", cfg.date_to)
        next_limit = updates.get("limit_rows", cfg.limit_rows)

        if cfg_kind == "canonical_ecom":
            next_metric = updates.get("canonical_metric_id", getattr(cfg, "canonical_metric_id", None))
            next_cur = updates.get("default_currency", getattr(cfg, "default_currency", None))
            next_qopts = updates.get("query_options", getattr(cfg, "query_options", None))
            validated = _validate_canonical_chart_inputs(
                canonical_metric_id=next_metric,
                chart_type=str(next_type),
                x_field=next_x,
                y_field=next_y,
                aggregation=str(next_agg),
                group_by_field=next_grp,
                filters=next_filters,
                date_from=next_dfrom,
                date_to=next_dto,
                limit_rows=int(next_limit),
                default_currency=next_cur,
            )
            preview = _evaluate_canonical_chart_in_session(
                db,
                canonical_metric_id=validated["metric_id"],
                chart_type=validated["chart_type"],
                x_field=validated["x_field"],
                y_field=validated["y_field"],
                aggregation=validated["aggregation"],
                group_by_field=validated["group_by_field"],
                filters=validated["filters"],
                date_from=next_dfrom,
                date_to=next_dto,
                limit_rows=validated["limit_rows"],
                default_currency=validated["currency"],
                query_options=next_qopts,
                principal=principal,
            )
            cfg.title = clean_title
            if "description" in updates:
                desc = updates.get("description")
                cfg.description = desc.strip()[:1000] if isinstance(desc, str) and desc.strip() else None
            cfg.canonical_metric_id = validated["metric_id"]
            cfg.default_currency = validated["currency"]
            if "query_options" in updates:
                cfg.query_options = dict(next_qopts or {})
            cfg.chart_type = validated["chart_type"]
            cfg.x_field = validated["x_field"]
            cfg.y_field = validated["y_field"]
            cfg.aggregation = validated["aggregation"]
            cfg.group_by_field = validated["group_by_field"]
            cfg.filters = validated["filters"]
            cfg.date_from = validated["dt_from"]
            cfg.date_to = validated["dt_to"]
            cfg.limit_rows = validated["limit_rows"]
            if "is_pinned_to_dashboard" in updates:
                cfg.is_pinned_to_dashboard = bool(updates["is_pinned_to_dashboard"])
            if "display_order" in updates:
                cfg.display_order = int(updates["display_order"])
            cfg.updated_at = datetime.now(timezone.utc)
            db.commit()
            db.refresh(cfg)
            out = serialize_chart_config(cfg)
            out["data"] = preview
            return out

        ds = db.query(Dataset).filter(Dataset.dataset_id == cfg.dataset_id).first()
        if ds is None:
            raise BINotFoundError(f"Dataset not found: {cfg.dataset_id}")
        _ensure_dataset_access(ds, principal)
        next_dfield = updates.get("date_field", cfg.date_field)

        preview = _evaluate_chart_in_session(
            db,
            ds=ds,
            principal=principal,
            chart_type=next_type,
            x_field=next_x,
            y_field=next_y,
            aggregation=next_agg,
            group_by_field=next_grp,
            filters=next_filters,
            date_field=next_dfield,
            date_from=next_dfrom,
            date_to=next_dto,
            limit_rows=next_limit,
            include_sensitive=_can_view_sensitive(principal),
        )
        preview["source_kind"] = "uploaded_dataset"
        preview["canonical_metric_id"] = None

        cfg.title = clean_title
        if "description" in updates:
            desc = updates.get("description")
            cfg.description = desc.strip()[:1000] if isinstance(desc, str) and desc.strip() else None
        cfg.chart_type = str(next_type).strip().lower()
        cfg.x_field = preview["x_field"]
        cfg.y_field = preview.get("y_field") if next_y else None
        cfg.aggregation = str(next_agg).strip().upper()
        cfg.group_by_field = next_grp.strip() if isinstance(next_grp, str) and next_grp.strip() else None
        cfg.filters = _parse_filters(next_filters, _column_map(ds), allow_sensitive=_can_view_sensitive(principal))
        cfg.date_field = next_dfield.strip() if isinstance(next_dfield, str) and next_dfield.strip() else None
        cfg.date_from = _parse_date_boundary(next_dfrom, end_of_day=False)
        cfg.date_to = _parse_date_boundary(next_dto, end_of_day=True)
        cfg.limit_rows = max(1, min(int(next_limit), MAX_LIMIT_ROWS))
        if "is_pinned_to_dashboard" in updates:
            cfg.is_pinned_to_dashboard = bool(updates["is_pinned_to_dashboard"])
        if "display_order" in updates:
            cfg.display_order = int(updates["display_order"])
        cfg.updated_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(cfg)
        out = serialize_chart_config(cfg)
        out["data"] = preview
        return out
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def delete_saved_chart(chart_id: str, *, principal: AuthenticatedPrincipal) -> dict[str, Any]:
    db = SessionLocal()
    try:
        cfg = db.query(SavedChartConfig).filter(SavedChartConfig.chart_id == chart_id).first()
        if cfg is None:
            raise BINotFoundError(f"Saved chart not found: {chart_id}")
        if cfg.dataset_id:
            ds = db.query(Dataset).filter(Dataset.dataset_id == cfg.dataset_id).first()
            if ds is not None:
                _ensure_dataset_access(ds, principal)
        if cfg.owner_id != principal.reviewer_id and principal.role not in {"admin", "data_steward"}:
            raise BIForbiddenError("Only the chart creator or data steward/admin can remove this chart.")
        db.delete(cfg)
        db.commit()
        return {"deleted": True, "chart_id": chart_id}
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def _build_default_charts(
    db,
    *,
    ds: Dataset,
    principal: AuthenticatedPrincipal,
    date_from: datetime | None,
    date_to: datetime | None,
) -> list[dict[str, Any]]:
    """Build real column-driven default charts strictly from non-sensitive fields."""
    safe_cols = [c for c in (ds.columns_meta or []) if isinstance(c, dict) and not c.get("is_sensitive")]
    if not safe_cols:
        return []

    num_cols = [c["name"] for c in safe_cols if c.get("inferred_type") == "numeric" and not c["name"].lower().endswith("_id") and c["name"].lower() != "id"]
    num_cols.sort(
        key=lambda c: (
            0
            if any(k in c.lower() for k in ("revenue", "sales_amount", "net_sales", "gross_sales", "profit", "amount", "unit_price", "price", "total", "salary", "quantity"))
            else 1,
            c,
        )
    )
    cat_cols = [c["name"] for c in safe_cols if c.get("inferred_type") == "categorical"]
    date_cols = [c["name"] for c in safe_cols if c.get("inferred_type") == "datetime"]

    defaults: list[dict[str, Any]] = []
    if cat_cols:
        y_target = num_cols[0] if num_cols else None
        agg = "SUM" if y_target else "COUNT"
        title = f"{agg}({y_target}) by {cat_cols[0]}" if y_target else f"Records by {cat_cols[0]}"
        res = _evaluate_chart_in_session(
            db,
            ds=ds,
            principal=principal,
            chart_type="bar",
            x_field=cat_cols[0],
            y_field=y_target,
            aggregation=agg,
            date_from=date_from,
            date_to=date_to,
            limit_rows=12,
            include_sensitive=False,
        )
        defaults.append({"title": title, "chart_type": "bar", **res})

    if date_cols and (num_cols or True):
        y_target = num_cols[0] if num_cols else None
        agg = "SUM" if y_target else "COUNT"
        title = f"{agg}({y_target or 'records'}) Over {date_cols[0]}"
        res = _evaluate_chart_in_session(
            db,
            ds=ds,
            principal=principal,
            chart_type="line",
            x_field=date_cols[0],
            y_field=y_target,
            aggregation=agg,
            date_field=date_cols[0],
            date_from=date_from,
            date_to=date_to,
            limit_rows=60,
            include_sensitive=False,
        )
        defaults.append({"title": title, "chart_type": "line", **res})

    if not defaults:
        first_col = safe_cols[0]["name"]
        res = _evaluate_chart_in_session(
            db,
            ds=ds,
            principal=principal,
            chart_type="bar",
            x_field=first_col,
            y_field=None,
            aggregation="COUNT",
            date_from=date_from,
            date_to=date_to,
            limit_rows=12,
            include_sensitive=False,
        )
        defaults.append({"title": f"Record Count by {first_col}", "chart_type": "bar", **res})

    return defaults


def list_authorized_datasets(*, principal: AuthenticatedPrincipal) -> dict[str, Any]:
    db = SessionLocal()
    try:
        rows = db.query(Dataset).filter(Dataset.is_archived.is_(False)).order_by(Dataset.updated_at.desc()).all()
        visible = []
        for ds in rows:
            allowed = [str(r).strip().lower() for r in (ds.allowed_roles or VALID_ROLES)]
            if principal.role in allowed:
                visible.append(bi_ingestion_service.serialize_dataset(ds))
        return {"total": len(visible), "datasets": visible}
    finally:
        db.close()


def get_dataset_detail_and_records(
    dataset_id: str,
    *,
    principal: AuthenticatedPrincipal,
    page: int = 1,
    page_size: int = 50,
    date_from: Any = None,
    date_to: Any = None,
    include_sensitive: bool = False,
) -> dict[str, Any]:
    db = SessionLocal()
    try:
        ds = db.query(Dataset).filter(Dataset.dataset_id == dataset_id).first()
        if ds is None:
            raise BINotFoundError(f"Dataset not found: {dataset_id}")
        _ensure_dataset_access(ds, principal)

        dt_from = _parse_date_boundary(date_from, end_of_day=False)
        dt_to = _parse_date_boundary(date_to, end_of_day=True)
        q = db.query(DatasetRecord).filter(DatasetRecord.dataset_id == dataset_id)
        if dt_from is not None:
            q = q.filter(DatasetRecord.record_date >= dt_from)
        if dt_to is not None:
            q = q.filter(DatasetRecord.record_date <= dt_to)

        eff_page = max(1, int(page))
        eff_size = max(1, min(int(page_size), 200))
        total = q.count()
        rows = (
            q.order_by(DatasetRecord.id.desc())
            .offset((eff_page - 1) * eff_size)
            .limit(eff_size)
            .all()
        )
        allow_sens = bool(include_sensitive and _can_view_sensitive(principal))
        sensitive_cols = {
            str(c["name"])
            for c in (ds.columns_meta or [])
            if isinstance(c, dict) and c.get("is_sensitive")
        }

        masked_rows = []
        for r in rows:
            data = dict(r.row_data or {})
            if not allow_sens and sensitive_cols:
                for sc in sensitive_cols:
                    if sc in data and data[sc] is not None:
                        data[sc] = "[REDACTED]"
            masked_rows.append(
                {
                    "id": r.id,
                    "batch_id": r.batch_id,
                    "row_index": r.row_index,
                    "record_date": _iso_utc(r.record_date),
                    "data": data,
                }
            )

        return {
            "dataset": bi_ingestion_service.serialize_dataset(ds),
            "sensitive_columns_redacted": bool(sensitive_cols) and not allow_sens,
            "total": total,
            "page": eff_page,
            "page_size": eff_size,
            "records": masked_rows,
        }
    finally:
        db.close()


def get_bi_overview(
    *,
    dataset_id: str | None = None,
    date_from: Any = None,
    date_to: Any = None,
    principal: AuthenticatedPrincipal,
) -> dict[str, Any]:
    """Return real database BI overview KPIs, dataset list, batch health, and default charts."""
    db = SessionLocal()
    try:
        dt_from = _parse_date_boundary(date_from, end_of_day=False)
        dt_to = _parse_date_boundary(date_to, end_of_day=True)

        all_ds = [
            d
            for d in db.query(Dataset).filter(Dataset.is_archived.is_(False)).order_by(Dataset.updated_at.desc()).all()
            if principal.role in [str(r).strip().lower() for r in (d.allowed_roles or VALID_ROLES)]
        ]
        if not all_ds:
            return {
                "has_data": False,
                "kpis": {
                    "total_records": 0,
                    "total_datasets": 0,
                    "latest_ingestion_date": None,
                    "data_quality_score": None,
                    "missing_records": 0,
                    "missing_value_pct": 0.0,
                    "duplicate_records": 0,
                    "recent_processing_status": "no_data",
                },
                "datasets": [],
                "selected_dataset": None,
                "recent_batches": [],
                "default_charts": [],
                "saved_charts": [],
            }

        selected_ds = None
        if dataset_id:
            selected_ds = db.query(Dataset).filter(Dataset.dataset_id == dataset_id).first()
            if selected_ds is None:
                raise BINotFoundError(f"Dataset not found: {dataset_id}")
            _ensure_dataset_access(selected_ds, principal)
        else:
            selected_ds = all_ds[0]

        visible_ids = [d.dataset_id for d in all_ds]
        rec_q = db.query(func.count(DatasetRecord.id)).filter(DatasetRecord.dataset_id.in_(visible_ids))
        if dt_from is not None:
            rec_q = rec_q.filter(DatasetRecord.record_date >= dt_from)
        if dt_to is not None:
            rec_q = rec_q.filter(DatasetRecord.record_date <= dt_to)
        total_records = int(rec_q.scalar() or 0)

        batch_q = db.query(IngestionBatch).filter(IngestionBatch.dataset_id.in_(visible_ids))
        if dt_from is not None:
            batch_q = batch_q.filter(IngestionBatch.created_at >= dt_from)
        if dt_to is not None:
            batch_q = batch_q.filter(IngestionBatch.created_at <= dt_to)
        batches = batch_q.order_by(IngestionBatch.created_at.desc(), IngestionBatch.id.desc()).limit(25).all()

        latest_date = _iso_utc(batches[0].completed_at or batches[0].created_at) if batches else _iso_utc(selected_ds.updated_at)
        recent_status = batches[0].status if batches else "no_batches"

        # Aggregate quality/missing/duplicate metrics from the latest batch per visible dataset
        # so re-ingestion or batch retries do not double-count current catalog state.
        latest_batch_per_ds: dict[str, IngestionBatch] = {}
        for b in batches:
            if b.dataset_id not in latest_batch_per_ds:
                latest_batch_per_ds[b.dataset_id] = b
        latest_batches = list(latest_batch_per_ds.values())

        q_scores = [float(b.quality_score) for b in latest_batches if b.quality_score is not None]
        avg_quality = round(sum(q_scores) / len(q_scores), 2) if q_scores else selected_ds.latest_quality_score
        dup_sum = sum(int(b.duplicate_rows) for b in latest_batches)
        quarantined_sum = sum(int(b.quarantined_rows) for b in latest_batches)
        received_sum = sum(int(b.total_rows) for b in latest_batches)
        missing_cells_sum = sum(int(b.missing_cell_count) for b in latest_batches)
        total_cells_sum = max(
            1,
            sum(
                int(b.total_rows) * max(1, len((b.schema_meta or {}).get("columns_meta") or [1]))
                for b in latest_batches
            ),
        )
        missing_pct = round((missing_cells_sum / total_cells_sum) * 100.0, 2) if latest_batches else 0.0

        sel_rec_q = db.query(func.count(DatasetRecord.id)).filter(DatasetRecord.dataset_id == selected_ds.dataset_id)
        if dt_from is not None:
            sel_rec_q = sel_rec_q.filter(DatasetRecord.record_date >= dt_from)
        if dt_to is not None:
            sel_rec_q = sel_rec_q.filter(DatasetRecord.record_date <= dt_to)
        selected_total_records = int(sel_rec_q.scalar() or 0)

        ds_batches = [
            bi_ingestion_service.serialize_batch(b)
            for b in batches
            if b.dataset_id == selected_ds.dataset_id
        ][:10]

        default_charts = _build_default_charts(
            db,
            ds=selected_ds,
            principal=principal,
            date_from=dt_from,
            date_to=dt_to,
        )

        saved_cfg_rows = (
            db.query(SavedChartConfig)
            .filter(
                SavedChartConfig.dataset_id == selected_ds.dataset_id,
                SavedChartConfig.is_pinned_to_dashboard.is_(True),
            )
            .order_by(SavedChartConfig.display_order.asc(), SavedChartConfig.created_at.desc())
            .all()
        )
        saved_charts = []
        for sc in saved_cfg_rows:
            if principal.role not in [str(r).strip().lower() for r in (sc.allowed_roles or VALID_ROLES)]:
                continue
            item = serialize_chart_config(sc)
            try:
                item["data"] = _evaluate_chart_in_session(
                    db,
                    ds=selected_ds,
                    principal=principal,
                    chart_type=sc.chart_type,
                    x_field=sc.x_field,
                    y_field=sc.y_field,
                    aggregation=sc.aggregation,
                    group_by_field=sc.group_by_field,
                    filters=sc.filters,
                    date_field=sc.date_field,
                    date_from=sc.date_from,
                    date_to=sc.date_to,
                    limit_rows=sc.limit_rows,
                    include_sensitive=False,
                )
            except (BIValidationError, BIForbiddenError) as exc:
                item["data"] = {"error": str(exc), "series": []}
            saved_charts.append(item)

        return {
            "has_data": True,
            "kpis": {
                "total_records": total_records,
                "selected_dataset_records": selected_total_records,
                "total_datasets": len(all_ds),
                "latest_ingestion_date": latest_date,
                "data_quality_score": avg_quality,
                "missing_records": missing_cells_sum,
                "missing_cell_count": missing_cells_sum,
                "missing_value_pct": missing_pct,
                "quarantined_records": quarantined_sum,
                "received_records_latest_batches": received_sum,
                "duplicate_records": dup_sum,
                "historical_runs_count": len(batches),
                "recent_processing_status": recent_status,
            },
            "datasets": [bi_ingestion_service.serialize_dataset(d) for d in all_ds],
            "selected_dataset": bi_ingestion_service.serialize_dataset(selected_ds),
            "recent_batches": ds_batches,
            "default_charts": default_charts,
            "saved_charts": saved_charts,
        }
    finally:
        db.close()
