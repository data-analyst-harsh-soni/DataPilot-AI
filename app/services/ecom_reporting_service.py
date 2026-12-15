from __future__ import annotations

import csv
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
import hashlib
import io
import json
import math
from pathlib import Path
import re
from typing import Any
from uuid import uuid4

from sqlalchemy.orm import sessionmaker

from app.core.auth import ROLE_PERMISSIONS, AuthenticatedPrincipal
from app.database import engine
from app.models import (
    DailySalesSummary,
    EcomCategory,
    EcomCustomer,
    EcomInventory,
    EcomOrder,
    EcomOrderItem,
    EcomPayment,
    EcomProduct,
    MonthlySalesSummary,
    ReportHistory,
    ReturnsFeedCoverage,
    WeeklySalesSummary,
)
from app.services import ecom_aggregation_service, ecom_analytics_service, ecom_export_service
from app.services.bi_insights_service import _safe_csv_cell
from app.services.failure_analyzer import sanitize_error_summary
from app.services.notification_service import emit_alert_event_safe
from app.services.storage_backend import (
    LocalFilesystemStorageBackend,
    StorageSecurityError,
    default_storage_roots,
)


SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)

VALID_REPORT_TYPES = {"daily", "weekly", "monthly"}
VALID_REPORT_TRIGGERS = {"scheduled", "manual_admin", "post_ingest", "recalculation"}
VALID_EXPORT_FORMATS = {"json", "csv", "markdown", "xlsx", "pdf"}
_CANCELLED_ORDER_STATUSES = {"cancelled", "canceled"}
_CONFIRMED_PAYMENT_STATUSES = {"completed", "paid", "settled", "captured"}
_STALE_INVENTORY_DAYS = 7
_STALE_INFLIGHT_SECONDS = 300
_ZSCORE_THRESHOLD = 2.0
_PCT_SWING_THRESHOLD = 35.0


class EcomReportingValidationError(ValueError):
    """Raised when report generation/query inputs are invalid."""


class EcomReportingNotFoundError(LookupError):
    """Raised when a report or underlying summary period cannot be found."""


class EcomReportingConflictError(RuntimeError):
    """Raised when an overlapping report generation is already actively running."""


class EcomReportingSecurityError(PermissionError):
    """Raised when a report export path violates containment or symlink safety."""


class EcomReportingDependencyError(RuntimeError):
    """Raised when an optional export backend dependency (e.g. reportlab for PDF) is missing."""


def _can_view_sensitive_principal(principal: AuthenticatedPrincipal | None) -> bool:
    return bool(principal and "view_sensitive_columns" in ROLE_PERMISSIONS.get(principal.role, set()))


def _build_analytics_bundle_for_report(
    db,
    *,
    currency: str,
    p_start: date,
    p_end: date,
    principal: AuthenticatedPrincipal | None = None,
) -> dict[str, Any]:
    span_days = (p_end - p_start).days + 1
    if span_days > ecom_analytics_service.MAX_ANALYTICS_SPAN_DAYS:
        return {}
    try:
        return {
            "executive": ecom_analytics_service.get_executive_analytics(
                currency=currency, date_from=p_start, date_to=p_end, principal=principal, db=db
            ),
            "customers": ecom_analytics_service.get_customer_analytics(
                currency=currency, date_from=p_start, date_to=p_end, principal=principal, db=db
            ),
            "products": ecom_analytics_service.get_product_analytics(
                currency=currency, date_from=p_start, date_to=p_end, limit=50, page=1, page_size=50, db=db
            ),
            "categories": ecom_analytics_service.get_category_analytics(
                currency=currency, date_from=p_start, date_to=p_end, db=db
            ),
            "geography": ecom_analytics_service.get_geography_analytics(
                currency=currency, date_from=p_start, date_to=p_end, db=db
            ),
            "payments": ecom_analytics_service.get_payment_analytics(
                currency=currency, date_from=p_start, date_to=p_end, db=db
            ),
            "operations": ecom_analytics_service.get_shipment_sla_analytics(
                currency=currency, date_from=p_start, date_to=p_end, db=db
            ),
        }
    except Exception:
        return {}


def _export_storage() -> tuple[Path, LocalFilesystemStorageBackend]:
    root = (default_storage_roots()["processed_data"].parent / "exports").resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root, LocalFilesystemStorageBackend(allowed_roots=[root])


def _resolve_period_spec(
    *,
    report_type: str,
    period_date: date | None = None,
    period_key: str | None = None,
) -> tuple[str, str, date, date]:
    rtype = (report_type or "").strip().lower()
    if rtype not in VALID_REPORT_TYPES:
        raise EcomReportingValidationError(f"Unsupported report_type '{report_type}'. Expected daily, weekly, or monthly.")

    ist_today = datetime.now(ecom_aggregation_service.IST_TZ).date()
    if period_key and period_key.strip():
        pk = period_key.strip()
        if rtype == "daily":
            try:
                d = date.fromisoformat(pk)
            except ValueError as exc:
                raise EcomReportingValidationError(f"Invalid daily period_key '{pk}'; expected YYYY-MM-DD.") from exc
            return rtype, d.isoformat(), d, d
        if rtype == "weekly":
            m = re.fullmatch(r"^(\d{4})-W(\d{2})$", pk)
            if not m:
                raise EcomReportingValidationError(f"Invalid weekly period_key '{pk}'; expected YYYY-Www.")
            yr, wk = int(m.group(1)), int(m.group(2))
            try:
                mon = date.fromisocalendar(yr, wk, 1)
            except ValueError as exc:
                raise EcomReportingValidationError(f"Invalid ISO year-week '{pk}'.") from exc
            sun = mon + timedelta(days=6)
            return rtype, pk, mon, sun
        m = re.fullmatch(r"^(\d{4})-(\d{2})$", pk)
        if not m:
            raise EcomReportingValidationError(f"Invalid monthly period_key '{pk}'; expected YYYY-MM.")
        yr, mo = int(m.group(1)), int(m.group(2))
        try:
            anchor = date(yr, mo, 1)
        except ValueError as exc:
            raise EcomReportingValidationError(f"Invalid month '{pk}'.") from exc
        ms, me, mk = ecom_aggregation_service.month_bounds_ist(anchor)
        return rtype, mk, ms, me

    ref = period_date or ist_today
    if rtype == "daily":
        return rtype, ref.isoformat(), ref, ref
    if rtype == "weekly":
        mon, sun, iso_yw = ecom_aggregation_service.week_bounds_ist(ref)
        return rtype, iso_yw, mon, sun
    ms, me, mk = ecom_aggregation_service.month_bounds_ist(ref)
    return rtype, mk, ms, me


def _num(val: Any) -> float | None:
    if val is None:
        return None
    if isinstance(val, Decimal):
        return float(val)
    return float(val)


def _fetch_period_row_and_priors(
    db,
    *,
    report_type: str,
    period_key: str,
    period_start: date,
    currency: str,
    limit_priors: int = 14,
) -> tuple[Any | None, list[Any]]:
    if report_type == "daily":
        curr = (
            db.query(DailySalesSummary)
            .filter(DailySalesSummary.summary_date == period_start, DailySalesSummary.currency == currency)
            .first()
        )
        priors = (
            db.query(DailySalesSummary)
            .filter(DailySalesSummary.currency == currency, DailySalesSummary.summary_date < period_start)
            .order_by(DailySalesSummary.summary_date.desc())
            .limit(limit_priors)
            .all()
        )
        return curr, priors
    if report_type == "weekly":
        curr = (
            db.query(WeeklySalesSummary)
            .filter(WeeklySalesSummary.week_start_date == period_start, WeeklySalesSummary.currency == currency)
            .first()
        )
        priors = (
            db.query(WeeklySalesSummary)
            .filter(WeeklySalesSummary.currency == currency, WeeklySalesSummary.week_start_date < period_start)
            .order_by(WeeklySalesSummary.week_start_date.desc())
            .limit(limit_priors)
            .all()
        )
        return curr, priors
    curr = (
        db.query(MonthlySalesSummary)
        .filter(MonthlySalesSummary.month_key == period_key, MonthlySalesSummary.currency == currency)
        .first()
    )
    priors = (
        db.query(MonthlySalesSummary)
        .filter(MonthlySalesSummary.currency == currency, MonthlySalesSummary.month_start_date < period_start)
        .order_by(MonthlySalesSummary.month_start_date.desc())
        .limit(limit_priors)
        .all()
    )
    return curr, priors


def _analyze_inventory_atp(db, *, currency: str, reference_utc: datetime) -> dict[str, Any]:
    """Evaluate active SKU ATP (stock_on_hand - reserved_qty) with explicit stale-snapshot flagging."""
    rows = (
        db.query(EcomInventory, EcomProduct)
        .join(EcomProduct, EcomInventory.product_id == EcomProduct.product_id)
        .filter(EcomProduct.is_active.is_(True), EcomInventory.currency == currency)
        .all()
    )
    if not rows:
        # Also include active SKUs whose product currency matches even if warehouse inventory used base currency
        rows = (
            db.query(EcomInventory, EcomProduct)
            .join(EcomProduct, EcomInventory.product_id == EcomProduct.product_id)
            .filter(EcomProduct.is_active.is_(True), EcomProduct.currency == currency)
            .all()
        )

    latest_by_key: dict[tuple[str, str], tuple[EcomInventory, EcomProduct]] = {}
    for inv, prod in rows:
        key = (inv.product_id, inv.warehouse_code or "DEFAULT")
        existing = latest_by_key.get(key)
        if existing is None:
            latest_by_key[key] = (inv, prod)
        else:
            prev_inv = existing[0]
            inv_snap = ecom_aggregation_service._max_ts(inv.snapshot_at, inv.updated_at)
            prev_snap = ecom_aggregation_service._max_ts(prev_inv.snapshot_at, prev_inv.updated_at)
            if inv_snap is not None and (prev_snap is None or inv_snap > prev_snap):
                latest_by_key[key] = (inv, prod)

    low_stock: list[dict[str, Any]] = []
    oversell_risks: list[dict[str, Any]] = []
    stale_snapshots: list[dict[str, Any]] = []
    total_checked = 0

    for (_, _), (inv, prod) in sorted(latest_by_key.items()):
        total_checked += 1
        stock = int(inv.stock_on_hand or 0)
        reserved = int(inv.reserved_qty or 0)
        reorder = int(inv.reorder_level or 0)
        atp = stock - reserved
        snap_ts = inv.snapshot_at
        if snap_ts is not None and snap_ts.tzinfo is None:
            snap_ts = snap_ts.replace(tzinfo=timezone.utc)
        age_days = round((reference_utc - snap_ts).total_seconds() / 86400.0, 2) if snap_ts else None
        is_stale_snap = bool(age_days is not None and age_days > _STALE_INVENTORY_DAYS)
        item = {
            "product_id": prod.product_id,
            "sku": prod.sku,
            "product_name": prod.product_name,
            "warehouse_code": inv.warehouse_code,
            "stock_on_hand": stock,
            "reserved_qty": reserved,
            "available_to_promise": atp,
            "reorder_level": reorder,
            "snapshot_at": ecom_aggregation_service._utc_iso(snap_ts),
            "snapshot_age_days": age_days,
            "is_stale_snapshot": is_stale_snap,
        }
        if is_stale_snap:
            stale_snapshots.append(item)
        if atp < 0:
            oversell_risks.append(item)
        elif atp <= reorder:
            low_stock.append(item)

    return {
        "checked_sku_warehouse_count": total_checked,
        "oversell_risks": oversell_risks,
        "low_stock_items": low_stock,
        "stale_snapshots": stale_snapshots,
    }


def _detect_metric_anomalies(curr, priors: list[Any], *, report_type: str) -> list[dict[str, Any]]:
    """Run deterministic DoD/WoW/MoM + trailing 14-period Z-score anomaly checks."""
    anomalies: list[dict[str, Any]] = []
    if curr is None:
        return anomalies

    prev = priors[0] if priors else None
    metric_specs = [
        ("net_revenue", "Net Revenue", True),
        ("net_revenue_after_refunds", "Net Revenue After Refunds", True),
        ("net_profit", "Net Profit", True),
        ("qualifying_orders", "Qualifying Orders", False),
        ("refund_amount", "Settled Refunds", True),
    ]
    for field, label, _is_money in metric_specs:
        c_raw = getattr(curr, field, None)
        if c_raw is None:
            continue
        c_val = float(c_raw)
        hist_vals = [float(getattr(p, field)) for p in priors if getattr(p, field, None) is not None]
        z_score: float | None = None
        baseline_mean: float | None = None
        if len(hist_vals) >= 3:
            baseline_mean = sum(hist_vals) / len(hist_vals)
            var = sum((x - baseline_mean) ** 2 for x in hist_vals) / len(hist_vals)
            stdev = math.sqrt(var)
            if stdev > 1e-9:
                z_score = round((c_val - baseline_mean) / stdev, 2)

        pct_delta: float | None = None
        p_raw = getattr(prev, field, None) if prev is not None else None
        if p_raw is not None:
            pct_delta, _ = ecom_aggregation_service.compute_pct_delta(
                ecom_aggregation_service._to_dec(c_raw),
                ecom_aggregation_service._to_dec(p_raw),
            )

        is_z_anom = z_score is not None and abs(z_score) >= _ZSCORE_THRESHOLD
        is_pct_anom = pct_delta is not None and abs(pct_delta) >= _PCT_SWING_THRESHOLD
        if is_z_anom or is_pct_anom:
            direction = (
                "spike"
                if ((z_score is not None and z_score > 0) or (pct_delta is not None and pct_delta > 0))
                else "drop"
            )
            if field in {"net_revenue", "net_revenue_after_refunds", "net_profit", "qualifying_orders"} and direction == "drop":
                sev = "critical" if ((z_score is not None and abs(z_score) >= 3.0) or (pct_delta is not None and pct_delta <= -50.0)) else "high"
            elif field == "refund_amount" and direction == "spike":
                sev = "critical" if ((z_score is not None and abs(z_score) >= 3.0) or (pct_delta is not None and pct_delta >= 75.0)) else "high"
            else:
                sev = "high" if (z_score is not None and abs(z_score) >= 2.5) else "medium"

            anomalies.append(
                {
                    "metric": field,
                    "label": label,
                    "direction": direction,
                    "severity": sev,
                    "current_value": round(c_val, 2),
                    "baseline_mean": round(baseline_mean, 2) if baseline_mean is not None else None,
                    "prior_value": round(float(p_raw), 2) if p_raw is not None else None,
                    "z_score": z_score,
                    "pct_delta": pct_delta,
                    "baseline_periods_count": len(hist_vals),
                    "comparison_granularity": report_type,
                }
            )

    # Cancellation rate spike check
    c_cancel = float(curr.cancellation_rate or 0.0)
    p_cancel = float(prev.cancellation_rate or 0.0) if prev is not None else None
    hist_cancel = [float(p.cancellation_rate or 0.0) for p in priors]
    cancel_z: float | None = None
    if len(hist_cancel) >= 3:
        m_c = sum(hist_cancel) / len(hist_cancel)
        sd_c = math.sqrt(sum((x - m_c) ** 2 for x in hist_cancel) / len(hist_cancel))
        if sd_c > 1e-9:
            cancel_z = round((c_cancel - m_c) / sd_c, 2)
    if (c_cancel >= 0.15 and p_cancel is not None and (c_cancel - p_cancel) >= 0.08) or (
        cancel_z is not None and cancel_z >= _ZSCORE_THRESHOLD and c_cancel >= 0.12
    ):
        anomalies.append(
            {
                "metric": "cancellation_rate",
                "label": "Cancellation Rate",
                "direction": "spike",
                "severity": "high" if c_cancel >= 0.25 or (cancel_z or 0.0) >= 3.0 else "medium",
                "current_value": round(c_cancel, 4),
                "prior_value": round(p_cancel, 4) if p_cancel is not None else None,
                "z_score": cancel_z,
                "pct_delta": round((c_cancel - p_cancel) * 100.0, 2) if p_cancel is not None else None,
                "baseline_periods_count": len(hist_cancel),
                "comparison_granularity": report_type,
            }
        )

    return anomalies


def _query_period_breakdowns(
    db,
    *,
    period_start: date,
    period_end: date,
    currency: str,
) -> dict[str, Any]:
    """Query currency-isolated top products, top customers, and payment mix inside [period_start, period_end]."""
    ts_lo = datetime.combine(period_start - timedelta(days=1), datetime.min.time(), tzinfo=timezone.utc)
    ts_hi = datetime.combine(period_end + timedelta(days=2), datetime.min.time(), tzinfo=timezone.utc)
    orders = (
        db.query(EcomOrder)
        .filter(
            EcomOrder.currency == currency,
            (
                ((EcomOrder.order_date >= period_start - timedelta(days=1)) & (EcomOrder.order_date <= period_end + timedelta(days=1)))
                | (EcomOrder.order_timestamp.isnot(None) & (EcomOrder.order_timestamp >= ts_lo) & (EcomOrder.order_timestamp <= ts_hi))
            ),
        )
        .all()
    )
    qual_orders = [
        o
        for o in orders
        if period_start <= ecom_aggregation_service._effective_order_date(o) <= period_end
        and (o.order_status or "").strip().lower() not in _CANCELLED_ORDER_STATUSES
    ]
    qual_ids = [o.order_id for o in qual_orders]
    cust_spend: dict[str, Decimal] = {}
    cust_cnt: dict[str, int] = {}
    for o in qual_orders:
        if not o.customer_id:
            continue
        cust_cnt[o.customer_id] = cust_cnt.get(o.customer_id, 0) + 1
        nv = ecom_aggregation_service._to_dec(o.net_revenue)
        if nv is not None:
            cust_spend[o.customer_id] = cust_spend.get(o.customer_id, Decimal("0.00")) + nv

    top_cust_rows = []
    if cust_cnt:
        cids = sorted(cust_cnt.keys(), key=lambda c: (cust_spend.get(c, Decimal("0.00")), cust_cnt[c], c), reverse=True)[:5]
        c_names = {
            c.customer_id: c.customer_name
            for c in db.query(EcomCustomer).filter(EcomCustomer.customer_id.in_(cids)).all()
        }
        for cid in cids:
            top_cust_rows.append(
                {
                    "customer_id": cid,
                    "customer_name": c_names.get(cid) or cid,
                    "qualifying_orders": cust_cnt[cid],
                    "net_revenue": float(cust_spend.get(cid, Decimal("0.00"))) if cid in cust_spend else None,
                }
            )

    prod_sales: dict[str, Decimal] = {}
    prod_units: dict[str, int] = {}
    payment_totals: dict[str, Decimal] = {}
    payment_counts: dict[str, int] = {}
    chunk = 500
    for idx in range(0, len(qual_ids), chunk):
        sub_ids = qual_ids[idx : idx + chunk]
        for it in db.query(EcomOrderItem).filter(EcomOrderItem.order_id.in_(sub_ids)).all():
            if it.currency != currency:
                continue
            prod_units[it.product_id] = prod_units.get(it.product_id, 0) + int(it.quantity or 0)
            ls = ecom_aggregation_service._effective_item_field_val(it, "line_sales_amount")
            if ls is not None:
                prod_sales[it.product_id] = prod_sales.get(it.product_id, Decimal("0.00")) + ls
        for pay in db.query(EcomPayment).filter(EcomPayment.order_id.in_(sub_ids)).all():
            if pay.currency != currency:
                continue
            if (pay.payment_status or "").strip().lower() in _CONFIRMED_PAYMENT_STATUSES:
                pm = (pay.payment_method or "Unknown").strip()
                payment_counts[pm] = payment_counts.get(pm, 0) + 1
                pa = ecom_aggregation_service._to_dec(pay.paid_amount)
                if pa is not None:
                    payment_totals[pm] = payment_totals.get(pm, Decimal("0.00")) + pa

    top_products = []
    if prod_units:
        pids = sorted(prod_units.keys(), key=lambda p: (prod_sales.get(p, Decimal("0.00")), prod_units[p], p), reverse=True)[:5]
        p_info = {
            p.product_id: p.product_name
            for p in db.query(EcomProduct).filter(EcomProduct.product_id.in_(pids)).all()
        }
        for pid in pids:
            top_products.append(
                {
                    "product_id": pid,
                    "product_name": p_info.get(pid) or pid,
                    "units_sold": prod_units[pid],
                    "line_sales_amount": float(prod_sales[pid]) if pid in prod_sales else None,
                }
            )

    return {
        "top_products": top_products,
        "top_customers": top_cust_rows,
        "payment_methods": {
            pm: {"count": payment_counts[pm], "paid_amount": float(payment_totals.get(pm, Decimal("0.00")))}
            for pm in sorted(payment_counts.keys())
        },
    }


def _build_report_payloads(
    db,
    *,
    report_type: str,
    period_key: str,
    period_start: date,
    period_end: date,
    currency: str,
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]], int | None]:
    curr, priors = _fetch_period_row_and_priors(
        db,
        report_type=report_type,
        period_key=period_key,
        period_start=period_start,
        currency=currency,
        limit_priors=14,
    )
    if curr is None:
        raise EcomReportingNotFoundError(
            f"No {report_type} summary found for period '{period_key}' ({currency})."
        )

    ser_curr = ecom_aggregation_service._serialize_summary_row(report_type, curr)
    if ser_curr["backfill_required"]:
        raise EcomReportingValidationError(
            f"Historical summary for {report_type} '{period_key}' ({currency}) requires recalculation/backfill first."
        )

    mb = ser_curr.get("metrics_breakdown") or {}
    cov_status = ser_curr.get("returns_coverage_status", "no_returns_feed")
    cov_conflicts = list(mb.get("coverage_conflicts") or [])
    ret_rec = mb.get("return_reconciliation") or {}
    ref_utc = datetime.combine(period_end, datetime.max.time(), tzinfo=ecom_aggregation_service.IST_TZ).astimezone(timezone.utc)

    inv_atp = _analyze_inventory_atp(db, currency=currency, reference_utc=ref_utc)
    anomalies = _detect_metric_anomalies(curr, priors, report_type=report_type)
    period_breakdowns = _query_period_breakdowns(
        db, period_start=period_start, period_end=period_end, currency=currency
    )

    prev = priors[0] if priors else None
    ser_prev = ecom_aggregation_service._serialize_summary_row(report_type, prev) if prev is not None else None

    insights: list[dict[str, Any]] = []

    # 1. Executive Period Performance Summary (strictly NULL-safe)
    rev_str = f"{ser_curr['net_revenue']:.2f} {currency}" if ser_curr["net_revenue"] is not None else f"UNAVAILABLE ({currency})"
    post_ref_str = (
        f"{ser_curr['net_revenue_after_refunds']:.2f} {currency}"
        if ser_curr["net_revenue_after_refunds"] is not None
        else "NULL (returns-feed coverage incomplete)"
    )
    prof_str = f"{ser_curr['net_profit']:.2f} {currency}" if ser_curr["net_profit"] is not None else "NULL (missing cost or returns coverage)"
    insights.append(
        {
            "insight_id": f"ins-{uuid4().hex[:12]}",
            "insight_type": "executive_summary",
            "severity": "info",
            "title": f"{report_type.title()} Performance ({period_key}, {currency})",
            "explanation": (
                f"Qualifying Orders={ser_curr['qualifying_orders']}, Cancelled={ser_curr['cancelled_orders']} "
                f"(Cancellation Rate={ser_curr['cancellation_rate']:.2%}), Pre-Refund Net Revenue={rev_str}, "
                f"Post-Refund Net Revenue={post_ref_str}, Net Profit={prof_str}."
            ),
            "metric": "net_revenue",
            "metric_value": ser_curr["net_revenue"],
            "comparison_period": ser_prev["period_key"] if ser_prev else None,
        }
    )

    # 2. Coverage & Data Completeness Disclosures
    if cov_status in {"no_returns_feed", "partial_historical_coverage"}:
        insights.append(
            {
                "insight_id": f"ins-{uuid4().hex[:12]}",
                "insight_type": "returns_coverage_gap",
                "severity": "medium",
                "title": f"Incomplete Returns-Feed Coverage ({cov_status})",
                "explanation": (
                    f"Returns coverage status for {period_key} ({currency}) is '{cov_status}'. "
                    "Top-level refund_amount, net_revenue_after_refunds, and net_profit remain NULL rather than guessing zero."
                ),
                "metric": "returns_coverage_status",
                "metric_value": None,
                "comparison_period": period_key,
            }
        )
    if cov_conflicts:
        insights.append(
            {
                "insight_id": f"ins-{uuid4().hex[:12]}",
                "insight_type": "returns_coverage_conflict",
                "severity": "high",
                "title": "Conflicting Returns Coverage Declarations Detected",
                "explanation": f"Detected authoritative coverage conflicts for {period_key} ({currency}): {', '.join(cov_conflicts)}.",
                "metric": "coverage_conflicts",
                "metric_value": len(cov_conflicts),
                "comparison_period": period_key,
            }
        )
    cost_meta = mb.get("partial_cost_analytics") or {}
    if cost_meta.get("status") in {"partial", "missing"} and (ser_curr["qualifying_orders"] or 0) > 0:
        insights.append(
            {
                "insight_id": f"ins-{uuid4().hex[:12]}",
                "insight_type": "partial_cost_coverage",
                "severity": "medium",
                "title": "Partial COGS Coverage Preserved Without Zero Substitution",
                "explanation": (
                    f"Cost data covered {cost_meta.get('covered_orders', cost_meta.get('covered_days', 0))} units; "
                    f"partial subset COGS={cost_meta.get('partial_sum')}. Top-level total_cost & profits remain NULL."
                ),
                "metric": "total_cost",
                "metric_value": None,
                "comparison_period": period_key,
            }
        )

    # 3. Statistical & Period-over-Period Anomalies
    for anom in anomalies:
        insights.append(
            {
                "insight_id": f"ins-{uuid4().hex[:12]}",
                "insight_type": "metric_anomaly",
                "severity": anom["severity"],
                "title": f"{anom['label']} {anom['direction'].title()} Detected ({period_key})",
                "explanation": (
                    f"{anom['label']} reached {anom['current_value']} ({currency}); "
                    f"Z-score={anom['z_score']}, period delta={anom['pct_delta']}%."
                ),
                "metric": anom["metric"],
                "metric_value": anom["current_value"],
                "z_score": anom["z_score"],
                "pct_delta": anom["pct_delta"],
                "comparison_period": ser_prev["period_key"] if ser_prev else None,
            }
        )

    # 4. Return Reconciliation Discrepancies
    if ret_rec.get("over_refund_confirmed") or ret_rec.get("suspected_duplicate_refunds"):
        insights.append(
            {
                "insight_id": f"ins-{uuid4().hex[:12]}",
                "insight_type": "return_reconciliation_discrepancy",
                "severity": "high",
                "title": "Return Refund Discrepancies Require Finance Review",
                "explanation": (
                    f"Confirmed over-refunds={len(ret_rec.get('over_refund_confirmed') or [])}, "
                    f"suspected duplicates={len(ret_rec.get('suspected_duplicate_refunds') or [])}, "
                    f"cancelled-order refunds={len(ret_rec.get('cancelled_order_refunds') or [])}."
                ),
                "metric": "over_refund_confirmed",
                "metric_value": len(ret_rec.get("over_refund_confirmed") or []),
                "comparison_period": period_key,
            }
        )

    # 5. Active Inventory ATP Alerts
    if inv_atp["oversell_risks"]:
        skus = ", ".join(x.get("sku") or x["product_id"] for x in inv_atp["oversell_risks"][:5])
        insights.append(
            {
                "insight_id": f"ins-{uuid4().hex[:12]}",
                "insight_type": "inventory_oversell_risk",
                "severity": "critical",
                "title": f"Negative ATP Oversell Risk on {len(inv_atp['oversell_risks'])} Active SKU(s)",
                "explanation": f"Reserved quantity exceeds stock_on_hand for active SKU(s): {skus}.",
                "metric": "available_to_promise",
                "metric_value": len(inv_atp["oversell_risks"]),
                "comparison_period": period_key,
            }
        )
    if inv_atp["low_stock_items"]:
        skus = ", ".join(x.get("sku") or x["product_id"] for x in inv_atp["low_stock_items"][:5])
        insights.append(
            {
                "insight_id": f"ins-{uuid4().hex[:12]}",
                "insight_type": "inventory_low_stock",
                "severity": "high",
                "title": f"Low Available-To-Promise Stock Alert ({len(inv_atp['low_stock_items'])} SKU-Warehouses)",
                "explanation": f"Active inventory ATP at or below reorder_level for: {skus}.",
                "metric": "available_to_promise",
                "metric_value": len(inv_atp["low_stock_items"]),
                "comparison_period": period_key,
            }
        )
    if inv_atp["stale_snapshots"]:
        insights.append(
            {
                "insight_id": f"ins-{uuid4().hex[:12]}",
                "insight_type": "inventory_snapshot_stale",
                "severity": "low",
                "title": f"{len(inv_atp['stale_snapshots'])} Active Inventory Snapshot(s) Older Than {_STALE_INVENTORY_DAYS} Days",
                "explanation": "Some inventory snapshots are stale relative to period_end; confirm feed sync before restock decisions.",
                "metric": "stale_snapshots",
                "metric_value": len(inv_atp["stale_snapshots"]),
                "comparison_period": period_key,
            }
        )

    kpi_snapshot = {
        **ser_curr,
        "inventory_atp": inv_atp,
        "top_products": period_breakdowns["top_products"],
        "top_customers": period_breakdowns["top_customers"],
        "payment_methods": period_breakdowns["payment_methods"],
        "anomalies": anomalies,
    }
    comparison_snapshot = {
        "prior_period_key": ser_prev["period_key"] if ser_prev else None,
        "prior_summary": ser_prev,
        "delta_details": mb.get("delta_details") or {},
        "trailing_periods_evaluated": len(priors),
    }
    return kpi_snapshot, comparison_snapshot, insights, int(ser_curr["recalculation_version"])


def _render_report_csv_bytes(report_id: str, kpi: dict[str, Any], insights: list[dict[str, Any]]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["section", "metric_or_type", "value", "currency", "severity_or_notes"])
    scalar_fields = (
        "period_key",
        "total_orders",
        "qualifying_orders",
        "cancelled_orders",
        "unique_customers",
        "total_units_sold",
        "gross_revenue",
        "total_discounts",
        "net_revenue",
        "tax_amount",
        "shipping_amount",
        "refund_amount",
        "net_revenue_after_refunds",
        "return_count",
        "total_cost",
        "gross_profit",
        "net_profit",
        "avg_order_value",
        "cancellation_rate",
        "returns_coverage_status",
        "top_category",
        "top_channel",
    )
    cur = kpi.get("currency", "INR")
    for f in scalar_fields:
        writer.writerow(["kpi", f, _safe_csv_cell(kpi.get(f)), _safe_csv_cell(cur), ""])
    for ins in insights:
        writer.writerow(
            [
                "insight",
                _safe_csv_cell(ins.get("title")),
                _safe_csv_cell(ins.get("metric_value")),
                _safe_csv_cell(cur),
                _safe_csv_cell(f"{ins.get('severity')}: {ins.get('explanation')}"),
            ]
        )
    for anom in kpi.get("anomalies") or []:
        writer.writerow(
            [
                "anomaly",
                _safe_csv_cell(anom.get("metric")),
                _safe_csv_cell(anom.get("current_value")),
                _safe_csv_cell(cur),
                _safe_csv_cell(f"severity={anom.get('severity')} z={anom.get('z_score')} delta={anom.get('pct_delta')}%"),
            ]
        )
    return buf.getvalue().encode("utf-8")


def _render_report_markdown_bytes(
    *,
    report_id: str,
    report_type: str,
    period_key: str,
    currency: str,
    version_number: int,
    kpi: dict[str, Any],
    comparison: dict[str, Any],
    insights: list[dict[str, Any]],
) -> bytes:
    lines = [
        f"# DataPilot AI E-Commerce {report_type.title()} Intelligence Report",
        f"- **Report ID:** `{report_id}`",
        f"- **Period:** `{period_key}` ({kpi.get('period_start')} to {kpi.get('period_end')}, IST)",
        f"- **Currency:** `{currency}` | **Version:** `v{version_number}`",
        f"- **Returns Coverage:** `{kpi.get('returns_coverage_status')}`",
        "",
        "## Key Performance Indicators",
        "| Metric | Value |",
        "|---|---|",
    ]
    for col in (
        "total_orders",
        "qualifying_orders",
        "cancelled_orders",
        "unique_customers",
        "gross_revenue",
        "total_discounts",
        "net_revenue",
        "tax_amount",
        "shipping_amount",
        "refund_amount",
        "net_revenue_after_refunds",
        "total_cost",
        "gross_profit",
        "net_profit",
        "avg_order_value",
        "cancellation_rate",
    ):
        val = kpi.get(col)
        lines.append(f"| {col} | {'NULL' if val is None else val} |")
    lines.extend(["", f"## Prior Period Comparison (`{comparison.get('prior_period_key') or 'None'}`)"])
    lines.append("```json")
    lines.append(json.dumps(comparison.get("delta_details") or {}, indent=2))
    lines.append("```")
    lines.extend(["", "## Executive Insights & Anomalies"])
    for ins in insights:
        lines.append(f"- **[{ins.get('severity', 'info').upper()}] {ins.get('title')}**: {ins.get('explanation')}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def serialize_report(row: ReportHistory, *, include_snapshots: bool = False) -> dict[str, Any]:
    out = {
        "report_id": row.report_id,
        "report_type": row.report_type,
        "period_key": row.period_key,
        "currency": row.currency,
        "period_start": row.period_start.isoformat(),
        "period_end": row.period_end.isoformat(),
        "timezone_name": row.timezone_name,
        "generation_trigger": row.generation_trigger,
        "version_number": int(row.version_number),
        "is_latest": bool(row.is_latest),
        "supersedes_report_id": row.supersedes_report_id,
        "status": row.status,
        "idempotency_key": row.idempotency_key,
        "input_fingerprint": row.input_fingerprint,
        "source_recalculation_version": row.source_recalculation_version,
        "available_export_formats": sorted(k for k in (row.artifact_keys or {}).keys() if isinstance((row.artifact_keys or {}).get(k), dict)),
        "generated_by_user_id": row.generated_by_user_id,
        "error_summary": row.error_summary,
        "generated_at": ecom_aggregation_service._utc_iso(row.generated_at),
    }
    if include_snapshots:
        out["kpi_snapshot"] = dict(row.kpi_snapshot or {})
        out["comparison_snapshot"] = dict(row.comparison_snapshot or {})
        out["insights_snapshot"] = list(row.insights_snapshot or [])
        out["artifact_keys"] = dict(row.artifact_keys or {})
    return out


def generate_periodic_report(
    *,
    report_type: str = "daily",
    period_date: date | None = None,
    period_key: str | None = None,
    currency: str = "INR",
    generation_trigger: str = "manual_admin",
    idempotency_key: str | None = None,
    export_formats: tuple[str, ...] = ("json", "csv", "markdown", "xlsx"),
    force_regenerate: bool = False,
    auto_recalculate_if_stale: bool = True,
    principal: AuthenticatedPrincipal | None = None,
    inject_failure_hook=None,
) -> dict[str, Any]:
    """Generate a deterministic, versioned, currency-safe ReportHistory snapshot + safe export artifacts."""
    clean_cur = ecom_aggregation_service._normalize_currency(currency)
    if not clean_cur:
        raise EcomReportingValidationError("currency is required.")
    rtype, pkey, p_start, p_end = _resolve_period_spec(
        report_type=report_type, period_date=period_date, period_key=period_key
    )
    trig = (generation_trigger or "manual_admin").strip().lower()
    if trig not in VALID_REPORT_TRIGGERS:
        raise EcomReportingValidationError(f"Unsupported generation_trigger '{generation_trigger}'.")
    fmt_list = tuple(dict.fromkeys((f or "").strip().lower() for f in export_formats if (f or "").strip()))
    bad_fmt = set(fmt_list) - VALID_EXPORT_FORMATS
    if bad_fmt:
        raise EcomReportingValidationError(f"Unsupported export formats: {sorted(bad_fmt)}")
    if "pdf" in fmt_list and not ecom_export_service.is_pdf_available():
        raise EcomReportingDependencyError(
            "PDF export requires PyMuPDF ('pymupdf') or 'reportlab', neither of which is installed in this environment."
        )
    clean_idem = idempotency_key.strip() if isinstance(idempotency_key, str) and idempotency_key.strip() else None

    # Ensure underlying daily/weekly/monthly summaries exist & are clean if auto_recalculate_if_stale
    if auto_recalculate_if_stale:
        ecom_aggregation_service.recalculate_stale_periods(
            currency=clean_cur,
            start_date=p_start,
            end_date=p_end,
            granularities=("daily", "weekly", "monthly") if rtype == "monthly" else (("daily", "weekly") if rtype == "weekly" else ("daily",)),
        )

    export_root, backend = _export_storage()
    report_id = f"rep-{uuid4().hex[:16]}"
    uid = principal.user_id if (principal and isinstance(principal.user_id, int)) else None

    # 1. Under lock: validate state, check idempotency/fingerprint, recover stale inflight, insert pending/generating row
    db = SessionLocal()
    prev_latest_id: str | None = None
    version_no = 1
    input_fp = ""
    src_recalc_ver: int | None = None
    try:
        with ecom_aggregation_service._acquire_agg_lock(db, lock_key=f"ecom_rep:{rtype}:{pkey}:{clean_cur}"):
            if clean_idem:
                replay = (
                    db.query(ReportHistory)
                    .filter(ReportHistory.idempotency_key == clean_idem, ReportHistory.status == "completed")
                    .first()
                )
                if replay is not None:
                    res = serialize_report(replay, include_snapshots=True)
                    res["idempotent_replay"] = True
                    return res

            # Recover stale in-flight or block active generation
            inflight = (
                db.query(ReportHistory)
                .filter(
                    ReportHistory.report_type == rtype,
                    ReportHistory.period_key == pkey,
                    ReportHistory.currency == clean_cur,
                    ReportHistory.status.in_(("pending", "generating")),
                )
                .first()
            )
            now_utc = datetime.now(timezone.utc)
            if inflight is not None:
                gen_ts = inflight.generated_at
                if gen_ts is not None and gen_ts.tzinfo is None:
                    gen_ts = gen_ts.replace(tzinfo=timezone.utc)
                if gen_ts is not None and (now_utc - gen_ts).total_seconds() < _STALE_INFLIGHT_SECONDS:
                    raise EcomReportingConflictError(
                        f"Report generation already in progress ({inflight.report_id}) for {rtype} {pkey} ({clean_cur})."
                    )
                inflight.status = "failed"
                inflight.is_latest = False
                inflight.error_summary = "Recovered stale generating lease"
                db.flush()

            curr_row, _ = _fetch_period_row_and_priors(
                db, report_type=rtype, period_key=pkey, period_start=p_start, currency=clean_cur, limit_priors=1
            )
            if curr_row is None:
                raise EcomReportingNotFoundError(f"No {rtype} summary available for {pkey} ({clean_cur}).")
            if bool(curr_row.is_stale):
                raise EcomReportingValidationError(
                    f"Summary for {rtype} '{pkey}' ({clean_cur}) is marked stale and requires recalculation before report generation."
                )
            if curr_row.qualifying_orders is None:
                raise EcomReportingValidationError(
                    f"Historical {rtype} summary {pkey} ({clean_cur}) requires recalculation/backfill first."
                )
            src_recalc_ver = int(curr_row.recalculation_version or 1)
            cov_ids = sorted(
                r[0]
                for r in db.query(ReturnsFeedCoverage.coverage_id)
                .filter(
                    ReturnsFeedCoverage.currency == clean_cur,
                    ReturnsFeedCoverage.coverage_start_date <= p_end,
                    ReturnsFeedCoverage.coverage_end_date >= p_start,
                )
                .all()
            )
            fp_src = {
                "report_type": rtype,
                "period_key": pkey,
                "currency": clean_cur,
                "source_recalculation_version": src_recalc_ver,
                "source_max_updated_at": ecom_aggregation_service._utc_iso(curr_row.source_max_updated_at),
                "coverage_ids": cov_ids,
            }
            input_fp = hashlib.sha256(json.dumps(fp_src, sort_keys=True).encode("utf-8")).hexdigest()

            prev_latest = (
                db.query(ReportHistory)
                .filter(
                    ReportHistory.report_type == rtype,
                    ReportHistory.period_key == pkey,
                    ReportHistory.currency == clean_cur,
                    ReportHistory.is_latest.is_(True),
                    ReportHistory.status == "completed",
                )
                .first()
            )
            if prev_latest is not None:
                prev_latest_id = prev_latest.report_id
                if not force_regenerate and prev_latest.input_fingerprint == input_fp:
                    res = serialize_report(prev_latest, include_snapshots=True)
                    res["idempotent_replay"] = True
                    return res

            max_ver = (
                db.query(ReportHistory.version_number)
                .filter(
                    ReportHistory.report_type == rtype,
                    ReportHistory.period_key == pkey,
                    ReportHistory.currency == clean_cur,
                )
                .order_by(ReportHistory.version_number.desc())
                .first()
            )
            version_no = int(max_ver[0]) + 1 if max_ver else 1

            generating_row = ReportHistory(
                report_id=report_id,
                report_type=rtype,
                period_key=pkey,
                currency=clean_cur,
                period_start=p_start,
                period_end=p_end,
                timezone_name="Asia/Kolkata",
                generation_trigger=trig,
                version_number=version_no,
                is_latest=False,
                supersedes_report_id=prev_latest_id,
                status="generating",
                idempotency_key=clean_idem,
                input_fingerprint=input_fp,
                source_recalculation_version=src_recalc_ver,
                generated_by_user_id=uid,
                generated_at=now_utc,
            )
            db.add(generating_row)
            db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()

    # 2. Compute snapshots & export files safely; preserve prior is_latest=True on ANY failure!
    written_paths: list[Path] = []
    try:
        db_ro = SessionLocal()
        analytics_bundle: dict[str, Any] = {}
        try:
            kpi_snap, comp_snap, insights_snap, src_recalc_ver2 = _build_report_payloads(
                db_ro,
                report_type=rtype,
                period_key=pkey,
                period_start=p_start,
                period_end=p_end,
                currency=clean_cur,
            )
            if "xlsx" in fmt_list or "pdf" in fmt_list:
                # Shared persisted report artifacts intentionally keep PII masked/excluded.
                analytics_bundle = _build_analytics_bundle_for_report(
                    db_ro, currency=clean_cur, p_start=p_start, p_end=p_end, principal=None
                )
        finally:
            db_ro.close()

        if inject_failure_hook is not None:
            inject_failure_hook()

        artifact_keys: dict[str, Any] = {}
        rel_dir = Path(rtype) / pkey / clean_cur / f"v{version_no}"
        if "json" in fmt_list:
            rel_p = rel_dir / f"{report_id}.json"
            payload_b = json.dumps(
                {
                    "report_id": report_id,
                    "report_type": rtype,
                    "period_key": pkey,
                    "currency": clean_cur,
                    "version_number": version_no,
                    "kpi_snapshot": kpi_snap,
                    "comparison_snapshot": comp_snap,
                    "insights_snapshot": insights_snap,
                },
                indent=2,
            ).encode("utf-8")
            target_p = export_root / rel_p
            meta = backend.save_artifact(target_p, payload_b)
            written_paths.append(target_p)
            artifact_keys["json"] = {
                "relative_path": rel_p.as_posix(),
                "filename": f"{report_id}.json",
                "media_type": "application/json",
                "sha256": hashlib.sha256(payload_b).hexdigest(),
                "size_bytes": meta["file_size_bytes"],
            }
        if "csv" in fmt_list:
            rel_p = rel_dir / f"{report_id}.csv"
            payload_b = _render_report_csv_bytes(report_id, kpi_snap, insights_snap)
            target_p = export_root / rel_p
            meta = backend.save_artifact(target_p, payload_b)
            written_paths.append(target_p)
            artifact_keys["csv"] = {
                "relative_path": rel_p.as_posix(),
                "filename": f"{report_id}.csv",
                "media_type": "text/csv; charset=utf-8",
                "sha256": hashlib.sha256(payload_b).hexdigest(),
                "size_bytes": meta["file_size_bytes"],
            }
        if "markdown" in fmt_list:
            rel_p = rel_dir / f"{report_id}.md"
            payload_b = _render_report_markdown_bytes(
                report_id=report_id,
                report_type=rtype,
                period_key=pkey,
                currency=clean_cur,
                version_number=version_no,
                kpi=kpi_snap,
                comparison=comp_snap,
                insights=insights_snap,
            )
            target_p = export_root / rel_p
            meta = backend.save_artifact(target_p, payload_b)
            written_paths.append(target_p)
            artifact_keys["markdown"] = {
                "relative_path": rel_p.as_posix(),
                "filename": f"{report_id}.md",
                "media_type": "text/markdown; charset=utf-8",
                "sha256": hashlib.sha256(payload_b).hexdigest(),
                "size_bytes": meta["file_size_bytes"],
            }
        if "xlsx" in fmt_list:
            rel_p = rel_dir / f"{report_id}.xlsx"
            payload_b = ecom_export_service.render_report_xlsx_bytes(
                report_meta={
                    "report_id": report_id,
                    "report_type": rtype,
                    "period_key": pkey,
                    "period_start": p_start.isoformat(),
                    "period_end": p_end.isoformat(),
                    "currency": clean_cur,
                    "timezone_name": "Asia/Kolkata",
                    "version_number": version_no,
                    "status": "completed",
                    "generation_trigger": trig,
                    "generated_at": datetime.now(timezone.utc).isoformat(),
                },
                kpi_snapshot=kpi_snap,
                comparison_snapshot=comp_snap,
                insights_snapshot=insights_snap,
                analytics_bundle=analytics_bundle,
                can_view_sensitive=False,
            )
            target_p = export_root / rel_p
            meta = backend.save_artifact(target_p, payload_b)
            written_paths.append(target_p)
            artifact_keys["xlsx"] = {
                "relative_path": rel_p.as_posix(),
                "filename": f"{report_id}.xlsx",
                "media_type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "sha256": hashlib.sha256(payload_b).hexdigest(),
                "size_bytes": meta["file_size_bytes"],
            }
        if "pdf" in fmt_list:
            rel_p = rel_dir / f"{report_id}.pdf"
            try:
                payload_b = ecom_export_service.render_report_pdf_bytes(
                    report_meta={
                        "report_id": report_id,
                        "report_type": rtype,
                        "period_key": pkey,
                        "period_start": p_start.isoformat(),
                        "period_end": p_end.isoformat(),
                        "currency": clean_cur,
                        "timezone_name": "Asia/Kolkata",
                        "version_number": version_no,
                        "status": "completed",
                        "generation_trigger": trig,
                        "generated_at": datetime.now(timezone.utc).isoformat(),
                    },
                    kpi_snapshot=kpi_snap,
                    comparison_snapshot=comp_snap,
                    insights_snapshot=insights_snap,
                    analytics_bundle=analytics_bundle,
                    can_view_sensitive=False,
                )
            except ecom_export_service.EcomExportUnavailableError as exc:
                raise EcomReportingDependencyError(str(exc)) from exc
            target_p = export_root / rel_p
            meta = backend.save_artifact(target_p, payload_b)
            written_paths.append(target_p)
            artifact_keys["pdf"] = {
                "relative_path": rel_p.as_posix(),
                "filename": f"{report_id}.pdf",
                "media_type": "application/pdf",
                "sha256": hashlib.sha256(payload_b).hexdigest(),
                "size_bytes": meta["file_size_bytes"],
            }

        # 3. Promote new report atomically inside lock: demote old latest first, then set new completed/is_latest=True
        db_fin = SessionLocal()
        try:
            with ecom_aggregation_service._acquire_agg_lock(db_fin, lock_key=f"ecom_rep:{rtype}:{pkey}:{clean_cur}"):
                db_fin.query(ReportHistory).filter(
                    ReportHistory.report_type == rtype,
                    ReportHistory.period_key == pkey,
                    ReportHistory.currency == clean_cur,
                    ReportHistory.is_latest.is_(True),
                    ReportHistory.report_id != report_id,
                ).update({"is_latest": False}, synchronize_session=False)
                db_fin.flush()

                rep = db_fin.query(ReportHistory).filter(ReportHistory.report_id == report_id).one()
                rep.status = "completed"
                rep.is_latest = True
                rep.source_recalculation_version = src_recalc_ver2
                rep.kpi_snapshot = kpi_snap
                rep.comparison_snapshot = comp_snap
                rep.insights_snapshot = insights_snap
                rep.artifact_keys = artifact_keys
                rep.generated_at = datetime.now(timezone.utc)
                db_fin.commit()
                db_fin.refresh(rep)
                result = serialize_report(rep, include_snapshots=True)
                result["idempotent_replay"] = False
        except Exception:
            db_fin.rollback()
            raise
        finally:
            db_fin.close()

        # Non-blocking anomaly notification emission
        high_anoms = [a for a in (kpi_snap.get("anomalies") or []) if a.get("severity") in {"high", "critical"}]
        inv_atp = kpi_snap.get("inventory_atp") or {}
        if high_anoms or inv_atp.get("oversell_risks") or inv_atp.get("low_stock_items"):
            max_z = max((abs(float(a.get("z_score") or 0.0)) for a in high_anoms), default=0.0)
            max_pct = max((abs(float(a.get("pct_delta") or 0.0)) for a in high_anoms), default=0.0)
            emit_alert_event_safe(
                event_type="ecom_anomaly_detected",
                title=f"E-Commerce Anomaly Alert ({rtype} {pkey} {clean_cur})",
                message=(
                    f"Detected {len(high_anoms)} high-severity KPI anomalies, "
                    f"{len(inv_atp.get('oversell_risks') or [])} oversell risks, and "
                    f"{len(inv_atp.get('low_stock_items') or [])} low-stock SKU alerts."
                ),
                source_type="ecom_report",
                source_id=f"{rtype}:{pkey}:{clean_cur}:v{version_no}",
                metrics={
                    "anomaly_count": len(high_anoms),
                    "max_z_score": max_z,
                    "max_abs_pct_delta": max_pct,
                    "oversell_count": len(inv_atp.get("oversell_risks") or []),
                    "low_stock_count": len(inv_atp.get("low_stock_items") or []),
                },
                metadata={"report_id": report_id, "report_type": rtype, "period_key": pkey, "currency": clean_cur},
                preferred_session_factory=SessionLocal,
            )

        return result
    except Exception as exc:
        for wp in written_paths:
            try:
                backend.delete_artifact(wp)
            except Exception:
                pass
        db_err = SessionLocal()
        try:
            with ecom_aggregation_service._acquire_agg_lock(db_err, lock_key=f"ecom_rep:{rtype}:{pkey}:{clean_cur}"):
                rep = db_err.query(ReportHistory).filter(ReportHistory.report_id == report_id).first()
                if rep is not None:
                    rep.status = "failed"
                    rep.is_latest = False
                    rep.error_summary = sanitize_error_summary(exc) or "Report generation failed"
                    db_err.commit()
        except Exception:
            db_err.rollback()
        finally:
            db_err.close()
        raise


def list_reports(
    *,
    report_type: str | None = None,
    currency: str | None = None,
    status: str | None = None,
    latest_only: bool = False,
    limit: int = 50,
) -> dict[str, Any]:
    clean_rt = (report_type or "").strip().lower() if report_type else None
    if clean_rt and clean_rt not in VALID_REPORT_TYPES:
        raise EcomReportingValidationError(f"Unsupported report_type '{report_type}'.")
    clean_cur = ecom_aggregation_service._normalize_currency(currency) if currency else None
    lim = max(1, min(200, int(limit)))

    db = SessionLocal()
    try:
        q = db.query(ReportHistory)
        if clean_rt:
            q = q.filter(ReportHistory.report_type == clean_rt)
        if clean_cur:
            q = q.filter(ReportHistory.currency == clean_cur)
        if status and status.strip():
            q = q.filter(ReportHistory.status == status.strip().lower())
        if latest_only:
            q = q.filter(ReportHistory.is_latest.is_(True), ReportHistory.status == "completed")
        rows = (
            q.order_by(ReportHistory.period_start.desc(), ReportHistory.version_number.desc(), ReportHistory.generated_at.desc())
            .limit(lim)
            .all()
        )
        return {"items": [serialize_report(r, include_snapshots=False) for r in rows], "count": len(rows)}
    finally:
        db.close()


def get_report(report_id: str) -> dict[str, Any]:
    clean_id = (report_id or "").strip()
    if not clean_id:
        raise EcomReportingValidationError("report_id is required.")
    db = SessionLocal()
    try:
        row = db.query(ReportHistory).filter(ReportHistory.report_id == clean_id).first()
        if row is None:
            raise EcomReportingNotFoundError(f"Report not found: {clean_id}")
        return serialize_report(row, include_snapshots=True)
    finally:
        db.close()


def retry_report(
    report_id: str,
    *,
    export_formats: tuple[str, ...] = ("json", "csv", "markdown", "xlsx"),
    principal: AuthenticatedPrincipal | None = None,
) -> dict[str, Any]:
    """Retry a failed report generation cleanly without corrupting prior completed versions."""
    clean_id = (report_id or "").strip()
    if not clean_id:
        raise EcomReportingValidationError("report_id is required.")
    db = SessionLocal()
    try:
        row = db.query(ReportHistory).filter(ReportHistory.report_id == clean_id).first()
        if row is None:
            raise EcomReportingNotFoundError(f"Report not found: {clean_id}")
        if row.status != "failed":
            raise EcomReportingConflictError(
                f"Only failed reports can be retried via retry endpoint (current status={row.status})."
            )
        rtype = row.report_type
        pkey = row.period_key
        cur = row.currency
    finally:
        db.close()

    return generate_periodic_report(
        report_type=rtype,
        period_key=pkey,
        currency=cur,
        generation_trigger="manual_admin",
        export_formats=export_formats,
        force_regenerate=True,
        auto_recalculate_if_stale=True,
        principal=principal,
    )


def export_report_file(
    report_id: str,
    *,
    export_format: str = "json",
    principal: AuthenticatedPrincipal | None = None,
) -> tuple[bytes, str, str]:
    """Safely load and return (content_bytes, media_type, download_filename) enforcing storage containment."""
    fmt = (export_format or "json").strip().lower()
    if fmt == "md":
        fmt = "markdown"
    if fmt not in VALID_EXPORT_FORMATS:
        raise EcomReportingValidationError(
            f"Unsupported export format '{export_format}'. Allowed: json, csv, markdown, xlsx, pdf."
        )
    if fmt == "pdf" and not ecom_export_service.is_pdf_available():
        raise EcomReportingDependencyError(
            "PDF export requires PyMuPDF ('pymupdf') or 'reportlab', neither of which is installed in this environment."
        )

    db = SessionLocal()
    report_meta: dict[str, Any] = {}
    kpi_snap: dict[str, Any] = {}
    comp_snap: dict[str, Any] | None = None
    ins_snap: list[dict[str, Any]] | None = None
    analytics_bundle: dict[str, Any] = {}
    can_view_sensitive = _can_view_sensitive_principal(principal)
    try:
        row = db.query(ReportHistory).filter(ReportHistory.report_id == report_id).first()
        if row is None:
            raise EcomReportingNotFoundError(f"Report not found: {report_id}")
        if row.status != "completed":
            raise EcomReportingValidationError(f"Cannot export non-completed report '{report_id}' (status={row.status}).")
        art = (row.artifact_keys or {}).get(fmt)
        if not isinstance(art, dict) or not art.get("relative_path"):
            if fmt in {"xlsx", "pdf"}:
                report_meta = serialize_report(row, include_snapshots=False)
                kpi_snap = dict(row.kpi_snapshot or {})
                comp_snap = dict(row.comparison_snapshot or {}) if row.comparison_snapshot is not None else None
                ins_snap = list(row.insights_snapshot or []) if row.insights_snapshot is not None else []
                if fmt in {"xlsx", "pdf"}:
                    analytics_bundle = _build_analytics_bundle_for_report(
                        db,
                        currency=row.currency,
                        p_start=row.period_start,
                        p_end=row.period_end,
                        principal=principal,
                    )
                art = None
            else:
                raise EcomReportingNotFoundError(f"Export format '{fmt}' not available for report '{report_id}'.")
        rel_path = str(art["relative_path"]) if art else ""
        media_type = str(art.get("media_type") or "application/octet-stream") if art else ""
        filename = Path(str(art.get("filename") or f"{report_id}.{fmt}")).name if art else f"{report_id}.{fmt}"
    finally:
        db.close()

    if report_meta:
        if fmt == "xlsx":
            xlsx_bytes = ecom_export_service.render_report_xlsx_bytes(
                report_meta=report_meta,
                kpi_snapshot=kpi_snap,
                comparison_snapshot=comp_snap,
                insights_snapshot=ins_snap,
                analytics_bundle=analytics_bundle,
                can_view_sensitive=can_view_sensitive,
            )
            return xlsx_bytes, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", filename
        try:
            pdf_bytes = ecom_export_service.render_report_pdf_bytes(
                report_meta=report_meta,
                kpi_snapshot=kpi_snap,
                comparison_snapshot=comp_snap,
                insights_snapshot=ins_snap,
                analytics_bundle=analytics_bundle,
                can_view_sensitive=can_view_sensitive,
            )
            return pdf_bytes, "application/pdf", filename
        except ecom_export_service.EcomExportUnavailableError as exc:
            raise EcomReportingDependencyError(str(exc)) from exc

    export_root, backend = _export_storage()
    try:
        raw_rel = Path(rel_path)
        if raw_rel.is_absolute() or ".." in raw_rel.parts or "\x00" in rel_path:
            raise EcomReportingSecurityError("Report export path contains prohibited traversal or absolute segments.")
        candidate = export_root / raw_rel
        resolved = backend.validate_contained_path(candidate, must_exist=True)
        return resolved.read_bytes(), media_type, filename
    except StorageSecurityError as exc:
        raise EcomReportingSecurityError(str(exc)) from exc
    except FileNotFoundError as exc:
        raise EcomReportingNotFoundError(str(exc)) from exc
