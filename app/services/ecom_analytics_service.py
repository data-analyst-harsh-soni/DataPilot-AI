from __future__ import annotations

from collections import defaultdict
from datetime import date, datetime, time, timedelta, timezone
from decimal import Decimal
import os
from typing import Any
from zoneinfo import ZoneInfo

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
    EcomProductReview,
    EcomReturn,
    EcomShipment,
    MonthlySalesSummary,
    ReturnsFeedCoverage,
    WeeklySalesSummary,
)
from app.services import ecom_aggregation_service


SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)

IST_TZ = ecom_aggregation_service.IST_TZ
DEFAULT_ECOM_DISPATCH_SLA_HOURS = 48
MAX_ANALYTICS_SPAN_DAYS = 366
MAX_SUMMARY_COMPARE_DAYS = 1826
_QUERY_CHUNK = 500

QUALIFYING_PURCHASE_LABEL = "Qualifying Purchases (Confirmed Order Base)"
PHASE5_QUALIFYING_ORDER_LABEL = "Qualifying Orders (Phase 5 Non-Cancelled)"

_CANCELLED_ORDER_STATUSES = frozenset({"cancelled", "canceled"})
_EXCLUDED_RETURN_STATUSES = frozenset({"rejected", "denied", "cancelled", "canceled"})
_SETTLED_PAYMENT_STATUSES = frozenset(
    {"completed", "paid", "settled", "captured", "partially_refunded", "refunded"}
)
_FAILED_PAYMENT_STATUSES = frozenset({"failed", "declined", "cancelled", "canceled"})
_PENDING_PAYMENT_STATUSES = frozenset({"pending", "authorized"})

KNOWN_SHIPMENT_STATUSES = frozenset(
    {
        "pending",
        "label_created",
        "picked_up",
        "packed",
        "shipped",
        "in_transit",
        "out_for_delivery",
        "delivered",
        "delayed",
        "exception",
        "returned",
        "cancelled",
        "canceled",
        "lost",
    }
)
_PRE_DELIVERY_SHIPMENT_STATUSES = frozenset(
    {
        "pending",
        "label_created",
        "picked_up",
        "packed",
        "shipped",
        "in_transit",
        "out_for_delivery",
        "delayed",
        "exception",
    }
)

_SHIPMENT_BUCKET_ORDER = (
    "lost_breach",
    "conflicting_or_invalid_data",
    "unknown_or_unrecognized_status",
    "cancelled_clean",
    "returned_undelivered",
    "delivered_missing_eta",
    "undelivered_missing_eta",
    "delivered_on_time",
    "delivered_late",
    "overdue_undelivered",
    "exception_within_eta",
    "in_transit_within_eta",
)

_ORDER_SLA_BUCKET_ORDER = (
    "unshipped_overdue",
    "unshipped_within_dispatch_sla",
    "all_shipments_cancelled",
    "order_has_lost_shipment",
    "order_conflicting_invalid_or_unknown",
    "partial_delivery_breached",
    "partial_delivery_missing_eta",
    "partial_delivery_in_progress",
    "all_undelivered_breached",
    "all_delivered_late",
    "unmeasured_missing_eta",
    "undelivered_at_risk_within_eta",
    "all_in_transit_within_eta",
    "delivered_complete_on_time",
)

_DELIV_SHIP_BUCKETS = frozenset({"delivered_missing_eta", "delivered_on_time", "delivered_late"})
_UNDELIV_SHIP_BUCKETS = frozenset(
    {
        "returned_undelivered",
        "undelivered_missing_eta",
        "overdue_undelivered",
        "exception_within_eta",
        "in_transit_within_eta",
    }
)
_BREACH_DELIV_UNDELIV_BUCKETS = frozenset({"returned_undelivered", "delivered_late", "overdue_undelivered"})


class EcomAnalyticsValidationError(ValueError):
    """Raised when analytics query inputs, dates, currencies, or bounds are invalid."""


class EcomAnalyticsForbiddenError(PermissionError):
    """Raised when caller lacks permission for sensitive analytics attributes."""


class EcomAnalyticsNotFoundError(LookupError):
    """Raised when a requested period summary or entity target does not exist."""


def _to_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _norm_cur(currency: str | None, *, required: bool = True) -> str | None:
    if currency is None or not str(currency).strip():
        if required:
            return "INR"
        return None
    try:
        return ecom_aggregation_service._normalize_currency(currency)
    except ecom_aggregation_service.EcomAggregationValidationError as exc:
        raise EcomAnalyticsValidationError(str(exc)) from exc


def _resolve_dispatch_sla_hours(override_hours: int | None) -> tuple[int, str]:
    if override_hours is not None:
        if override_hours < 1 or override_hours > 720:
            raise EcomAnalyticsValidationError("dispatch_sla_hours must be between 1 and 720.")
        return int(override_hours), "query_override"
    env_raw = os.getenv("ECOM_DISPATCH_SLA_HOURS", "").strip()
    if env_raw:
        try:
            parsed = int(env_raw)
        except ValueError as exc:
            raise EcomAnalyticsValidationError("ECOM_DISPATCH_SLA_HOURS must be an integer.") from exc
        if 1 <= parsed <= 720:
            return parsed, "environment_config"
    return DEFAULT_ECOM_DISPATCH_SLA_HOURS, "default_fallback"


def _resolve_date_window(
    db,
    *,
    currency: str,
    date_from: date | None,
    date_to: date | None,
    max_span_days: int = MAX_ANALYTICS_SPAN_DAYS,
) -> tuple[date, date]:
    ist_today = datetime.now(IST_TZ).date()
    if date_from is None and date_to is None:
        latest_row = (
            db.query(EcomOrder.order_date)
            .filter(EcomOrder.currency == currency)
            .order_by(EcomOrder.order_date.desc())
            .first()
        )
        end_d = latest_row[0] if latest_row and latest_row[0] else ist_today
        start_d = end_d - timedelta(days=29)
        return start_d, end_d

    end_d = date_to or ist_today
    start_d = date_from or (end_d - timedelta(days=29))
    if end_d < start_d:
        raise EcomAnalyticsValidationError(
            f"date_to ({end_d.isoformat()}) cannot precede date_from ({start_d.isoformat()})."
        )
    span_days = (end_d - start_d).days + 1
    if span_days > max_span_days:
        raise EcomAnalyticsValidationError(
            f"Requested date range spans {span_days} days; maximum allowed is {max_span_days} days."
        )
    return start_d, end_d


def _can_view_sensitive(principal: AuthenticatedPrincipal | None) -> bool:
    if principal is None:
        return False
    return "view_sensitive_columns" in ROLE_PERMISSIONS.get(principal.role, set())


def _safe_rate(num: int | Decimal | None, den: int | Decimal | None) -> float | None:
    if num is None or den is None:
        return None
    if isinstance(den, Decimal):
        if den <= Decimal("0.00"):
            return None
        return round(float(Decimal(str(num)) / den), 6)
    if int(den) <= 0:
        return None
    return round(float(num) / float(den), 6)


def _effective_order_instant_utc(order: EcomOrder) -> datetime:
    if order.order_timestamp is not None:
        ts = _to_utc(order.order_timestamp)
        assert ts is not None
        return ts
    return datetime.combine(order.order_date, time(23, 59, 59, 999999), tzinfo=IST_TZ).astimezone(timezone.utc)


def _evaluate_period_returns_coverage(
    db,
    *,
    currency: str,
    period_start: date,
    period_end: date,
    returns_rows: list[EcomReturn],
) -> tuple[str, dict[date, str], list[str]]:
    coverages = db.query(ReturnsFeedCoverage).filter(ReturnsFeedCoverage.currency == currency).all()
    settled_by_day: dict[date, int] = defaultdict(int)
    for r in returns_rows:
        is_set, eff_d, _, _ = ecom_aggregation_service._return_settlement_info(r)
        if is_set and eff_d is not None:
            settled_by_day[eff_d] += 1

    day_statuses: dict[date, str] = {}
    conflict_flags: list[str] = []
    cur_d = period_start
    total_days = (period_end - period_start).days + 1
    covered_days = 0
    while cur_d <= period_end:
        dst, _, cflag = ecom_aggregation_service._evaluate_returns_coverage_for_day(
            summary_date=cur_d,
            currency=currency,
            coverages_for_cur=coverages,
            settled_return_count=settled_by_day.get(cur_d, 0),
        )
        day_statuses[cur_d] = dst
        if cflag and cflag not in conflict_flags:
            conflict_flags.append(cflag)
        if dst in {"fully_covered", "fully_covered_zero_refunds"}:
            covered_days += 1
        cur_d += timedelta(days=1)

    if conflict_flags:
        return "partial_historical_coverage", day_statuses, conflict_flags
    if not coverages and not any(settled_by_day.get(period_start + timedelta(days=i), 0) > 0 for i in range(total_days)):
        return "no_returns_feed", day_statuses, conflict_flags
    if covered_days == total_days:
        total_settled = sum(settled_by_day.get(period_start + timedelta(days=i), 0) for i in range(total_days))
        return ("fully_covered_zero_refunds" if total_settled == 0 else "fully_covered"), day_statuses, conflict_flags
    if not coverages:
        return "partial_historical_coverage", day_statuses, conflict_flags
    return "partial_historical_coverage", day_statuses, conflict_flags


def _load_currency_orders_context(
    db,
    *,
    currency: str,
    period_start: date | None = None,
    period_end: date | None = None,
    full_history_through: date | None = None,
) -> dict[str, Any]:
    """Load orders, items, payments, returns, and exact Phase 5/6 order classifications for one currency."""
    all_orders = db.query(EcomOrder).filter(EcomOrder.currency == currency).all()
    if full_history_through is not None:
        all_orders = [
            o for o in all_orders if ecom_aggregation_service._effective_order_date(o) <= full_history_through
        ]

    orders_by_id: dict[str, EcomOrder] = {o.order_id: o for o in all_orders}
    order_eff_dates: dict[str, date] = {
        o.order_id: ecom_aggregation_service._effective_order_date(o) for o in all_orders
    }

    if period_start is not None and period_end is not None:
        window_orders = [o for o in all_orders if period_start <= order_eff_dates[o.order_id] <= period_end]
    else:
        window_orders = list(all_orders)

    all_oids = sorted(orders_by_id.keys())
    items_by_order: dict[str, list[EcomOrderItem]] = defaultdict(list)
    payments_by_order: dict[str, list[EcomPayment]] = defaultdict(list)
    returns_by_order: dict[str, list[EcomReturn]] = defaultdict(list)

    for idx in range(0, len(all_oids), _QUERY_CHUNK):
        chunk = all_oids[idx : idx + _QUERY_CHUNK]
        for it in db.query(EcomOrderItem).filter(EcomOrderItem.order_id.in_(chunk)).all():
            items_by_order[it.order_id].append(it)
        for p in db.query(EcomPayment).filter(EcomPayment.order_id.in_(chunk)).all():
            payments_by_order[p.order_id].append(p)
        for r in db.query(EcomReturn).filter(EcomReturn.order_id.in_(chunk)).all():
            returns_by_order[r.order_id].append(r)

    all_cur_returns = db.query(EcomReturn).filter(EcomReturn.currency == currency).all()
    legacy_cache: dict[str, set[str]] = {}
    return {
        "all_orders": all_orders,
        "window_orders": window_orders,
        "orders_by_id": orders_by_id,
        "order_eff_dates": order_eff_dates,
        "items_by_order": items_by_order,
        "payments_by_order": payments_by_order,
        "returns_by_order": returns_by_order,
        "all_cur_returns": all_cur_returns,
        "legacy_cache": legacy_cache,
    }


def _classify_orders_and_reconcile(
    db,
    *,
    orders: list[EcomOrder],
    order_eff_dates: dict[str, date],
    items_by_order: dict[str, list[EcomOrderItem]],
    payments_by_order: dict[str, list[EcomPayment]],
    returns_by_order: dict[str, list[EcomReturn]],
    day_cov_statuses: dict[date, str],
    period_cov_status: str,
    legacy_cache: dict[str, set[str]],
    all_coverages_for_cur: list[ReturnsFeedCoverage] | None = None,
) -> dict[str, Any]:
    """Mutually exclusive classification of orders into Phase 5 vs Phase 6 purchase & outcome buckets."""
    cov_list = all_coverages_for_cur if all_coverages_for_cur is not None else []
    buckets: dict[str, list[EcomOrder]] = {
        "cancelled_orders": [],
        "order_failed_excluded": [],
        "payment_failed_excluded": [],
        "unpaid_pending_excluded": [],
        "chargeback_purchases": [],
        "fully_refunded_purchases": [],
        "refund_classification_unknown": [],
        "partially_refunded_purchases": [],
        "unrefunded_active_purchases": [],
    }
    outcome_by_order: dict[str, str] = {}
    chargeback_return_overlaps = 0
    order_financials: dict[str, dict[str, Any]] = {}

    for o in orders:
        st = (o.order_status or "placed").strip().lower()
        if st in _CANCELLED_ORDER_STATUSES:
            buckets["cancelled_orders"].append(o)
            outcome_by_order[o.order_id] = "cancelled_orders"
            continue
        if st == "failed":
            buckets["order_failed_excluded"].append(o)
            outcome_by_order[o.order_id] = "order_failed_excluded"
            continue

        pays = payments_by_order.get(o.order_id, [])
        p_statuses = [(p.payment_status or "completed").strip().lower() for p in pays]
        has_chargeback = "chargeback" in p_statuses
        has_positive_capture = any(ps in _SETTLED_PAYMENT_STATUSES for ps in p_statuses)
        payment_failed_only = bool(pays) and not has_chargeback and all(ps in _FAILED_PAYMENT_STATUSES for ps in p_statuses)

        if payment_failed_only:
            buckets["payment_failed_excluded"].append(o)
            outcome_by_order[o.order_id] = "payment_failed_excluded"
            continue

        unpaid_pending_only = False
        if not has_chargeback and not has_positive_capture:
            if pays and all(ps in _PENDING_PAYMENT_STATUSES for ps in p_statuses):
                unpaid_pending_only = True
            elif not pays and st in {"pending", "on_hold"}:
                unpaid_pending_only = True

        if unpaid_pending_only:
            buckets["unpaid_pending_excluded"].append(o)
            outcome_by_order[o.order_id] = "unpaid_pending_excluded"
            continue

        # Aggregate order items (respecting currency match & provenance)
        its = items_by_order.get(o.order_id, [])
        g_vals: list[Decimal] = []
        d_vals: list[Decimal] = []
        n_vals: list[Decimal] = []
        c_vals: list[Decimal] = []
        g_ok = d_ok = n_ok = c_ok = True
        units = 0
        for it in its:
            units += int(it.quantity or 0)
            if it.currency != o.currency:
                continue
            lg = ecom_aggregation_service._effective_item_field_val(it, "line_gross_amount")
            ld = ecom_aggregation_service._effective_item_field_val(it, "discount_amount")
            ln = ecom_aggregation_service._effective_item_field_val(it, "line_sales_amount")
            if ln is None and lg is not None and ld is not None:
                ln = ecom_aggregation_service._q2(lg - ld)
            lc = ecom_aggregation_service._effective_item_field_val(it, "line_cost_amount")
            if lg is None:
                g_ok = False
            else:
                g_vals.append(lg)
            if ld is None:
                d_ok = False
            else:
                d_vals.append(ld)
            if ln is None:
                n_ok = False
            else:
                n_vals.append(ln)
            if lc is None:
                c_ok = False
            else:
                c_vals.append(lc)

        item_agg = (
            {
                "item_count": len(its),
                "units": units,
                "gross": ecom_aggregation_service._q2(sum(g_vals, Decimal("0.00"))) if (its and g_ok) else None,
                "disc": ecom_aggregation_service._q2(sum(d_vals, Decimal("0.00"))) if (its and d_ok) else None,
                "net": ecom_aggregation_service._q2(sum(n_vals, Decimal("0.00"))) if (its and n_ok) else None,
                "cost": ecom_aggregation_service._q2(sum(c_vals, Decimal("0.00"))) if (its and c_ok) else None,
                "currency_mismatches": [],
                "category_sales": {},
                "category_counts_only": [],
            }
            if its
            else None
        )
        resolved = ecom_aggregation_service._resolve_order_revenue_fields(o, item_agg, legacy_cache, db)
        resolved["units"] = units
        order_financials[o.order_id] = resolved

        # Compute settled returns & refundable cap for purchase outcome classification
        o_rets = [r for r in returns_by_order.get(o.order_id, []) if r.currency == o.currency]
        settled_rets = [r for r in o_rets if ecom_aggregation_service._return_settlement_info(r)[0]]
        settled_returns_sum = ecom_aggregation_service._q2(
            sum(
                (
                    (ecom_aggregation_service._to_dec(r.refund_amount) or Decimal("0.00"))
                    for r in settled_rets
                ),
                Decimal("0.00"),
            )
        )
        paid_confirmed_sum = ecom_aggregation_service._q2(
            sum(
                (
                    (ecom_aggregation_service._to_dec(p.paid_amount) or Decimal("0.00"))
                    for p in pays
                    if (p.payment_status or "").strip().lower() in _SETTLED_PAYMENT_STATUSES
                ),
                Decimal("0.00"),
            )
        )
        cap, _, _ = ecom_aggregation_service._compute_order_refundable_cap(
            order=o,
            order_total_val=resolved["total"],
            order_net_val=resolved["net"],
            order_tax_val=resolved["tax"],
            order_ship_val=resolved["ship"],
            paid_sum=paid_confirmed_sum if pays else None,
            items_net_fallback=item_agg["net"] if item_agg else None,
        )

        # Coverage check for order date (or fallback to period coverage)
        o_date = order_eff_dates[o.order_id]
        o_cov_status = day_cov_statuses.get(o_date)
        if o_cov_status is None:
            o_cov_status, _, _ = ecom_aggregation_service._evaluate_returns_coverage_for_day(
                summary_date=o_date,
                currency=o.currency,
                coverages_for_cur=cov_list,
                settled_return_count=len(settled_rets),
            )
        order_returns_covered = o_cov_status in {"fully_covered", "fully_covered_zero_refunds"}
        period_returns_covered = period_cov_status in {"fully_covered", "fully_covered_zero_refunds"}
        all_positive_refunded = bool(has_positive_capture) and all(
            ps == "refunded"
            for ps in p_statuses
            if ps in _SETTLED_PAYMENT_STATUSES
        )
        has_partial_payment_flag = ("partially_refunded" in p_statuses) or (
            "refunded" in p_statuses
            and any(ps in {"completed", "paid", "settled", "captured"} for ps in p_statuses)
        )

        # Precedence P5a -> P5e
        if has_chargeback:
            buckets["chargeback_purchases"].append(o)
            outcome_by_order[o.order_id] = "chargeback_purchases"
            if st == "refunded" or settled_returns_sum > Decimal("0.00"):
                chargeback_return_overlaps += 1
        elif (
            st == "refunded"
            or all_positive_refunded
            or (cap is not None and settled_returns_sum >= cap and settled_returns_sum > Decimal("0.00"))
        ):
            buckets["fully_refunded_purchases"].append(o)
            outcome_by_order[o.order_id] = "fully_refunded_purchases"
        elif (
            (settled_returns_sum > Decimal("0.00") and cap is None)
            or (not order_returns_covered or not period_returns_covered)
        ):
            buckets["refund_classification_unknown"].append(o)
            outcome_by_order[o.order_id] = "refund_classification_unknown"
        elif has_partial_payment_flag or (cap is not None and Decimal("0.00") < settled_returns_sum < cap):
            buckets["partially_refunded_purchases"].append(o)
            outcome_by_order[o.order_id] = "partially_refunded_purchases"
        else:
            buckets["unrefunded_active_purchases"].append(o)
            outcome_by_order[o.order_id] = "unrefunded_active_purchases"

    qualifying_purchases = (
        buckets["chargeback_purchases"]
        + buckets["fully_refunded_purchases"]
        + buckets["refund_classification_unknown"]
        + buckets["partially_refunded_purchases"]
        + buckets["unrefunded_active_purchases"]
    )
    qualifying_orders_phase5 = (
        buckets["order_failed_excluded"]
        + buckets["payment_failed_excluded"]
        + buckets["unpaid_pending_excluded"]
        + qualifying_purchases
    )
    verified_net_retained_list = buckets["partially_refunded_purchases"] + buckets["unrefunded_active_purchases"]
    unknown_cnt = len(buckets["refund_classification_unknown"])

    reconciliation = {
        "total_orders": len(orders),
        "cancelled_orders": len(buckets["cancelled_orders"]),
        "qualifying_orders_phase5": len(qualifying_orders_phase5),
        "order_failed_excluded": len(buckets["order_failed_excluded"]),
        "payment_failed_excluded": len(buckets["payment_failed_excluded"]),
        "unpaid_pending_excluded": len(buckets["unpaid_pending_excluded"]),
        "qualifying_purchases": len(qualifying_purchases),
        "chargeback_purchases": len(buckets["chargeback_purchases"]),
        "fully_refunded_purchases": len(buckets["fully_refunded_purchases"]),
        "refund_classification_unknown": unknown_cnt,
        "partially_refunded_purchases": len(buckets["partially_refunded_purchases"]),
        "unrefunded_active_purchases": len(buckets["unrefunded_active_purchases"]),
        "net_retained_purchases_verified_floor": len(verified_net_retained_list),
        "net_retained_purchases": None if unknown_cnt > 0 else len(verified_net_retained_list),
        "net_retained_status": "partial_unknown_refund_coverage" if unknown_cnt > 0 else "complete",
        "chargeback_return_overlap_count": chargeback_return_overlaps,
    }
    return {
        "buckets": buckets,
        "outcome_by_order": outcome_by_order,
        "qualifying_purchases": qualifying_purchases,
        "qualifying_orders_phase5": qualifying_orders_phase5,
        "verified_net_retained_list": verified_net_retained_list,
        "order_financials": order_financials,
        "reconciliation": reconciliation,
    }


def _build_shipment_and_order_sla_metrics(
    *,
    orders_in_currency: list[EcomOrder],
    qualifying_orders_phase5: list[EcomOrder],
    qualifying_purchases: list[EcomOrder],
    shipments_in_currency: list[EcomShipment],
    order_eff_dates: dict[str, date],
    period_start: date,
    period_end: date,
    dispatch_sla_hours: int,
    dispatch_source: str,
    as_of_utc: datetime,
) -> dict[str, Any]:
    """Compute exhaustive S1..S12 shipment buckets and separate Phase 5 vs Phase 6 O1..O14 order SLA."""
    orders_by_id = {o.order_id: o for o in orders_in_currency}

    # Pre-filter window shipments: linked to an order inside [period_start, period_end] OR shipped_at/created_at inside window when order date matches
    window_shipments: list[EcomShipment] = []
    for s in shipments_in_currency:
        od = order_eff_dates.get(s.order_id)
        if od is not None and period_start <= od <= period_end:
            window_shipments.append(s)

    # Deduplicate identical duplicates on non-empty (order_id, normalized_tracking_number)
    grouped_trk: dict[tuple[str, str], list[EcomShipment]] = defaultdict(list)
    no_trk_shipments: list[EcomShipment] = []
    for s in window_shipments:
        trk = (s.tracking_number or "").strip().lower()
        if trk:
            grouped_trk[(s.order_id, trk)].append(s)
        else:
            no_trk_shipments.append(s)

    deduped_shipments: list[EcomShipment] = list(no_trk_shipments)
    conflicting_dup_ids: set[str] = set()
    identical_dup_excluded = 0

    def _sig(s: EcomShipment) -> tuple[Any, ...]:
        return (
            (s.shipment_status or "pending").strip().lower(),
            _to_utc(s.shipped_at),
            _to_utc(s.estimated_delivery_at),
            _to_utc(s.delivered_at),
        )

    for (_, _), grp in grouped_trk.items():
        if len(grp) == 1:
            deduped_shipments.append(grp[0])
            continue
        distinct_sigs = {_sig(item) for item in grp}
        if len(distinct_sigs) > 1:
            # Conflicting duplicate tracking events -> retain all in S2 conflicting_or_invalid_data
            for item in grp:
                conflicting_dup_ids.add(item.shipment_id)
                deduped_shipments.append(item)
        else:
            # Identical duplicate tracking records -> keep 1 canonical representative cleanly
            grp_sorted = sorted(grp, key=lambda x: (_to_utc(x.created_at) or as_of_utc, x.shipment_id))
            deduped_shipments.append(grp_sorted[0])
            identical_dup_excluded += len(grp_sorted) - 1

    # Classify each canonical shipment row into mutually exclusive S1..S12
    ship_buckets: dict[str, int] = {k: 0 for k in _SHIPMENT_BUCKET_ORDER}
    ship_bucket_by_id: dict[str, str] = {}
    ship_by_order: dict[str, list[tuple[EcomShipment, str]]] = defaultdict(list)
    carrier_stats: dict[str, dict[str, Any]] = {}
    status_distribution: dict[str, int] = defaultdict(int)
    delivery_durations_hours: list[float] = []
    lost_with_ts_anomaly = 0
    returned_after_on_time = 0
    returned_after_late = 0
    delivered_missing_eta_sub = 0
    unknown_with_deliv_at = 0

    for s in deduped_shipments:
        st = (s.shipment_status or "").strip().lower()
        status_distribution[st or "(empty)"] += 1
        sa = _to_utc(s.shipped_at)
        eta = _to_utc(s.estimated_delivery_at)
        da = _to_utc(s.delivered_at)

        invalid_ts = bool(
            (da is not None and sa is not None and da < sa)
            or (eta is not None and sa is not None and eta < sa)
        )
        has_conflict_dup = s.shipment_id in conflicting_dup_ids

        if st == "lost":
            bucket = "lost_breach"
            if invalid_ts or da is not None:
                lost_with_ts_anomaly += 1
        elif (
            invalid_ts
            or has_conflict_dup
            or (st in _CANCELLED_ORDER_STATUSES and da is not None)
            or (st == "delivered" and da is None)
            or (st in _PRE_DELIVERY_SHIPMENT_STATUSES and da is not None)
        ):
            bucket = "conflicting_or_invalid_data"
        elif st not in KNOWN_SHIPMENT_STATUSES:
            bucket = "unknown_or_unrecognized_status"
            if da is not None:
                unknown_with_deliv_at += 1
        elif st in _CANCELLED_ORDER_STATUSES:
            bucket = "cancelled_clean"
        elif st == "returned" and da is None:
            bucket = "returned_undelivered"
        elif eta is None and da is not None:
            bucket = "delivered_missing_eta"
            delivered_missing_eta_sub += 1
        elif eta is None and da is None:
            bucket = "undelivered_missing_eta"
        elif da is not None and eta is not None and da <= eta:
            bucket = "delivered_on_time"
            if st == "returned":
                returned_after_on_time += 1
        elif da is not None and eta is not None and da > eta:
            bucket = "delivered_late"
            if st == "returned":
                returned_after_late += 1
        elif da is None and eta is not None and eta < as_of_utc:
            bucket = "overdue_undelivered"
        elif da is None and eta is not None and eta >= as_of_utc and st in {"exception", "delayed"}:
            bucket = "exception_within_eta"
        else:
            bucket = "in_transit_within_eta"

        ship_buckets[bucket] += 1
        ship_bucket_by_id[s.shipment_id] = bucket
        ship_by_order[s.order_id].append((s, bucket))

        if da is not None and sa is not None and da >= sa and bucket not in {"lost_breach", "conflicting_or_invalid_data", "unknown_or_unrecognized_status"}:
            delivery_durations_hours.append((da - sa).total_seconds() / 3600.0)

        cname = (s.carrier or "").strip() or "Unassigned Carrier"
        cst = carrier_stats.setdefault(
            cname,
            {
                "carrier": cname,
                "total_shipments": 0,
                "active_shipments": 0,
                "resolved_due_shipments": 0,
                "delivered_on_time": 0,
                "delivered_late": 0,
                "overdue_undelivered": 0,
                "lost_breach": 0,
                "missing_eta": 0,
                "invalid_or_unknown": 0,
            },
        )
        cst["total_shipments"] += 1
        if bucket != "cancelled_clean":
            cst["active_shipments"] += 1
        if bucket not in {"cancelled_clean", "exception_within_eta", "in_transit_within_eta"}:
            cst["resolved_due_shipments"] += 1
        if bucket == "delivered_on_time":
            cst["delivered_on_time"] += 1
        elif bucket == "delivered_late":
            cst["delivered_late"] += 1
        elif bucket == "overdue_undelivered":
            cst["overdue_undelivered"] += 1
        elif bucket == "lost_breach":
            cst["lost_breach"] += 1
        elif bucket in {"delivered_missing_eta", "undelivered_missing_eta"}:
            cst["missing_eta"] += 1
        elif bucket in {"conflicting_or_invalid_data", "unknown_or_unrecognized_status"}:
            cst["invalid_or_unknown"] += 1

    for cst in carrier_stats.values():
        cst["strict_sla_rate"] = _safe_rate(cst["delivered_on_time"], cst["resolved_due_shipments"])

    def _summarize_ship_subset(sub_ships: list[EcomShipment]) -> dict[str, Any]:
        sub_b = {k: 0 for k in _SHIPMENT_BUCKET_ORDER}
        for ss in sub_ships:
            sub_b[ship_bucket_by_id[ss.shipment_id]] += 1
        total_u = sum(sub_b.values())
        active = total_u - sub_b["cancelled_clean"]
        resolved_due = active - sub_b["exception_within_eta"] - sub_b["in_transit_within_eta"]
        on_time = sub_b["delivered_on_time"]
        missing_eta_total = sub_b["delivered_missing_eta"] + sub_b["undelivered_missing_eta"]
        return {
            "total_unique_shipments": total_u,
            "active_shipments": active,
            "resolved_due_shipments": resolved_due,
            "buckets": sub_b,
            "strict_resolved_sla_rate": _safe_rate(on_time, resolved_due),
            "strict_all_active_sla_rate": _safe_rate(on_time, active),
            "late_rate": _safe_rate(sub_b["delivered_late"], resolved_due),
            "overdue_rate": _safe_rate(sub_b["overdue_undelivered"], resolved_due),
            "missing_eta_count": missing_eta_total,
            "sla_observability_pct": (
                round(100.0 * (1.0 - (missing_eta_total + sub_b["conflicting_or_invalid_data"] + sub_b["unknown_or_unrecognized_status"]) / float(resolved_due)), 2)
                if resolved_due > 0
                else None
            ),
        }

    def _classify_order_population(pop_orders: list[EcomOrder], *, label: str, scope_key: str) -> dict[str, Any]:
        ob: dict[str, int] = {k: 0 for k in _ORDER_SLA_BUCKET_ORDER}
        date_only_anchor_count = 0
        for o in pop_orders:
            if o.order_timestamp is None:
                date_only_anchor_count += 1
            legs = ship_by_order.get(o.order_id, [])
            total_legs = len(legs)
            if total_legs == 0:
                anchor = _effective_order_instant_utc(o)
                deadline = anchor + timedelta(hours=dispatch_sla_hours)
                if as_of_utc > deadline:
                    ob["unshipped_overdue"] += 1
                else:
                    ob["unshipped_within_dispatch_sla"] += 1
                continue

            active_b = [b for _, b in legs if b != "cancelled_clean"]
            if not active_b:
                ob["all_shipments_cancelled"] += 1
                continue

            bset = set(active_b)
            if "lost_breach" in bset:
                ob["order_has_lost_shipment"] += 1
            elif "conflicting_or_invalid_data" in bset or "unknown_or_unrecognized_status" in bset:
                ob["order_conflicting_invalid_or_unknown"] += 1
            else:
                has_deliv = bool(bset & _DELIV_SHIP_BUCKETS)
                has_undeliv = bool(bset & _UNDELIV_SHIP_BUCKETS)
                has_breach = bool(bset & _BREACH_DELIV_UNDELIV_BUCKETS)
                has_missing_eta = bool(bset & {"delivered_missing_eta", "undelivered_missing_eta"})
                if has_deliv and has_undeliv:
                    if has_breach:
                        ob["partial_delivery_breached"] += 1
                    elif has_missing_eta:
                        ob["partial_delivery_missing_eta"] += 1
                    else:
                        ob["partial_delivery_in_progress"] += 1
                elif not has_deliv:
                    if has_breach:
                        ob["all_undelivered_breached"] += 1
                    elif has_missing_eta:
                        ob["unmeasured_missing_eta"] += 1
                    elif "exception_within_eta" in bset:
                        ob["undelivered_at_risk_within_eta"] += 1
                    else:
                        ob["all_in_transit_within_eta"] += 1
                else:
                    if "delivered_late" in bset:
                        ob["all_delivered_late"] += 1
                    elif has_missing_eta:
                        ob["unmeasured_missing_eta"] += 1
                    else:
                        ob["delivered_complete_on_time"] += 1

        tot_pop = len(pop_orders)
        resolved_due_orders = (
            ob["unshipped_overdue"]
            + ob["all_shipments_cancelled"]
            + ob["order_has_lost_shipment"]
            + ob["order_conflicting_invalid_or_unknown"]
            + ob["partial_delivery_breached"]
            + ob["partial_delivery_missing_eta"]
            + ob["all_undelivered_breached"]
            + ob["all_delivered_late"]
            + ob["unmeasured_missing_eta"]
            + ob["delivered_complete_on_time"]
        )
        return {
            "population_scope": scope_key,
            "population_label": label,
            "total_population_orders": tot_pop,
            "buckets": ob,
            "resolved_due_orders": resolved_due_orders,
            "in_progress_orders": tot_pop - resolved_due_orders,
            "on_time_orders": ob["delivered_complete_on_time"],
            "strict_resolved_order_sla_rate": _safe_rate(ob["delivered_complete_on_time"], resolved_due_orders),
            "strict_all_orders_sla_rate": _safe_rate(ob["delivered_complete_on_time"], tot_pop),
            "date_only_conservative_ist_eod_anchors": date_only_anchor_count,
        }

    p5_ids = {o.order_id for o in qualifying_orders_phase5}
    p6_ids = {o.order_id for o in qualifying_purchases}
    canc_ids = {o.order_id for o in orders_in_currency if (o.order_status or "").strip().lower() in _CANCELLED_ORDER_STATUSES}

    p5_ships = [s for s in deduped_shipments if s.order_id in p5_ids]
    p6_ships = [s for s in deduped_shipments if s.order_id in p6_ids]
    canc_ships = [s for s in deduped_shipments if s.order_id in canc_ids]
    excl_non_purchase_ships = [s for s in deduped_shipments if s.order_id in p5_ids and s.order_id not in p6_ids]

    all_ship_summary = _summarize_ship_subset(deduped_shipments)
    avg_dur_hours = (
        round(sum(delivery_durations_hours) / len(delivery_durations_hours), 2)
        if delivery_durations_hours
        else None
    )

    return {
        "threshold_config": {
            "dispatch_sla_hours": dispatch_sla_hours,
            "dispatch_sla_source": dispatch_source,
            "evaluation_cutoff_utc": ecom_aggregation_service._utc_iso(as_of_utc),
            "timezone_name": "Asia/Kolkata",
        },
        "shipment_reconciliation": {
            "raw_window_shipment_rows": len(window_shipments),
            "identical_duplicate_tracking_deduplicated_count": identical_dup_excluded,
            "total_unique_shipments": len(deduped_shipments),
            "phase6_qualifying_purchase_shipments": len(p6_ships),
            "excluded_non_purchase_order_shipments": len(excl_non_purchase_ships),
            "phase5_qualifying_order_shipments": len(p5_ships),
            "cancelled_order_shipments": len(canc_ships),
        },
        "shipment_diagnostics": {
            "lost_with_timestamp_anomaly_count": lost_with_ts_anomaly,
            "returned_after_on_time_delivery_count": returned_after_on_time,
            "returned_after_late_delivery_count": returned_after_late,
            "delivered_missing_eta_count": delivered_missing_eta_sub,
            "unknown_status_with_delivered_at_count": unknown_with_deliv_at,
            "avg_delivery_duration_hours": avg_dur_hours,
            "delivery_duration_sample_size": len(delivery_durations_hours),
            "status_distribution": dict(sorted(status_distribution.items())),
        },
        "shipment_sla_all_currency": all_ship_summary,
        "shipment_sla_phase5_qualifying_orders": _summarize_ship_subset(p5_ships),
        "shipment_sla_phase6_qualifying_purchases": _summarize_ship_subset(p6_ships),
        "order_sla_phase5_qualifying_orders": _classify_order_population(
            qualifying_orders_phase5,
            label=PHASE5_QUALIFYING_ORDER_LABEL,
            scope_key="phase5_qualifying_orders",
        ),
        "order_sla_phase6_qualifying_purchases": _classify_order_population(
            qualifying_purchases,
            label=QUALIFYING_PURCHASE_LABEL,
            scope_key="phase6_qualifying_purchases",
        ),
        "carriers": sorted(carrier_stats.values(), key=lambda x: (-x["total_shipments"], x["carrier"])),
    }


def _compute_payment_metrics(
    *,
    window_orders: list[EcomOrder],
    payments_by_order: dict[str, list[EcomPayment]],
    order_eff_dates: dict[str, date],
    currency: str,
) -> dict[str, Any]:
    total_attempts = 0
    succeeded = 0
    failed = 0
    pending = 0
    chargebacks = 0
    refunded_rows = 0
    captured_amount = Decimal("0.00")
    method_breakdown: dict[str, dict[str, Any]] = {}
    daily_pay_trend: dict[str, dict[str, Any]] = {}

    for o in window_orders:
        od_str = order_eff_dates[o.order_id].isoformat()
        for p in payments_by_order.get(o.order_id, []):
            if p.currency != currency:
                continue
            total_attempts += 1
            st = (p.payment_status or "completed").strip().lower()
            meth = (p.payment_method or "unknown").strip().lower() or "unknown"
            amt = ecom_aggregation_service._to_dec(p.paid_amount) or Decimal("0.00")
            day_rec = daily_pay_trend.setdefault(
                od_str,
                {"date": od_str, "attempts": 0, "succeeded": 0, "failed": 0, "captured_amount": Decimal("0.00")},
            )
            day_rec["attempts"] += 1

            mrec = method_breakdown.setdefault(
                meth,
                {
                    "payment_method": meth,
                    "attempts": 0,
                    "succeeded": 0,
                    "failed": 0,
                    "pending": 0,
                    "chargebacks": 0,
                    "captured_amount": Decimal("0.00"),
                },
            )
            mrec["attempts"] += 1

            if st == "chargeback":
                chargebacks += 1
                mrec["chargebacks"] += 1
            elif st in _FAILED_PAYMENT_STATUSES:
                failed += 1
                mrec["failed"] += 1
                day_rec["failed"] += 1
            elif st in _PENDING_PAYMENT_STATUSES:
                pending += 1
                mrec["pending"] += 1
            elif st in _SETTLED_PAYMENT_STATUSES:
                succeeded += 1
                mrec["succeeded"] += 1
                day_rec["succeeded"] += 1
                if st in {"refunded", "partially_refunded"}:
                    refunded_rows += 1
                if st in {"completed", "paid", "settled", "captured", "partially_refunded"}:
                    captured_amount += amt
                    mrec["captured_amount"] += amt
                    day_rec["captured_amount"] += amt

    terminal_attempts = succeeded + failed + chargebacks
    for m in method_breakdown.values():
        m["captured_amount"] = str(ecom_aggregation_service._q2(m["captured_amount"]))
        m["success_rate"] = _safe_rate(m["succeeded"], m["succeeded"] + m["failed"] + m["chargebacks"])

    trend_list = [
        {
            "date": k,
            "attempts": v["attempts"],
            "succeeded": v["succeeded"],
            "failed": v["failed"],
            "captured_amount": str(ecom_aggregation_service._q2(v["captured_amount"])),
        }
        for k, v in sorted(daily_pay_trend.items())
    ]

    return {
        "currency": currency,
        "total_payment_attempts": total_attempts,
        "succeeded_attempts": succeeded,
        "failed_attempts": failed,
        "pending_attempts": pending,
        "chargeback_attempts": chargebacks,
        "refunded_or_partial_payment_rows": refunded_rows,
        "payment_success_rate": _safe_rate(succeeded, terminal_attempts),
        "total_captured_amount": str(ecom_aggregation_service._q2(captured_amount)) if total_attempts > 0 else "0.00",
        "method_breakdown": sorted(method_breakdown.values(), key=lambda x: (-x["attempts"], x["payment_method"])),
        "daily_trend": trend_list,
    }


def _compute_customer_analytics_core(
    *,
    db,
    all_orders: list[EcomOrder],
    window_orders: list[EcomOrder],
    order_eff_dates: dict[str, date],
    items_by_order: dict[str, list[EcomOrderItem]],
    payments_by_order: dict[str, list[EcomPayment]],
    returns_by_order: dict[str, list[EcomReturn]],
    all_cur_returns: list[EcomReturn],
    legacy_cache: dict[str, set[str]],
    currency: str,
    period_start: date,
    period_end: date,
    allow_sensitive: bool,
) -> dict[str, Any]:
    """Compute customer acquisition, returning, cohort retention, repeat rates, LTV & RFM segments."""
    coverages = db.query(ReturnsFeedCoverage).filter(ReturnsFeedCoverage.currency == currency).all()
    if all_orders:
        min_hist_date = min(order_eff_dates[o.order_id] for o in all_orders)
        hist_start = min(min_hist_date, period_start)
    else:
        hist_start = period_start

    hist_cov_status, hist_day_cov, hist_cov_conflicts = _evaluate_period_returns_coverage(
        db,
        currency=currency,
        period_start=hist_start,
        period_end=period_end,
        returns_rows=all_cur_returns,
    )
    win_cov_status, win_day_cov, win_cov_conflicts = _evaluate_period_returns_coverage(
        db,
        currency=currency,
        period_start=period_start,
        period_end=period_end,
        returns_rows=all_cur_returns,
    )

    hist_cls = _classify_orders_and_reconcile(
        db,
        orders=all_orders,
        order_eff_dates=order_eff_dates,
        items_by_order=items_by_order,
        payments_by_order=payments_by_order,
        returns_by_order=returns_by_order,
        day_cov_statuses=hist_day_cov,
        period_cov_status=hist_cov_status,
        legacy_cache=legacy_cache,
        all_coverages_for_cur=coverages,
    )
    win_cls = _classify_orders_and_reconcile(
        db,
        orders=window_orders,
        order_eff_dates=order_eff_dates,
        items_by_order=items_by_order,
        payments_by_order=payments_by_order,
        returns_by_order=returns_by_order,
        day_cov_statuses=win_day_cov,
        period_cov_status=win_cov_status,
        legacy_cache=legacy_cache,
        all_coverages_for_cur=coverages,
    )

    # Acquisition date = first non-chargeback qualifying purchase through period_end (IST)
    # Customers whose ONLY historical qualifying orders were chargebacks are tracked in chargeback_only_customers
    cust_acq_ts: dict[str, datetime] = {}
    cust_acq_date: dict[str, date] = {}
    cust_hist_qual_orders: dict[str, int] = defaultdict(int)
    cust_hist_net_rev: dict[str, list[Decimal | None]] = defaultdict(list)
    cust_hist_retained_orders: dict[str, int] = defaultdict(int)
    cust_chargeback_only: set[str] = set()
    cust_all_qual_ever: set[str] = set()

    for o in hist_cls["qualifying_purchases"]:
        if not o.customer_id:
            continue
        cust_all_qual_ever.add(o.customer_id)
        outcome = hist_cls["outcome_by_order"][o.order_id]
        if outcome == "chargeback_purchases":
            cust_chargeback_only.add(o.customer_id)
            continue
        cust_chargeback_only.discard(o.customer_id)
        ts_utc = _effective_order_instant_utc(o)
        eff_d = order_eff_dates[o.order_id]
        if o.customer_id not in cust_acq_ts or ts_utc < cust_acq_ts[o.customer_id]:
            cust_acq_ts[o.customer_id] = ts_utc
            cust_acq_date[o.customer_id] = eff_d
        cust_hist_qual_orders[o.customer_id] += 1
        fin = hist_cls["order_financials"].get(o.order_id, {})
        cust_hist_net_rev[o.customer_id].append(fin.get("net"))
        if outcome in {"partially_refunded_purchases", "unrefunded_active_purchases"}:
            cust_hist_retained_orders[o.customer_id] += 1

    # Window customer counts
    win_active_cids: set[str] = set()
    win_orders_by_cust: dict[str, int] = defaultdict(int)
    win_net_retained_cids: set[str] = set()
    for o in win_cls["qualifying_purchases"]:
        if not o.customer_id:
            continue
        if hist_cls["outcome_by_order"][o.order_id] == "chargeback_purchases":
            continue
        win_active_cids.add(o.customer_id)
        win_orders_by_cust[o.customer_id] += 1
        if win_cls["outcome_by_order"][o.order_id] in {"partially_refunded_purchases", "unrefunded_active_purchases"}:
            win_net_retained_cids.add(o.customer_id)

    new_cids = {cid for cid in win_active_cids if period_start <= cust_acq_date[cid] <= period_end}
    ret_cids = {cid for cid in win_active_cids if cust_acq_date[cid] < period_start}
    repeat_active_cids = {cid for cid in win_active_cids if cust_hist_qual_orders[cid] >= 2}
    lifetime_acquired = set(cust_acq_date.keys())
    lifetime_repeat_cids = {cid for cid in lifetime_acquired if cust_hist_qual_orders[cid] >= 2}

    excluded_only_cids = {
        o.customer_id for o in window_orders if o.customer_id and o.customer_id not in win_active_cids
    }

    win_unknown_cnt = win_cls["reconciliation"]["refund_classification_unknown"]
    hist_unknown_cnt = hist_cls["reconciliation"]["refund_classification_unknown"]

    # Net retained customers gated cleanly when refund classification unknown > 0
    net_retained_customers = None if win_unknown_cnt > 0 else len(win_net_retained_cids)
    verified_retained_customer_floor = len(win_net_retained_cids)

    # Gross customer LTV & refund-adjusted LTV (strict NULL propagation)
    gross_rev_complete = bool(lifetime_acquired) and all(
        all(v is not None for v in cust_hist_net_rev[cid]) for cid in lifetime_acquired
    )
    if not lifetime_acquired:
        gross_ltv_val: Decimal | None = Decimal("0.00")
        refund_adj_ltv_val: Decimal | None = Decimal("0.00")
    elif not gross_rev_complete:
        gross_ltv_val = None
        refund_adj_ltv_val = None
    else:
        tot_gross_net_rev = sum(
            (
                sum((v for v in cust_hist_net_rev[cid] if v is not None), Decimal("0.00"))
                for cid in lifetime_acquired
            ),
            Decimal("0.00"),
        )
        gross_ltv_val = ecom_aggregation_service._q2(tot_gross_net_rev / Decimal(len(lifetime_acquired)))
        if hist_cov_status in {"fully_covered", "fully_covered_zero_refunds"} and hist_unknown_cnt == 0:
            # Deduct settled returns belonging to non-chargeback historical qualifying orders
            non_cb_qids = {
                o.order_id
                for o in hist_cls["qualifying_purchases"]
                if hist_cls["outcome_by_order"][o.order_id] != "chargeback_purchases"
            }
            settled_ref_tot = sum(
                (
                    (ecom_aggregation_service._to_dec(r.refund_amount) or Decimal("0.00"))
                    for r in all_cur_returns
                    if r.order_id in non_cb_qids
                    and ecom_aggregation_service._return_settlement_info(r)[0]
                    and (ecom_aggregation_service._return_settlement_info(r)[1] or period_end) <= period_end
                ),
                Decimal("0.00"),
            )
            refund_adj_ltv_val = ecom_aggregation_service._q2(
                (tot_gross_net_rev - settled_ref_tot) / Decimal(len(lifetime_acquired))
            )
        else:
            refund_adj_ltv_val = None

    # Monthly Cohort Retention Matrix (up to most recent 12 cohort months in history through period_end)
    cohort_members: dict[str, set[str]] = defaultdict(set)
    cohort_active_by_month: dict[tuple[str, str], set[str]] = defaultdict(set)
    cohort_retained_by_month: dict[tuple[str, str], set[str]] = defaultdict(set)
    for cid, acq_d in cust_acq_date.items():
        cohort_members[f"{acq_d.year:04d}-{acq_d.month:02d}"].add(cid)

    for o in hist_cls["qualifying_purchases"]:
        cid = o.customer_id
        if not cid or cid not in cust_acq_date:
            continue
        outcome = hist_cls["outcome_by_order"][o.order_id]
        if outcome == "chargeback_purchases":
            continue
        cm = f"{cust_acq_date[cid].year:04d}-{cust_acq_date[cid].month:02d}"
        od = order_eff_dates[o.order_id]
        om = f"{od.year:04d}-{od.month:02d}"
        cohort_active_by_month[(cm, om)].add(cid)
        if outcome in {"partially_refunded_purchases", "unrefunded_active_purchases"}:
            cohort_retained_by_month[(cm, om)].add(cid)

    def _add_months(ym: str, k: int) -> str:
        y, m = int(ym[:4]), int(ym[5:7])
        tot = y * 12 + (m - 1) + k
        return f"{tot // 12:04d}-{(tot % 12) + 1:02d}"

    anchor_ym = f"{period_end.year:04d}-{period_end.month:02d}"
    sorted_cohorts = sorted(cohort_members.keys())[-12:]
    cohorts_out: list[dict[str, Any]] = []
    for cm in sorted_cohorts:
        csize = len(cohort_members[cm])
        offsets: list[dict[str, Any]] = []
        for k in range(12):
            target_ym = _add_months(cm, k)
            if target_ym > anchor_ym:
                offsets.append(
                    {
                        "offset_month": k,
                        "calendar_month": target_ym,
                        "active_customers": None,
                        "retention_pct": None,
                        "net_retained_retention_pct": None,
                    }
                )
            else:
                act_cnt = len(cohort_active_by_month.get((cm, target_ym), set()))
                ret_cnt = len(cohort_retained_by_month.get((cm, target_ym), set()))
                y, m = int(target_ym[:4]), int(target_ym[5:7])
                ms, me, _ = ecom_aggregation_service.month_bounds_ist(date(y, m, 1))
                cell_cov_ok = hist_unknown_cnt == 0 and all(
                    hist_day_cov.get(ms + timedelta(days=dx)) in {"fully_covered", "fully_covered_zero_refunds"}
                    for dx in range((min(me, period_end) - ms).days + 1)
                    if (ms + timedelta(days=dx)) >= hist_start
                )
                offsets.append(
                    {
                        "offset_month": k,
                        "calendar_month": target_ym,
                        "active_customers": act_cnt,
                        "retention_pct": round((100.0 * act_cnt) / float(csize), 2) if csize > 0 else None,
                        "net_retained_retention_pct": (
                            round((100.0 * ret_cnt) / float(csize), 2) if (csize > 0 and cell_cov_ok) else None
                        ),
                    }
                )
        cohorts_out.append({"cohort_month": cm, "cohort_size": csize, "retention": offsets})

    # Customer segmentation + RFM distribution (over lifetime_acquired up through period_end)
    segments = {
        "vip_repeat": 0,
        "loyal_returning": 0,
        "multi_order_new": 0,
        "single_purchase_new": 0,
        "at_risk_inactive": 0,
    }
    rfm_records: list[dict[str, Any]] = []
    cust_last_date: dict[str, date] = {}
    for o in hist_cls["qualifying_purchases"]:
        if not o.customer_id or hist_cls["outcome_by_order"][o.order_id] == "chargeback_purchases":
            continue
        ed = order_eff_dates[o.order_id]
        if o.customer_id not in cust_last_date or ed > cust_last_date[o.customer_id]:
            cust_last_date[o.customer_id] = ed

    cust_rows_map: dict[str, EcomCustomer] = {}
    if lifetime_acquired:
        c_ids_list = sorted(lifetime_acquired)
        for idx in range(0, len(c_ids_list), _QUERY_CHUNK):
            for cobj in db.query(EcomCustomer).filter(EcomCustomer.customer_id.in_(c_ids_list[idx : idx + _QUERY_CHUNK])).all():
                cust_rows_map[cobj.customer_id] = cobj

    for cid in sorted(lifetime_acquired):
        freq = cust_hist_qual_orders[cid]
        acq_d = cust_acq_date[cid]
        last_d = cust_last_date[cid]
        recency_days = max(0, (period_end - last_d).days)
        in_win = cid in win_active_cids
        c_net_list = cust_hist_net_rev[cid]
        c_monetary = (
            ecom_aggregation_service._q2(sum((v for v in c_net_list if v is not None), Decimal("0.00")))
            if all(v is not None for v in c_net_list)
            else None
        )
        if not in_win and recency_days > 90:
            segments["at_risk_inactive"] += 1
        elif freq >= 3:
            segments["vip_repeat"] += 1
        elif acq_d < period_start and freq >= 2:
            segments["loyal_returning"] += 1
        elif period_start <= acq_d <= period_end and freq >= 2:
            segments["multi_order_new"] += 1
        elif period_start <= acq_d <= period_end:
            segments["single_purchase_new"] += 1
        else:
            segments["at_risk_inactive"] += 1

        rfm_records.append(
            {
                "customer_id": cid,
                "recency_days": recency_days,
                "frequency": freq,
                "monetary": c_monetary,
            }
        )

    # RFM tier summary (1..5 R/F/M bucketing cleanly over available buyers)
    rfm_summary = {"available": bool(rfm_records), "monetary_complete": gross_rev_complete, "tiers": []}
    if rfm_records:
        rec_vals = sorted(r["recency_days"] for r in rfm_records)
        freq_vals = sorted(r["frequency"] for r in rfm_records)
        mon_vals = sorted(r["monetary"] for r in rfm_records if r["monetary"] is not None)

        def _score_bucket(val, sorted_list, reverse: bool = False) -> int:
            if not sorted_list:
                return 3
            n = len(sorted_list)
            pos = sorted_list.index(val)
            pct = pos / max(1, n - 1) if n > 1 else 0.5
            raw = int(round((1.0 - pct if reverse else pct) * 4)) + 1
            return max(1, min(5, raw))

        tier_counts: dict[str, int] = defaultdict(int)
        for rec in rfm_records:
            r_sc = _score_bucket(rec["recency_days"], rec_vals, reverse=True)
            f_sc = min(5, rec["frequency"])
            m_sc = _score_bucket(rec["monetary"], mon_vals, reverse=False) if rec["monetary"] is not None else None
            avg_sc = (r_sc + f_sc + (m_sc or 3)) / 3.0
            if avg_sc >= 4.0:
                tname = "Champions"
            elif avg_sc >= 3.0:
                tname = "Loyal"
            elif rec["recency_days"] <= 30:
                tname = "Promising"
            elif rec["recency_days"] > 90:
                tname = "At Risk"
            else:
                tname = "Regular"
            tier_counts[tname] += 1
        rfm_summary["tiers"] = [{"segment": k, "customer_count": v} for k, v in sorted(tier_counts.items())]

    top_customers_out: list[dict[str, Any]] = []
    ranked_rfm = sorted(
        rfm_records,
        key=lambda x: (x["monetary"] if x["monetary"] is not None else Decimal("-1"), x["frequency"], -x["recency_days"], x["customer_id"]),
        reverse=True,
    )[:25]
    for r in ranked_rfm:
        cobj = cust_rows_map.get(r["customer_id"])
        row_dict: dict[str, Any] = {
            "customer_id": r["customer_id"],
            "orders_count": r["frequency"],
            "recency_days": r["recency_days"],
            "gross_net_revenue": str(r["monetary"]) if r["monetary"] is not None else None,
            "region": cobj.region if cobj else None,
            "state": cobj.state if cobj else None,
            "segment": cobj.segment if cobj else None,
        }
        if allow_sensitive and cobj is not None:
            row_dict["customer_name"] = cobj.customer_name
            row_dict["customer_email"] = cobj.customer_email
        top_customers_out.append(row_dict)

    active_cnt = len(win_active_cids)
    total_win_orders = sum(win_orders_by_cust.values())
    return {
        "population_label": QUALIFYING_PURCHASE_LABEL,
        "currency": currency,
        "date_from": period_start.isoformat(),
        "date_to": period_end.isoformat(),
        "active_customers": active_cnt,
        "new_customers": len(new_cids),
        "returning_customers": len(ret_cids),
        "net_retained_customers": net_retained_customers,
        "verified_retained_customer_floor": verified_retained_customer_floor,
        "refund_classification_unknown_orders_in_window": win_unknown_cnt,
        "chargeback_only_customers": len(cust_chargeback_only),
        "excluded_non_purchase_window_customers": len(excluded_only_cids),
        "lifetime_acquired_customers": len(lifetime_acquired),
        "period_repeat_buyer_rate": _safe_rate(len(repeat_active_cids), active_cnt),
        "returning_customer_share": _safe_rate(len(ret_cids), active_cnt),
        "cumulative_repeat_rate_to_date": _safe_rate(len(lifetime_repeat_cids), len(lifetime_acquired)),
        "avg_purchase_frequency": round(float(total_win_orders) / float(active_cnt), 4) if active_cnt > 0 else None,
        "gross_customer_ltv": str(gross_ltv_val) if gross_ltv_val is not None else None,
        "refund_adjusted_ltv": str(refund_adj_ltv_val) if refund_adj_ltv_val is not None else None,
        "returns_coverage_status": win_cov_status,
        "historical_returns_coverage_status": hist_cov_status,
        "coverage_conflicts": sorted(set(hist_cov_conflicts + win_cov_conflicts)),
        "customer_segments": segments,
        "rfm_analysis": rfm_summary,
        "monthly_cohort_retention": cohorts_out,
        "top_customers": top_customers_out,
        "pii_included": allow_sensitive,
        "win_classification": win_cls,
    }


def _compute_product_and_category_analytics(
    *,
    db,
    currency: str,
    period_start: date,
    period_end: date,
    qualifying_purchases: list[EcomOrder],
    items_by_order: dict[str, list[EcomOrderItem]],
    returns_by_order: dict[str, list[EcomReturn]],
    all_cur_returns: list[EcomReturn],
    limit: int = 50,
    page: int = 1,
    page_size: int = 25,
) -> dict[str, Any]:
    """Compute SKU/category sales, margin, strict attributed return rate & ATP inventory."""
    cov_status, _, cov_conflicts = _evaluate_period_returns_coverage(
        db,
        currency=currency,
        period_start=period_start,
        period_end=period_end,
        returns_rows=all_cur_returns,
    )
    full_cov = cov_status in {"fully_covered", "fully_covered_zero_refunds"}

    cats = {c.category_id: c.category_name for c in db.query(EcomCategory).all()}
    prods = {p.product_id: p for p in db.query(EcomProduct).all()}

    sku_sold_units: dict[str, int] = defaultdict(int)
    sku_gross_vals: dict[str, list[Decimal | None]] = defaultdict(list)
    sku_net_vals: dict[str, list[Decimal | None]] = defaultdict(list)
    sku_cost_vals: dict[str, list[Decimal | None]] = defaultdict(list)
    sku_order_ids: dict[str, set[str]] = defaultdict(set)
    sku_trend: dict[str, dict[str, Any]] = defaultdict(dict)
    cat_stats: dict[str, dict[str, Any]] = {}

    q_orders_by_id = {o.order_id: o for o in qualifying_purchases}
    item_by_id: dict[str, EcomOrderItem] = {}

    for o in qualifying_purchases:
        od_str = ecom_aggregation_service._effective_order_date(o).isoformat()
        for it in items_by_order.get(o.order_id, []):
            item_by_id[it.order_item_id] = it
            if it.currency != currency:
                continue
            pid = it.product_id
            qty = int(it.quantity or 0)
            sku_sold_units[pid] += qty
            sku_order_ids[pid].add(o.order_id)

            lg = ecom_aggregation_service._effective_item_field_val(it, "line_gross_amount")
            ld = ecom_aggregation_service._effective_item_field_val(it, "discount_amount")
            ln = ecom_aggregation_service._effective_item_field_val(it, "line_sales_amount")
            if ln is None and lg is not None and ld is not None:
                ln = ecom_aggregation_service._q2(lg - ld)
            lc = ecom_aggregation_service._effective_item_field_val(it, "line_cost_amount")

            sku_gross_vals[pid].append(lg)
            sku_net_vals[pid].append(ln)
            sku_cost_vals[pid].append(lc)

            tr_day = sku_trend[pid].setdefault(od_str, {"date": od_str, "units_sold": 0, "net_sales": Decimal("0.00"), "net_ok": True})
            tr_day["units_sold"] += qty
            if ln is None:
                tr_day["net_ok"] = False
            else:
                tr_day["net_sales"] += ln

            pobj = prods.get(pid)
            cname = cats.get(pobj.category_id) if (pobj and pobj.category_id and pobj.category_id in cats) else "Uncategorized"
            c_rec = cat_stats.setdefault(
                cname,
                {"category_name": cname, "units_sold": 0, "order_ids": set(), "net_vals": [], "cost_vals": []},
            )
            c_rec["units_sold"] += qty
            c_rec["order_ids"].add(o.order_id)
            c_rec["net_vals"].append(ln)
            c_rec["cost_vals"].append(lc)

    # Strict return attribution across non-rejected returns attached to period qualifying_purchases
    sku_settled_ret_qty: dict[str, int] = defaultdict(int)
    sku_total_ret_qty: dict[str, int] = defaultdict(int)
    sku_settled_ret_amt: dict[str, Decimal] = defaultdict(lambda: Decimal("0.00"))
    unattributed_order_ids: set[str] = set()
    mismatched_skus: set[str] = set()
    unattributed_return_count = 0
    unattributed_refund_amount = Decimal("0.00")

    for oid in q_orders_by_id:
        for r in returns_by_order.get(oid, []):
            if r.currency != currency:
                continue
            rst = (r.return_status or "requested").strip().lower()
            if rst in _EXCLUDED_RETURN_STATUSES:
                continue
            is_settled = ecom_aggregation_service._return_settlement_info(r)[0]
            rq = int(r.quantity_returned or 1)
            ra = ecom_aggregation_service._to_dec(r.refund_amount) or Decimal("0.00")

            oi = item_by_id.get(r.order_item_id) if r.order_item_id else None
            if r.order_item_id and oi is not None and r.product_id and oi.product_id != r.product_id:
                mismatched_skus.add(oi.product_id)
                mismatched_skus.add(r.product_id)
                continue

            target_pid = oi.product_id if oi is not None else r.product_id
            if not target_pid:
                unattributed_order_ids.add(oid)
                unattributed_return_count += 1
                if is_settled:
                    unattributed_refund_amount += ra
                continue

            sku_total_ret_qty[target_pid] += rq
            if is_settled:
                sku_settled_ret_qty[target_pid] += rq
                sku_settled_ret_amt[target_pid] += ra

    # Latest inventory snapshot per (product_id, warehouse_code)
    inv_rows = db.query(EcomInventory).filter(EcomInventory.currency == currency).all()
    latest_inv: dict[tuple[str, str], EcomInventory] = {}
    for inv in inv_rows:
        key = (inv.product_id, inv.warehouse_code)
        prev = latest_inv.get(key)
        if prev is None or (_to_utc(inv.snapshot_at) or _to_utc(inv.updated_at) or datetime.min.replace(tzinfo=timezone.utc)) >= (
            _to_utc(prev.snapshot_at) or _to_utc(prev.updated_at) or datetime.min.replace(tzinfo=timezone.utc)
        ):
            latest_inv[key] = inv

    inv_by_prod: dict[str, dict[str, Any]] = {}
    low_stock_items: list[dict[str, Any]] = []
    out_of_stock_items: list[dict[str, Any]] = []
    for (pid, wh), inv in latest_inv.items():
        atp = max(0, int(inv.stock_on_hand or 0) - int(inv.reserved_qty or 0))
        rec = inv_by_prod.setdefault(
            pid,
            {"stock_on_hand": 0, "reserved_qty": 0, "available_to_promise": 0, "warehouses": 0, "is_low_stock": False, "is_out_of_stock": False},
        )
        rec["stock_on_hand"] += int(inv.stock_on_hand or 0)
        rec["reserved_qty"] += int(inv.reserved_qty or 0)
        rec["available_to_promise"] += atp
        rec["warehouses"] += 1
        if atp == 0:
            rec["is_out_of_stock"] = True
            pobj = prods.get(pid)
            out_of_stock_items.append(
                {
                    "product_id": pid,
                    "product_name": pobj.product_name if pobj else pid,
                    "warehouse_code": wh,
                    "stock_on_hand": int(inv.stock_on_hand or 0),
                    "reserved_qty": int(inv.reserved_qty or 0),
                    "available_to_promise": atp,
                    "reorder_level": int(inv.reorder_level or 0),
                }
            )
        elif atp <= int(inv.reorder_level or 0):
            rec["is_low_stock"] = True
            pobj = prods.get(pid)
            low_stock_items.append(
                {
                    "product_id": pid,
                    "product_name": pobj.product_name if pobj else pid,
                    "warehouse_code": wh,
                    "stock_on_hand": int(inv.stock_on_hand or 0),
                    "reserved_qty": int(inv.reserved_qty or 0),
                    "available_to_promise": atp,
                    "reorder_level": int(inv.reorder_level or 0),
                }
            )

    # Product reviews aggregation
    rev_rows = db.query(EcomProductReview).all()
    rev_by_prod: dict[str, list[float]] = defaultdict(list)
    for rv in rev_rows:
        if rv.rating is not None:
            rev_by_prod[rv.product_id].append(float(rv.rating))

    products_out: list[dict[str, Any]] = []
    all_pids = sorted(set(sku_sold_units.keys()) | set(prods.keys()))
    active_products_count = sum(1 for p in prods.values() if bool(p.is_active))
    products_sold_count = len(sku_sold_units)

    for pid in all_pids:
        pobj = prods.get(pid)
        sold = sku_sold_units.get(pid, 0)
        if sold == 0 and pid not in inv_by_prod:
            continue
        nv_list = sku_net_vals.get(pid, [])
        cv_list = sku_cost_vals.get(pid, [])
        gv_list = sku_gross_vals.get(pid, [])
        net_sum = (
            ecom_aggregation_service._q2(sum((v for v in nv_list if v is not None), Decimal("0.00")))
            if nv_list and all(v is not None for v in nv_list)
            else (Decimal("0.00") if sold == 0 else None)
        )
        cost_sum = (
            ecom_aggregation_service._q2(sum((v for v in cv_list if v is not None), Decimal("0.00")))
            if cv_list and all(v is not None for v in cv_list)
            else None
        )
        gross_sum = (
            ecom_aggregation_service._q2(sum((v for v in gv_list if v is not None), Decimal("0.00")))
            if gv_list and all(v is not None for v in gv_list)
            else (Decimal("0.00") if sold == 0 else None)
        )
        margin_pct = (
            round(float((net_sum - cost_sum) / net_sum) * 100.0, 2)
            if (net_sum is not None and cost_sum is not None and net_sum > Decimal("0.00"))
            else None
        )

        # Return attribution safety check per SKU
        sku_touched_unattr = bool(sku_order_ids.get(pid, set()) & unattributed_order_ids)
        sku_mismatched = pid in mismatched_skus
        s_ret_qty = sku_settled_ret_qty.get(pid, 0)
        t_ret_qty = sku_total_ret_qty.get(pid, 0)
        if not full_cov:
            ret_status = f"unavailable_{cov_status}"
            ret_rate = None
            ref_rate = None
        elif sku_mismatched:
            ret_status = "unavailable_item_product_mismatch"
            ret_rate = None
            ref_rate = None
        elif sku_touched_unattr:
            ret_status = "unavailable_unattributed_order_returns"
            ret_rate = None
            ref_rate = None
        elif sold == 0:
            ret_status = "no_units_sold"
            ret_rate = None
            ref_rate = None
        else:
            ret_status = "attributed_full_coverage"
            ret_rate = round(float(s_ret_qty) / float(sold), 6)
            ref_rate = (
                round(float(sku_settled_ret_amt.get(pid, Decimal("0.00")) / net_sum), 6)
                if (net_sum is not None and net_sum > Decimal("0.00"))
                else None
            )

        revs = rev_by_prod.get(pid, [])
        inv_info = inv_by_prod.get(pid, {"stock_on_hand": 0, "reserved_qty": 0, "available_to_promise": 0, "is_low_stock": False, "is_out_of_stock": False})
        cname = cats.get(pobj.category_id) if (pobj and pobj.category_id and pobj.category_id in cats) else "Uncategorized"
        trend_list = [
            {
                "date": tv["date"],
                "units_sold": tv["units_sold"],
                "net_sales": str(ecom_aggregation_service._q2(tv["net_sales"])) if tv["net_ok"] else None,
            }
            for _, tv in sorted(sku_trend.get(pid, {}).items())
        ]
        products_out.append(
            {
                "product_id": pid,
                "sku": pobj.sku if pobj else None,
                "product_name": pobj.product_name if pobj else pid,
                "category_name": cname,
                "units_sold": sold,
                "gross_revenue": str(gross_sum) if gross_sum is not None else None,
                "net_revenue": str(net_sum) if net_sum is not None else None,
                "total_cost": str(cost_sum) if cost_sum is not None else None,
                "margin_pct": margin_pct,
                "settled_returned_units": s_ret_qty if ret_status == "attributed_full_coverage" else None,
                "total_non_rejected_returned_units": t_ret_qty if ret_status == "attributed_full_coverage" else None,
                "settled_refund_amount": str(ecom_aggregation_service._q2(sku_settled_ret_amt.get(pid, Decimal("0.00"))))
                if ret_status == "attributed_full_coverage"
                else None,
                "return_rate": ret_rate,
                "refund_rate": ref_rate,
                "return_attribution_status": ret_status,
                "stock_on_hand": inv_info["stock_on_hand"],
                "reserved_qty": inv_info["reserved_qty"],
                "available_to_promise": inv_info["available_to_promise"],
                "avg_rating": round(sum(revs) / len(revs), 2) if revs else None,
                "review_count": len(revs),
                "trend": trend_list,
            }
        )

    products_out.sort(
        key=lambda x: (Decimal(x["net_revenue"]) if x["net_revenue"] is not None else Decimal("-1"), x["units_sold"], x["product_id"]),
        reverse=True,
    )

    cats_out: list[dict[str, Any]] = []
    for cname, cr in sorted(cat_stats.items()):
        nv = cr["net_vals"]
        cv = cr["cost_vals"]
        c_net = ecom_aggregation_service._q2(sum((v for v in nv if v is not None), Decimal("0.00"))) if (nv and all(v is not None for v in nv)) else None
        c_cost = ecom_aggregation_service._q2(sum((v for v in cv if v is not None), Decimal("0.00"))) if (cv and all(v is not None for v in cv)) else None
        cats_out.append(
            {
                "category_name": cname,
                "units_sold": cr["units_sold"],
                "orders_count": len(cr["order_ids"]),
                "net_revenue": str(c_net) if c_net is not None else None,
                "total_cost": str(c_cost) if c_cost is not None else None,
                "margin_pct": round(float((c_net - c_cost) / c_net) * 100.0, 2) if (c_net is not None and c_cost is not None and c_net > Decimal("0.00")) else None,
            }
        )
    cats_out.sort(
        key=lambda x: (Decimal(x["net_revenue"]) if x["net_revenue"] is not None else Decimal("-1"), x["units_sold"], x["category_name"]),
        reverse=True,
    )

    total_p = len(products_out)
    start_idx = (page - 1) * page_size
    end_idx = start_idx + page_size
    return {
        "currency": currency,
        "period_start": period_start.isoformat(),
        "period_end": period_end.isoformat(),
        "returns_coverage_status": cov_status,
        "coverage_conflicts": cov_conflicts,
        "active_products_catalog_count": active_products_count,
        "products_sold_count": products_sold_count,
        "unattributed_return_count": unattributed_return_count,
        "unattributed_refund_amount": str(ecom_aggregation_service._q2(unattributed_refund_amount)),
        "mismatched_sku_count": len(mismatched_skus),
        "top_products": products_out[: max(1, min(100, limit))],
        "pagination": {
            "page": page,
            "page_size": page_size,
            "total": total_p,
            "total_pages": (total_p + page_size - 1) // page_size if total_p else 0,
        },
        "items": products_out[start_idx:end_idx],
        "categories": cats_out,
        "inventory_summary": {
            "total_tracked_skus": len(inv_by_prod),
            "low_stock_count": len(low_stock_items),
            "out_of_stock_count": len(out_of_stock_items),
            "low_stock_items": low_stock_items[:50],
            "out_of_stock_items": out_of_stock_items[:50],
        },
    }


def _compute_geography_metrics(
    *,
    db,
    qualifying_purchases: list[EcomOrder],
    order_financials: dict[str, dict[str, Any]],
    currency: str,
) -> dict[str, Any]:
    cust_ids = sorted({o.customer_id for o in qualifying_purchases if o.customer_id})
    cust_map: dict[str, EcomCustomer] = {}
    for idx in range(0, len(cust_ids), _QUERY_CHUNK):
        for c in db.query(EcomCustomer).filter(EcomCustomer.customer_id.in_(cust_ids[idx : idx + _QUERY_CHUNK])).all():
            cust_map[c.customer_id] = c

    by_region_state: dict[tuple[str, str], dict[str, Any]] = {}
    missing_geo_orders = 0

    for o in qualifying_purchases:
        c = cust_map.get(o.customer_id) if o.customer_id else None
        region = (o.shipping_region or (c.region if c else None) or "").strip() or "Unassigned / Missing Address"
        state = (o.shipping_state or (c.state if c else None) or "").strip() or "Unassigned / Missing Address"
        if region == "Unassigned / Missing Address" and state == "Unassigned / Missing Address":
            missing_geo_orders += 1

        rec = by_region_state.setdefault(
            (region, state),
            {"region": region, "state": state, "qualifying_purchases": 0, "units_sold": 0, "net_vals": [], "customers": set()},
        )
        fin = order_financials.get(o.order_id, {})
        rec["qualifying_purchases"] += 1
        rec["units_sold"] += int(fin.get("units") or 0)
        rec["net_vals"].append(fin.get("net"))
        if o.customer_id:
            rec["customers"].add(o.customer_id)

    items: list[dict[str, Any]] = []
    region_rollup: dict[str, dict[str, Any]] = {}
    for (_, _), rec in sorted(by_region_state.items()):
        nv = rec["net_vals"]
        net_s = ecom_aggregation_service._q2(sum((v for v in nv if v is not None), Decimal("0.00"))) if (nv and all(v is not None for v in nv)) else None
        items.append(
            {
                "region": rec["region"],
                "state": rec["state"],
                "qualifying_purchases": rec["qualifying_purchases"],
                "unique_customers": len(rec["customers"]),
                "units_sold": rec["units_sold"],
                "net_revenue": str(net_s) if net_s is not None else None,
            }
        )
        rr = region_rollup.setdefault(
            rec["region"],
            {"region": rec["region"], "qualifying_purchases": 0, "units_sold": 0, "net_vals": [], "customers": set()},
        )
        rr["qualifying_purchases"] += rec["qualifying_purchases"]
        rr["units_sold"] += rec["units_sold"]
        rr["net_vals"].extend(nv)
        rr["customers"].update(rec["customers"])

    regions_out: list[dict[str, Any]] = []
    for rname, rr in sorted(region_rollup.items()):
        nv = rr["net_vals"]
        rnet = ecom_aggregation_service._q2(sum((v for v in nv if v is not None), Decimal("0.00"))) if (nv and all(v is not None for v in nv)) else None
        regions_out.append(
            {
                "region": rname,
                "qualifying_purchases": rr["qualifying_purchases"],
                "unique_customers": len(rr["customers"]),
                "units_sold": rr["units_sold"],
                "net_revenue": str(rnet) if rnet is not None else None,
            }
        )

    items.sort(
        key=lambda x: (Decimal(x["net_revenue"]) if x["net_revenue"] is not None else Decimal("-1"), x["qualifying_purchases"], x["region"], x["state"]),
        reverse=True,
    )
    regions_out.sort(
        key=lambda x: (Decimal(x["net_revenue"]) if x["net_revenue"] is not None else Decimal("-1"), x["qualifying_purchases"], x["region"]),
        reverse=True,
    )
    return {
        "currency": currency,
        "missing_address_orders": missing_geo_orders,
        "regions": regions_out,
        "by_region_state": items,
    }


def _aggregate_financials_for_orders(
    *,
    orders_list: list[EcomOrder],
    order_financials: dict[str, dict[str, Any]],
    settled_returns: list[EcomReturn],
    cov_status: str,
) -> dict[str, Any]:
    """Compute NULL-preserving aggregate financials over qualifying_purchases."""
    q_cnt = len(orders_list)
    units = sum(int(order_financials.get(o.order_id, {}).get("units") or 0) for o in orders_list)

    def _sum_field(key: str) -> Decimal | None:
        if q_cnt == 0:
            return Decimal("0.00")
        vals = [order_financials.get(o.order_id, {}).get(key) for o in orders_list]
        if any(v is None for v in vals):
            return None
        return ecom_aggregation_service._q2(sum((v for v in vals if v is not None), Decimal("0.00")))

    gross_sales = _sum_field("gross")
    discounts = _sum_field("disc")
    net_rev = _sum_field("net")
    tax_amt = _sum_field("tax")
    ship_amt = _sum_field("ship")
    cost_amt = _sum_field("cost")
    aov = ecom_aggregation_service._q2(net_rev / Decimal(q_cnt)) if (q_cnt > 0 and net_rev is not None) else None

    if cov_status in {"fully_covered", "fully_covered_zero_refunds"}:
        refund_amt: Decimal | None = ecom_aggregation_service._q2(
            sum(((ecom_aggregation_service._to_dec(r.refund_amount) or Decimal("0.00")) for r in settled_returns), Decimal("0.00"))
        )
    else:
        refund_amt = None

    net_after_refunds = ecom_aggregation_service._q2(net_rev - refund_amt) if (net_rev is not None and refund_amt is not None) else None
    gross_profit = ecom_aggregation_service._q2(net_rev - cost_amt) if (net_rev is not None and cost_amt is not None) else None
    net_profit = ecom_aggregation_service._q2(net_after_refunds - cost_amt) if (net_after_refunds is not None and cost_amt is not None) else None
    refund_rate = _safe_rate(refund_amt, net_rev) if (refund_amt is not None and net_rev is not None and net_rev > Decimal("0.00")) else None

    return {
        "units_sold": units,
        "gross_sales": gross_sales,
        "total_discounts": discounts,
        "net_revenue": net_rev,
        "tax_amount": tax_amt,
        "shipping_amount": ship_amt,
        "total_cost": cost_amt,
        "refund_amount": refund_amt,
        "net_revenue_after_refunds": net_after_refunds,
        "gross_profit": gross_profit,
        "net_profit": net_profit,
        "avg_order_value": aov,
        "refund_rate": refund_rate,
    }


def get_executive_analytics(
    *,
    currency: str = "INR",
    date_from: date | None = None,
    date_to: date | None = None,
    dispatch_sla_hours: int | None = None,
    principal: AuthenticatedPrincipal | None = None,
    db: Any = None,
) -> dict[str, Any]:
    """Return executive KPI cards, Phase 5/6 reconciliation, trends, and cross-domain highlights."""
    clean_cur = _norm_cur(currency)
    assert clean_cur is not None
    sla_hours, sla_src = _resolve_dispatch_sla_hours(dispatch_sla_hours)

    own_db = db is None
    db = db if db is not None else SessionLocal()
    try:
        p_start, p_end = _resolve_date_window(db, currency=clean_cur, date_from=date_from, date_to=date_to)
        span_days = (p_end - p_start).days + 1
        prev_end = p_start - timedelta(days=1)
        prev_start = prev_end - timedelta(days=span_days - 1)

        ctx = _load_currency_orders_context(db, currency=clean_cur, period_start=p_start, period_end=p_end, full_history_through=p_end)
        cust_res = _compute_customer_analytics_core(
            db=db,
            all_orders=ctx["all_orders"],
            window_orders=ctx["window_orders"],
            order_eff_dates=ctx["order_eff_dates"],
            items_by_order=ctx["items_by_order"],
            payments_by_order=ctx["payments_by_order"],
            returns_by_order=ctx["returns_by_order"],
            all_cur_returns=ctx["all_cur_returns"],
            legacy_cache=ctx["legacy_cache"],
            currency=clean_cur,
            period_start=p_start,
            period_end=p_end,
            allow_sensitive=_can_view_sensitive(principal),
        )
        win_cls = cust_res["win_classification"]
        q_purchases = win_cls["qualifying_purchases"]
        q_orders_p5 = win_cls["qualifying_orders_phase5"]

        # Settled returns settled inside [p_start, p_end]
        win_settled_rets = [
            r for r in ctx["all_cur_returns"]
            if ecom_aggregation_service._return_settlement_info(r)[0]
            and ecom_aggregation_service._return_settlement_info(r)[1] is not None
            and p_start <= ecom_aggregation_service._return_settlement_info(r)[1] <= p_end  # type: ignore[operator]
        ]
        fin = _aggregate_financials_for_orders(
            orders_list=q_purchases,
            order_financials=win_cls["order_financials"],
            settled_returns=win_settled_rets,
            cov_status=cust_res["returns_coverage_status"],
        )

        # Prior comparison window over [prev_start, prev_end]
        prev_win_orders = [
            o for o in ctx["all_orders"] if prev_start <= ctx["order_eff_dates"][o.order_id] <= prev_end
        ]
        prev_cov_status, prev_day_cov, _ = _evaluate_period_returns_coverage(
            db, currency=clean_cur, period_start=prev_start, period_end=prev_end, returns_rows=ctx["all_cur_returns"]
        )
        prev_cls = _classify_orders_and_reconcile(
            db,
            orders=prev_win_orders,
            order_eff_dates=ctx["order_eff_dates"],
            items_by_order=ctx["items_by_order"],
            payments_by_order=ctx["payments_by_order"],
            returns_by_order=ctx["returns_by_order"],
            day_cov_statuses=prev_day_cov,
            period_cov_status=prev_cov_status,
            legacy_cache=ctx["legacy_cache"],
            all_coverages_for_cur=db.query(ReturnsFeedCoverage).filter(ReturnsFeedCoverage.currency == clean_cur).all(),
        )
        prev_settled_rets = [
            r for r in ctx["all_cur_returns"]
            if ecom_aggregation_service._return_settlement_info(r)[0]
            and ecom_aggregation_service._return_settlement_info(r)[1] is not None
            and prev_start <= ecom_aggregation_service._return_settlement_info(r)[1] <= prev_end  # type: ignore[operator]
        ]
        prev_fin = _aggregate_financials_for_orders(
            orders_list=prev_cls["qualifying_purchases"],
            order_financials=prev_cls["order_financials"],
            settled_returns=prev_settled_rets,
            cov_status=prev_cov_status,
        )
        order_growth_pct, _ = ecom_aggregation_service.compute_pct_delta(
            Decimal(len(q_purchases)), Decimal(len(prev_cls["qualifying_purchases"]))
        )
        rev_growth_pct, _ = ecom_aggregation_service.compute_pct_delta(fin["net_revenue"], prev_fin["net_revenue"])

        pay_metrics = _compute_payment_metrics(
            window_orders=ctx["window_orders"],
            payments_by_order=ctx["payments_by_order"],
            order_eff_dates=ctx["order_eff_dates"],
            currency=clean_cur,
        )
        shipments = db.query(EcomShipment).filter(EcomShipment.currency == clean_cur).all()
        sla_metrics = _build_shipment_and_order_sla_metrics(
            orders_in_currency=ctx["window_orders"],
            qualifying_orders_phase5=q_orders_p5,
            qualifying_purchases=q_purchases,
            shipments_in_currency=shipments,
            order_eff_dates=ctx["order_eff_dates"],
            period_start=p_start,
            period_end=p_end,
            dispatch_sla_hours=sla_hours,
            dispatch_source=sla_src,
            as_of_utc=datetime.now(timezone.utc),
        )
        prod_cat = _compute_product_and_category_analytics(
            db=db,
            currency=clean_cur,
            period_start=p_start,
            period_end=p_end,
            qualifying_purchases=q_purchases,
            items_by_order=ctx["items_by_order"],
            returns_by_order=ctx["returns_by_order"],
            all_cur_returns=ctx["all_cur_returns"],
            limit=10,
        )

        # Daily trend over [p_start, p_end]
        by_day_orders: dict[date, list[EcomOrder]] = defaultdict(list)
        for o in q_purchases:
            by_day_orders[ctx["order_eff_dates"][o.order_id]].append(o)
        by_day_all_cnt: dict[date, int] = defaultdict(int)
        by_day_canc_cnt: dict[date, int] = defaultdict(int)
        for o in ctx["window_orders"]:
            od_eff = ctx["order_eff_dates"][o.order_id]
            by_day_all_cnt[od_eff] += 1
            if (o.order_status or "").strip().lower() in _CANCELLED_ORDER_STATUSES:
                by_day_canc_cnt[od_eff] += 1
        by_day_rets: dict[date, list[EcomReturn]] = defaultdict(list)
        for r in win_settled_rets:
            ed = ecom_aggregation_service._return_settlement_info(r)[1]
            if ed is not None:
                by_day_rets[ed].append(r)

        by_channel_orders: dict[str, list[EcomOrder]] = defaultdict(list)
        for o in q_purchases:
            ch = (o.sales_channel or "").strip() or "(unassigned)"
            by_channel_orders[ch].append(o)
        channel_breakdown: list[dict[str, Any]] = []
        for ch_name, ch_orders in sorted(by_channel_orders.items()):
            ch_fin = _aggregate_financials_for_orders(
                orders_list=ch_orders,
                order_financials=win_cls["order_financials"],
                settled_returns=[],
                cov_status="no_returns_feed",
            )
            channel_breakdown.append(
                {
                    "sales_channel": ch_name,
                    "qualifying_purchases": len(ch_orders),
                    "units_sold": ch_fin["units_sold"],
                    "net_revenue": str(ch_fin["net_revenue"]) if ch_fin["net_revenue"] is not None else None,
                    "avg_order_value": str(ch_fin["avg_order_value"]) if ch_fin["avg_order_value"] is not None else None,
                }
            )

        _, day_cov_map, _ = _evaluate_period_returns_coverage(
            db, currency=clean_cur, period_start=p_start, period_end=p_end, returns_rows=ctx["all_cur_returns"]
        )
        daily_trend: list[dict[str, Any]] = []
        d_cur = p_start
        while d_cur <= p_end:
            d_orders = by_day_orders.get(d_cur, [])
            d_rets = by_day_rets.get(d_cur, [])
            dcov = day_cov_map.get(d_cur, "no_returns_feed")
            dfin = _aggregate_financials_for_orders(
                orders_list=d_orders,
                order_financials=win_cls["order_financials"],
                settled_returns=d_rets,
                cov_status=dcov,
            )
            d_tot = by_day_all_cnt.get(d_cur, 0)
            d_canc = by_day_canc_cnt.get(d_cur, 0)
            daily_trend.append(
                {
                    "date": d_cur.isoformat(),
                    "total_orders": d_tot,
                    "cancelled_orders": d_canc,
                    "cancellation_rate": _safe_rate(d_canc, d_tot),
                    "qualifying_purchases": len(d_orders),
                    "units_sold": dfin["units_sold"],
                    "gross_sales": str(dfin["gross_sales"]) if dfin["gross_sales"] is not None else None,
                    "net_revenue": str(dfin["net_revenue"]) if dfin["net_revenue"] is not None else None,
                    "refund_amount": str(dfin["refund_amount"]) if dfin["refund_amount"] is not None else None,
                    "net_profit": str(dfin["net_profit"]) if dfin["net_profit"] is not None else None,
                }
            )
            d_cur += timedelta(days=1)

        rec = win_cls["reconciliation"]
        tot_orders = rec["total_orders"]
        return {
            "currency": clean_cur,
            "timezone_name": "Asia/Kolkata",
            "date_from": p_start.isoformat(),
            "date_to": p_end.isoformat(),
            "population_label": QUALIFYING_PURCHASE_LABEL,
            "phase5_population_label": PHASE5_QUALIFYING_ORDER_LABEL,
            "kpis": {
                "total_orders": tot_orders,
                "qualifying_orders_phase5": rec["qualifying_orders_phase5"],
                "qualifying_purchases": rec["qualifying_purchases"],
                "net_retained_purchases": rec["net_retained_purchases"],
                "cancelled_orders": rec["cancelled_orders"],
                "gross_sales": str(fin["gross_sales"]) if fin["gross_sales"] is not None else None,
                "total_discounts": str(fin["total_discounts"]) if fin["total_discounts"] is not None else None,
                "net_revenue": str(fin["net_revenue"]) if fin["net_revenue"] is not None else None,
                "refund_amount": str(fin["refund_amount"]) if fin["refund_amount"] is not None else None,
                "net_revenue_after_refunds": str(fin["net_revenue_after_refunds"]) if fin["net_revenue_after_refunds"] is not None else None,
                "total_cost": str(fin["total_cost"]) if fin["total_cost"] is not None else None,
                "gross_profit": str(fin["gross_profit"]) if fin["gross_profit"] is not None else None,
                "net_profit": str(fin["net_profit"]) if fin["net_profit"] is not None else None,
                "avg_order_value": str(fin["avg_order_value"]) if fin["avg_order_value"] is not None else None,
                "total_customers": cust_res["active_customers"],
                "new_customers": cust_res["new_customers"],
                "returning_customers": cust_res["returning_customers"],
                "active_products": prod_cat["active_products_catalog_count"],
                "products_sold": prod_cat["products_sold_count"],
                "units_sold": fin["units_sold"],
                "order_growth_pct": order_growth_pct,
                "revenue_growth_pct": rev_growth_pct,
                "refund_rate": fin["refund_rate"],
                "cancellation_rate": _safe_rate(rec["cancelled_orders"], tot_orders),
                "payment_success_rate": pay_metrics["payment_success_rate"],
                "on_time_delivery_rate": sla_metrics["shipment_sla_phase6_qualifying_purchases"]["strict_resolved_sla_rate"],
            },
            "order_reconciliation": rec,
            "returns_coverage_status": cust_res["returns_coverage_status"],
            "coverage_conflicts": cust_res["coverage_conflicts"],
            "daily_trend": daily_trend,
            "top_products": prod_cat["top_products"],
            "categories": prod_cat["categories"],
            "payment_methods": pay_metrics["method_breakdown"],
            "channel_breakdown": channel_breakdown,
            "sla_highlights": {
                "shipment_sla_rate_phase6": sla_metrics["shipment_sla_phase6_qualifying_purchases"]["strict_resolved_sla_rate"],
                "order_sla_rate_phase6": sla_metrics["order_sla_phase6_qualifying_purchases"]["strict_resolved_order_sla_rate"],
                "order_sla_rate_phase5": sla_metrics["order_sla_phase5_qualifying_orders"]["strict_resolved_order_sla_rate"],
            },
        }
    finally:
        if own_db:
            db.close()


def get_customer_analytics(
    *,
    currency: str = "INR",
    date_from: date | None = None,
    date_to: date | None = None,
    principal: AuthenticatedPrincipal | None = None,
    db: Any = None,
) -> dict[str, Any]:
    clean_cur = _norm_cur(currency)
    assert clean_cur is not None
    own_db = db is None
    db = db if db is not None else SessionLocal()
    try:
        p_start, p_end = _resolve_date_window(db, currency=clean_cur, date_from=date_from, date_to=date_to)
        ctx = _load_currency_orders_context(db, currency=clean_cur, period_start=p_start, period_end=p_end, full_history_through=p_end)
        res = _compute_customer_analytics_core(
            db=db,
            all_orders=ctx["all_orders"],
            window_orders=ctx["window_orders"],
            order_eff_dates=ctx["order_eff_dates"],
            items_by_order=ctx["items_by_order"],
            payments_by_order=ctx["payments_by_order"],
            returns_by_order=ctx["returns_by_order"],
            all_cur_returns=ctx["all_cur_returns"],
            legacy_cache=ctx["legacy_cache"],
            currency=clean_cur,
            period_start=p_start,
            period_end=p_end,
            allow_sensitive=_can_view_sensitive(principal),
        )
        win_cls = res.pop("win_classification")
        res["order_reconciliation"] = win_cls["reconciliation"]
        return res
    finally:
        if own_db:
            db.close()


def get_product_analytics(
    *,
    currency: str = "INR",
    date_from: date | None = None,
    date_to: date | None = None,
    limit: int = 50,
    page: int = 1,
    page_size: int = 25,
    db: Any = None,
) -> dict[str, Any]:
    clean_cur = _norm_cur(currency)
    assert clean_cur is not None
    lim = max(1, min(100, int(limit)))
    pg = max(1, int(page))
    ps = max(1, min(200, int(page_size)))
    own_db = db is None
    db = db if db is not None else SessionLocal()
    try:
        p_start, p_end = _resolve_date_window(db, currency=clean_cur, date_from=date_from, date_to=date_to)
        ctx = _load_currency_orders_context(db, currency=clean_cur, period_start=p_start, period_end=p_end, full_history_through=p_end)
        cov_status, day_cov, _ = _evaluate_period_returns_coverage(
            db, currency=clean_cur, period_start=p_start, period_end=p_end, returns_rows=ctx["all_cur_returns"]
        )
        win_cls = _classify_orders_and_reconcile(
            db,
            orders=ctx["window_orders"],
            order_eff_dates=ctx["order_eff_dates"],
            items_by_order=ctx["items_by_order"],
            payments_by_order=ctx["payments_by_order"],
            returns_by_order=ctx["returns_by_order"],
            day_cov_statuses=day_cov,
            period_cov_status=cov_status,
            legacy_cache=ctx["legacy_cache"],
            all_coverages_for_cur=db.query(ReturnsFeedCoverage).filter(ReturnsFeedCoverage.currency == clean_cur).all(),
        )
        res = _compute_product_and_category_analytics(
            db=db,
            currency=clean_cur,
            period_start=p_start,
            period_end=p_end,
            qualifying_purchases=win_cls["qualifying_purchases"],
            items_by_order=ctx["items_by_order"],
            returns_by_order=ctx["returns_by_order"],
            all_cur_returns=ctx["all_cur_returns"],
            limit=lim,
            page=pg,
            page_size=ps,
        )
        res["population_label"] = QUALIFYING_PURCHASE_LABEL
        res["order_reconciliation"] = win_cls["reconciliation"]
        return res
    finally:
        if own_db:
            db.close()


def get_category_analytics(
    *,
    currency: str = "INR",
    date_from: date | None = None,
    date_to: date | None = None,
    db: Any = None,
) -> dict[str, Any]:
    prod_res = get_product_analytics(currency=currency, date_from=date_from, date_to=date_to, limit=100, page=1, page_size=25, db=db)
    return {
        "currency": prod_res["currency"],
        "period_start": prod_res["period_start"],
        "period_end": prod_res["period_end"],
        "population_label": QUALIFYING_PURCHASE_LABEL,
        "categories": prod_res["categories"],
        "order_reconciliation": prod_res["order_reconciliation"],
    }


def get_geography_analytics(
    *,
    currency: str = "INR",
    date_from: date | None = None,
    date_to: date | None = None,
    db: Any = None,
) -> dict[str, Any]:
    clean_cur = _norm_cur(currency)
    assert clean_cur is not None
    own_db = db is None
    db = db if db is not None else SessionLocal()
    try:
        p_start, p_end = _resolve_date_window(db, currency=clean_cur, date_from=date_from, date_to=date_to)
        ctx = _load_currency_orders_context(db, currency=clean_cur, period_start=p_start, period_end=p_end, full_history_through=p_end)
        cov_status, day_cov, _ = _evaluate_period_returns_coverage(
            db, currency=clean_cur, period_start=p_start, period_end=p_end, returns_rows=ctx["all_cur_returns"]
        )
        win_cls = _classify_orders_and_reconcile(
            db,
            orders=ctx["window_orders"],
            order_eff_dates=ctx["order_eff_dates"],
            items_by_order=ctx["items_by_order"],
            payments_by_order=ctx["payments_by_order"],
            returns_by_order=ctx["returns_by_order"],
            day_cov_statuses=day_cov,
            period_cov_status=cov_status,
            legacy_cache=ctx["legacy_cache"],
            all_coverages_for_cur=db.query(ReturnsFeedCoverage).filter(ReturnsFeedCoverage.currency == clean_cur).all(),
        )
        geo = _compute_geography_metrics(
            db=db,
            qualifying_purchases=win_cls["qualifying_purchases"],
            order_financials=win_cls["order_financials"],
            currency=clean_cur,
        )
        geo["period_start"] = p_start.isoformat()
        geo["period_end"] = p_end.isoformat()
        geo["population_label"] = QUALIFYING_PURCHASE_LABEL
        geo["order_reconciliation"] = win_cls["reconciliation"]
        return geo
    finally:
        if own_db:
            db.close()


def get_payment_analytics(
    *,
    currency: str = "INR",
    date_from: date | None = None,
    date_to: date | None = None,
    db: Any = None,
) -> dict[str, Any]:
    clean_cur = _norm_cur(currency)
    assert clean_cur is not None
    own_db = db is None
    db = db if db is not None else SessionLocal()
    try:
        p_start, p_end = _resolve_date_window(db, currency=clean_cur, date_from=date_from, date_to=date_to)
        ctx = _load_currency_orders_context(db, currency=clean_cur, period_start=p_start, period_end=p_end, full_history_through=p_end)
        pay = _compute_payment_metrics(
            window_orders=ctx["window_orders"],
            payments_by_order=ctx["payments_by_order"],
            order_eff_dates=ctx["order_eff_dates"],
            currency=clean_cur,
        )
        pay["period_start"] = p_start.isoformat()
        pay["period_end"] = p_end.isoformat()
        return pay
    finally:
        if own_db:
            db.close()


def get_shipment_sla_analytics(
    *,
    currency: str = "INR",
    date_from: date | None = None,
    date_to: date | None = None,
    dispatch_sla_hours: int | None = None,
    as_of_utc: datetime | None = None,
    db: Any = None,
) -> dict[str, Any]:
    clean_cur = _norm_cur(currency)
    assert clean_cur is not None
    sla_hours, sla_src = _resolve_dispatch_sla_hours(dispatch_sla_hours)
    eval_ts = _to_utc(as_of_utc) or datetime.now(timezone.utc)
    own_db = db is None
    db = db if db is not None else SessionLocal()
    try:
        p_start, p_end = _resolve_date_window(db, currency=clean_cur, date_from=date_from, date_to=date_to)
        ctx = _load_currency_orders_context(db, currency=clean_cur, period_start=p_start, period_end=p_end, full_history_through=p_end)
        cov_status, day_cov, _ = _evaluate_period_returns_coverage(
            db, currency=clean_cur, period_start=p_start, period_end=p_end, returns_rows=ctx["all_cur_returns"]
        )
        win_cls = _classify_orders_and_reconcile(
            db,
            orders=ctx["window_orders"],
            order_eff_dates=ctx["order_eff_dates"],
            items_by_order=ctx["items_by_order"],
            payments_by_order=ctx["payments_by_order"],
            returns_by_order=ctx["returns_by_order"],
            day_cov_statuses=day_cov,
            period_cov_status=cov_status,
            legacy_cache=ctx["legacy_cache"],
            all_coverages_for_cur=db.query(ReturnsFeedCoverage).filter(ReturnsFeedCoverage.currency == clean_cur).all(),
        )
        shipments = db.query(EcomShipment).filter(EcomShipment.currency == clean_cur).all()
        sla = _build_shipment_and_order_sla_metrics(
            orders_in_currency=ctx["window_orders"],
            qualifying_orders_phase5=win_cls["qualifying_orders_phase5"],
            qualifying_purchases=win_cls["qualifying_purchases"],
            shipments_in_currency=shipments,
            order_eff_dates=ctx["order_eff_dates"],
            period_start=p_start,
            period_end=p_end,
            dispatch_sla_hours=sla_hours,
            dispatch_source=sla_src,
            as_of_utc=eval_ts,
        )
        sla["currency"] = clean_cur
        sla["period_start"] = p_start.isoformat()
        sla["period_end"] = p_end.isoformat()
        sla["order_reconciliation"] = win_cls["reconciliation"]
        return sla
    finally:
        if own_db:
            db.close()


def get_period_comparison(
    *,
    granularity: str = "daily",
    currency: str = "INR",
    period_a: str | None = None,
    period_b: str | None = None,
) -> dict[str, Any]:
    """Compare two daily, weekly, or monthly Phase 5 summary periods side-by-side in one currency."""
    gran = (granularity or "daily").strip().lower()
    if gran not in {"daily", "weekly", "monthly"}:
        raise EcomAnalyticsValidationError("granularity must be 'daily', 'weekly', or 'monthly'.")
    clean_cur = _norm_cur(currency)
    assert clean_cur is not None

    db = SessionLocal()
    try:
        if gran == "daily":
            rows = (
                db.query(DailySalesSummary)
                .filter(DailySalesSummary.currency == clean_cur)
                .order_by(DailySalesSummary.summary_date.desc())
                .all()
            )
            key_fn = lambda r: r.summary_date.isoformat()
        elif gran == "weekly":
            rows = (
                db.query(WeeklySalesSummary)
                .filter(WeeklySalesSummary.currency == clean_cur)
                .order_by(WeeklySalesSummary.week_start_date.desc())
                .all()
            )
            key_fn = lambda r: r.iso_year_week
        else:
            rows = (
                db.query(MonthlySalesSummary)
                .filter(MonthlySalesSummary.currency == clean_cur)
                .order_by(MonthlySalesSummary.month_key.desc())
                .all()
            )
            key_fn = lambda r: r.month_key

        by_key = {key_fn(r): r for r in rows}
        if period_a:
            row_a = by_key.get(period_a.strip())
            if row_a is None:
                raise EcomAnalyticsNotFoundError(f"Period '{period_a}' ({gran}, {clean_cur}) not found in summaries.")
        else:
            if not rows:
                return {"granularity": gran, "currency": clean_cur, "period_a": None, "period_b": None, "deltas": {}}
            row_a = rows[0]

        if period_b:
            row_b = by_key.get(period_b.strip())
            if row_b is None:
                raise EcomAnalyticsNotFoundError(f"Comparison period '{period_b}' ({gran}, {clean_cur}) not found in summaries.")
        else:
            idx_a = rows.index(row_a)
            row_b = rows[idx_a + 1] if (idx_a + 1) < len(rows) else None

        ser_a = ecom_aggregation_service._serialize_summary_row(gran, row_a)
        ser_b = ecom_aggregation_service._serialize_summary_row(gran, row_b) if row_b is not None else None

        metric_keys = (
            "total_orders",
            "qualifying_orders",
            "cancelled_orders",
            "unique_customers",
            "total_units_sold",
            "gross_revenue",
            "net_revenue",
            "refund_amount",
            "net_revenue_after_refunds",
            "gross_profit",
            "net_profit",
            "avg_order_value",
        )
        deltas: dict[str, Any] = {}
        for mk in metric_keys:
            va = ecom_aggregation_service._to_dec(ser_a.get(mk))
            vb = ecom_aggregation_service._to_dec(ser_b.get(mk)) if ser_b is not None else None
            pct, meta = ecom_aggregation_service.compute_pct_delta(va, vb)
            deltas[mk] = {
                "current": str(va) if va is not None else None,
                "previous": str(vb) if vb is not None else None,
                "absolute_delta": meta["absolute_delta"],
                "pct_delta": pct,
                "status": meta["status"],
            }

        return {
            "granularity": gran,
            "currency": clean_cur,
            "population_label": PHASE5_QUALIFYING_ORDER_LABEL,
            "period_a": ser_a,
            "period_b": ser_b,
            "any_stale_or_unbackfilled": bool(
                ser_a.get("is_stale")
                or ser_a.get("qualifying_orders") is None
                or (ser_b is not None and (ser_b.get("is_stale") or ser_b.get("qualifying_orders") is None))
            ),
            "deltas": deltas,
        }
    finally:
        db.close()


def get_available_filter_dimensions() -> dict[str, Any]:
    """Return available currencies, categories, channels, payment methods, shipment statuses, regions, and date bounds."""
    db = SessionLocal()
    try:
        currencies = sorted(
            {
                r[0]
                for r in db.query(EcomOrder.currency).distinct().all()
                if r[0]
            }
        )
        if not currencies:
            currencies = ["INR"]
        categories = sorted({r[0] for r in db.query(EcomCategory.category_name).distinct().all() if r[0]})
        channels = sorted({r[0] for r in db.query(EcomOrder.sales_channel).distinct().all() if r[0]})
        regions = sorted({r[0] for r in db.query(EcomOrder.shipping_region).distinct().all() if r[0]})
        states = sorted({r[0] for r in db.query(EcomOrder.shipping_state).distinct().all() if r[0]})
        pay_methods = sorted({r[0] for r in db.query(EcomPayment.payment_method).distinct().all() if r[0]})
        ship_statuses = sorted({r[0] for r in db.query(EcomShipment.shipment_status).distinct().all() if r[0]})
        min_d = db.query(EcomOrder.order_date).order_by(EcomOrder.order_date.asc()).first()
        max_d = db.query(EcomOrder.order_date).order_by(EcomOrder.order_date.desc()).first()
        return {
            "currencies": currencies,
            "categories": categories,
            "sales_channels": channels,
            "regions": regions,
            "states": states,
            "payment_methods": pay_methods,
            "shipment_statuses": ship_statuses,
            "known_shipment_statuses": sorted(KNOWN_SHIPMENT_STATUSES),
            "min_order_date": min_d[0].isoformat() if min_d and min_d[0] else None,
            "max_order_date": max_d[0].isoformat() if max_d and max_d[0] else None,
        }
    finally:
        db.close()
