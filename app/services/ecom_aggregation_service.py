from __future__ import annotations

from calendar import monthrange
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal, ROUND_HALF_UP
import hashlib
import logging
import re
import threading
import time
from typing import Any
from uuid import uuid4
from zoneinfo import ZoneInfo

from sqlalchemy import and_, or_, text
from sqlalchemy.exc import DBAPIError, OperationalError
from sqlalchemy.orm import sessionmaker

from app.core.auth import AuthenticatedPrincipal
from app.database import engine
from app.models import (
    DailySalesSummary,
    EcomCanonicalEpoch,
    EcomCategory,
    EcomOrder,
    EcomOrderItem,
    EcomPayment,
    EcomProduct,
    EcomReturn,
    IngestionFileHistory,
    MonthlySalesSummary,
    ReturnsFeedCoverage,
    WeeklySalesSummary,
)
from app.services import ecom_lock_protocol


SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)

IST_TZ = ZoneInfo("Asia/Kolkata")
_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")
_CANCELLED_ORDER_STATUSES = {"cancelled", "canceled"}
_SETTLED_RETURN_STATUSES = {"refunded", "completed"}
_EXCLUDED_RETURN_STATUSES = {"rejected", "denied", "cancelled", "canceled"}
_CONFIRMED_PAYMENT_STATUSES = {"completed", "paid", "settled", "captured"}
_DAMAGED_REASON_KEYWORDS = ("damaged", "broken", "defective", "spoiled", "expired", "unusable")
_QUERY_CHUNK = 500
_TWO_PLACES = Decimal("0.01")
_CONCURRENCY_GUARD = threading.Lock()
_IN_PROCESS_LOCKS: dict[str, threading.RLock] = {}
_LOGGER = logging.getLogger(__name__)


class EcomAggregationValidationError(ValueError):
    """Raised on invalid period parameters, currency, or coverage input."""


class EcomAggregationConflictError(ecom_lock_protocol.EcomCanonicalConflictError):
    """Raised when an empty-period attestation conflicts with settled returns or concurrent serialization."""


class EcomAggregationServiceUnavailableError(ecom_lock_protocol.EcomCanonicalServiceUnavailableError):
    """Raised when cluster lock capacity falls below minimum safe operational bounds."""


@contextmanager
def _acquire_agg_lock(db, *, lock_key: str, repeatable_read: bool = False):
    """Acquire per-key session mutex on a pinned autocommit connection -> optional REPEATABLE READ -> CANONICAL_GLOBAL_WRITE -> AGGREGATION_SLOT."""
    bind = db.get_bind() if hasattr(db, "get_bind") else getattr(db, "bind", None)
    dialect_name = bind.dialect.name if bind is not None else "sqlite"
    if dialect_name == "postgresql":
        k1, k2 = ecom_lock_protocol.advisory_pair(f"agg:{lock_key}")
        in_proc_key = f"{bind.url}|pg_agg:{lock_key}"
        with _CONCURRENCY_GUARD:
            local_mutex = _IN_PROCESS_LOCKS.setdefault(in_proc_key, threading.RLock())
        with local_mutex:
            mutex_conn = None
            locked = False
            unlock_failed = False
            unlock_exc: Exception | None = None
            body_failed = False
            started_db_tx = False
            entered_yield = False
            try:
                mutex_conn = bind.connect().execution_options(isolation_level="AUTOCOMMIT")
                try:
                    mutex_conn.execute(text("SELECT pg_advisory_lock(:k1, :k2)"), {"k1": k1, "k2": k2})
                    locked = True
                except OperationalError as exc:
                    if ecom_lock_protocol._is_lock_timeout_exc(exc):
                        raise EcomAggregationConflictError(f"Aggregation lock timeout on {lock_key}.") from exc
                    raise

                started_db_tx = not db.in_transaction()
                if repeatable_read:
                    if not started_db_tx:
                        raise EcomAggregationConflictError(
                            "Cannot switch Session isolation to REPEATABLE READ inside an active transaction."
                        )
                    db.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"))

                with ecom_lock_protocol.canonical_global_lock(db, exclusive=False, enforce_capacity=True) as ginfo:
                    if ginfo["global_mode"] == "exclusive":
                        ecom_lock_protocol._acquire_pg_xact_lock(
                            db, ecom_lock_protocol.AGGREGATION_SLOT_TAGS[0], shared=False
                        )
                    else:
                        timeout_sec = max(1.0, ecom_lock_protocol.DEFAULT_LOCK_TIMEOUT_MS / 1000.0)
                        ecom_lock_protocol._try_acquire_pg_slot(
                            db,
                            ecom_lock_protocol.AGGREGATION_SLOT_TAGS,
                            seed=lock_key,
                            timeout_seconds=timeout_sec,
                        )
                    entered_yield = True
                    yield
            except BaseException:
                body_failed = True
                if not entered_yield and started_db_tx:
                    try:
                        if db.in_transaction():
                            db.rollback()
                    except Exception:
                        pass
                raise
            finally:
                if mutex_conn is not None:
                    try:
                        if locked:
                            unlocked = bool(
                                mutex_conn.execute(
                                    text("SELECT pg_advisory_unlock(:k1, :k2)"),
                                    {"k1": k1, "k2": k2},
                                ).scalar()
                            )
                            if not unlocked:
                                unlock_failed = True
                    except Exception as exc:
                        unlock_failed = True
                        unlock_exc = exc
                    finally:
                        if unlock_failed:
                            _LOGGER.warning(
                                "Failed to release PG aggregation advisory lock for key=%s; invalidating pinned connection.",
                                lock_key,
                            )
                            try:
                                mutex_conn.invalidate()
                            except Exception:
                                pass
                        try:
                            mutex_conn.close()
                        except Exception:
                            pass
                if unlock_failed and not body_failed:
                    raise EcomAggregationConflictError(
                        f"Failed to release PostgreSQL aggregation advisory lock on {lock_key}; connection invalidated."
                    ) from unlock_exc
        return

    with ecom_lock_protocol.canonical_global_lock(db, exclusive=False, enforce_capacity=True):
        bind_key = str(db.get_bind().url)
        with _CONCURRENCY_GUARD:
            mutex = _IN_PROCESS_LOCKS.setdefault(bind_key, threading.RLock())
        with mutex:
            yield


def _is_serialization_conflict(exc: BaseException) -> bool:
    low = str(exc).lower()
    return (
        "could not serialize access" in low
        or "40001" in low
        or "serializationfailure" in low
        or "concurrent update" in low
    )


def _run_agg_with_epoch_snapshot(
    *,
    clean_cur: str | None,
    lock_key: str,
    operation_fn,
) -> dict[str, Any]:
    """Execute aggregation cleanly under PG REPEATABLE READ + ecom_canonical_epochs guard (40001 retry)."""
    # 1. Pre-initialize known currency epoch rows in READ COMMITTED before entering REPEATABLE READ
    db_pre = SessionLocal()
    try:
        curs: set[str] = set()
        if clean_cur:
            curs.add(clean_cur)
        else:
            for (c,) in db_pre.query(EcomOrder.currency).distinct().all():
                if c:
                    curs.add(str(c).strip().upper())
            for (c,) in db_pre.query(DailySalesSummary.currency).distinct().all():
                if c:
                    curs.add(str(c).strip().upper())
            for (c,) in db_pre.query(ReturnsFeedCoverage.currency).distinct().all():
                if c:
                    curs.add(str(c).strip().upper())
        if curs:
            ecom_lock_protocol.ensure_currency_epochs_initialized(db_pre, currencies=sorted(curs))
            db_pre.commit()
    except Exception:
        db_pre.rollback()
    finally:
        db_pre.close()

    max_attempts = 4
    last_exc: Exception | None = None
    for attempt in range(max_attempts):
        db = SessionLocal()
        try:
            dialect_name = db.get_bind().dialect.name
            with _acquire_agg_lock(db, lock_key=lock_key, repeatable_read=True):
                epoch_snap = ecom_lock_protocol.read_epoch_watermarks(db)
                result, touched_curs = operation_fn(db)
                now_utc = datetime.now(timezone.utc)
                for cur in sorted({c for c in touched_curs if c in epoch_snap}):
                    snap_ep = int(epoch_snap[cur])
                    if dialect_name == "postgresql":
                        db.execute(
                            text(
                                "UPDATE ecom_canonical_epochs "
                                "SET recalculated_epoch = GREATEST(recalculated_epoch, :ep), "
                                "    last_recalculated_at = :now_ts "
                                "WHERE currency = :cur"
                            ),
                            {"ep": snap_ep, "now_ts": now_utc, "cur": cur},
                        )
                    else:
                        row = db.query(EcomCanonicalEpoch).filter(EcomCanonicalEpoch.currency == cur).first()
                        if row is not None and snap_ep > int(row.recalculated_epoch or 0):
                            row.recalculated_epoch = snap_ep
                            row.last_recalculated_at = now_utc
                db.commit()
                return result
        except DBAPIError as exc:
            db.rollback()
            if _is_serialization_conflict(exc) and attempt + 1 < max_attempts:
                last_exc = exc
                time.sleep(0.04 * (attempt + 1))
                continue
            if _is_serialization_conflict(exc):
                raise EcomAggregationConflictError(
                    "Summary recalculation could not serialize against concurrent ingestion writes (40001); summaries remain stale."
                ) from exc
            raise
        except Exception as exc:
            db.rollback()
            if _is_serialization_conflict(exc) and attempt + 1 < max_attempts:
                last_exc = exc
                time.sleep(0.04 * (attempt + 1))
                continue
            raise
        finally:
            db.close()

    raise EcomAggregationConflictError(
        "Summary recalculation exceeded serialization retry budget; summaries remain stale."
    ) from last_exc


def _q2(val: Decimal) -> Decimal:
    return val.quantize(_TWO_PLACES, rounding=ROUND_HALF_UP)


def _to_dec(val: Any) -> Decimal | None:
    if val is None:
        return None
    if isinstance(val, Decimal):
        return val
    return Decimal(str(val))


def _to_ist_date(val: Any) -> date | None:
    if val is None:
        return None
    if isinstance(val, datetime):
        dt = val.replace(tzinfo=timezone.utc) if val.tzinfo is None else val
        return dt.astimezone(IST_TZ).date()
    if isinstance(val, date):
        return val
    s = str(val).strip()
    if not s:
        return None
    try:
        return date.fromisoformat(s)
    except ValueError:
        pass
    try:
        dt = datetime.fromisoformat(s[:-1] + "+00:00" if s.endswith("Z") else s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(IST_TZ).date()
    except ValueError:
        return None


def _utc_iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def _max_ts(a: datetime | None, b: datetime | None) -> datetime | None:
    if a is None:
        return b
    if b is None:
        return a
    a_u = a.replace(tzinfo=timezone.utc) if a.tzinfo is None else a.astimezone(timezone.utc)
    b_u = b.replace(tzinfo=timezone.utc) if b.tzinfo is None else b.astimezone(timezone.utc)
    return a_u if a_u >= b_u else b_u


def _normalize_currency(cur: str | None) -> str | None:
    if cur is None or not str(cur).strip():
        return None
    clean = str(cur).strip().upper()
    if not _CURRENCY_RE.match(clean):
        raise EcomAggregationValidationError(f"Invalid ISO currency '{cur}'; expected 3 uppercase letters.")
    return clean


def week_bounds_ist(d: date) -> tuple[date, date, str]:
    """Return (Monday, Sunday, ISO year-week string YYYY-Www) for date d."""
    mon = d - timedelta(days=d.weekday())
    sun = mon + timedelta(days=6)
    iso = d.isocalendar()
    return mon, sun, f"{iso.year}-W{iso.week:02d}"


def month_bounds_ist(d: date) -> tuple[date, date, str]:
    """Return (month_start, month_end, YYYY-MM) for date d."""
    last_day = monthrange(d.year, d.month)[1]
    return date(d.year, d.month, 1), date(d.year, d.month, last_day), f"{d.year:04d}-{d.month:02d}"


def compute_pct_delta(curr: Decimal | None, prev: Decimal | None) -> tuple[float | None, dict[str, Any]]:
    """Compute signed percentage change using ABS(prev) denominator; return None on missing or zero baseline."""
    if curr is None:
        return None, {"pct": None, "absolute_delta": None, "status": "unavailable_current_metric"}
    if prev is None:
        return None, {"pct": None, "absolute_delta": None, "status": "unavailable_prior_period"}
    abs_delta = _q2(curr - prev)
    if prev == Decimal("0.00"):
        if curr > Decimal("0.00"):
            st = "new_activity_from_zero"
        elif curr < Decimal("0.00"):
            st = "negative_from_zero"
        else:
            st = "flat_zero"
        return None, {"pct": None, "absolute_delta": str(abs_delta), "status": st}
    pct = round(float((abs_delta / abs(prev)) * Decimal("100")), 2)
    return pct, {"pct": pct, "absolute_delta": str(abs_delta), "status": "computed"}


def _effective_order_date(o: EcomOrder) -> date:
    if o.order_timestamp is not None:
        ist_d = _to_ist_date(o.order_timestamp)
        if ist_d is not None:
            return ist_d
    return o.order_date


def _return_settlement_info(r: EcomReturn) -> tuple[bool, date | None, bool, str]:
    """Return (is_settled, ist_date, used_requested_fallback, lifecycle_bucket)."""
    st = (r.return_status or "").strip().lower()
    if st in _EXCLUDED_RETURN_STATUSES:
        return False, _to_ist_date(r.resolved_at) or _to_ist_date(r.requested_at), False, "rejected"
    if r.resolved_at is not None:
        return True, _to_ist_date(r.resolved_at), False, "settled"
    if st in _SETTLED_RETURN_STATUSES:
        return True, _to_ist_date(r.requested_at), True, "settled"
    return False, _to_ist_date(r.requested_at), False, "pending"


def _effective_order_field_val(
    order: EcomOrder,
    field: str,
    legacy_mapped_cols_cache: dict[str, set[str]],
    db,
) -> Decimal | None:
    """Resolve order monetary value respecting three-state provenance and legacy pre-014 column mappings."""
    raw = _to_dec(getattr(order, field))
    if raw is None:
        return None
    prov = order.financial_provenance or {}
    if prov:
        if prov.get(field) == "missing":
            return None
        return raw

    # Legacy pre-014 row ('financial_provenance == {}'): only suspect 0.00 if the source file did NOT map the field
    if raw == Decimal("0.00") and order.last_file_history_id and field in {"tax_amount", "shipping_amount", "subtotal_amount", "discount_amount", "total_amount"}:
        fhid = order.last_file_history_id
        mapped_cols = legacy_mapped_cols_cache.get(fhid)
        if mapped_cols is None:
            fh = db.query(IngestionFileHistory.column_mapping).filter(IngestionFileHistory.file_history_id == fhid).first()
            mapped_cols = set((fh[0] or {}).values()) if fh and fh[0] else set()
            legacy_mapped_cols_cache[fhid] = mapped_cols
        if mapped_cols and field not in mapped_cols:
            return None
    return raw


def _compute_order_refundable_cap(
    *,
    order: EcomOrder | None,
    order_total_val: Decimal | None,
    order_net_val: Decimal | None,
    order_tax_val: Decimal | None,
    order_ship_val: Decimal | None,
    paid_sum: Decimal | None,
    items_net_fallback: Decimal | None,
) -> tuple[Decimal | None, str, Decimal | None]:
    """Compute nullable refundable cap without COALESCE(tax,0) or COALESCE(shipping,0)."""
    if order is not None and order_total_val is not None:
        return order_total_val, "known_order_total", order_net_val or order_total_val
    if order_net_val is not None and order_tax_val is not None and order_ship_val is not None:
        return _q2(order_net_val + order_tax_val + order_ship_val), "known_component_sum", order_net_val
    if paid_sum is not None:
        return paid_sum, "known_paid_amount", order_net_val or items_net_fallback
    floor_net = order_net_val if order_net_val is not None else items_net_fallback
    return None, "unknown_incomplete_order_total", floor_net


def _evaluate_returns_coverage_for_day(
    *,
    summary_date: date,
    currency: str,
    coverages_for_cur: list[ReturnsFeedCoverage],
    settled_return_count: int,
) -> tuple[str, list[dict[str, Any]], str | None]:
    """Evaluate 4-state period returns-feed completeness for (summary_date, currency)."""
    if not coverages_for_cur:
        if settled_return_count > 0:
            return "partial_historical_coverage", [], None
        return "no_returns_feed", [], None

    auth_rows = [
        c for c in coverages_for_cur
        if bool(c.is_authoritative) and c.coverage_start_date <= summary_date <= c.coverage_end_date
    ]
    unauth_rows = [c for c in coverages_for_cur if not bool(c.is_authoritative)]

    if auth_rows:
        cov_meta = [
            {
                "coverage_id": c.coverage_id,
                "sync_run_id": c.sync_run_id,
                "attestation_type": c.attestation_type,
                "coverage_start_date": c.coverage_start_date.isoformat(),
                "coverage_end_date": c.coverage_end_date.isoformat(),
                "is_authoritative": True,
            }
            for c in auth_rows
        ]
        conflict = None
        if settled_return_count > 0 and any(c.attestation_type == "empty_period_attestation" for c in auth_rows):
            conflict = "EMPTY_ATTESTATION_VS_SETTLED_RETURNS"
        status = "fully_covered_zero_refunds" if settled_return_count == 0 else "fully_covered"
        return status, cov_meta, conflict

    # Observed event bounds only or gaps outside authoritative declared windows -> NEVER claim 0 refunds or full coverage!
    unauth_meta = [
        {
            "coverage_id": c.coverage_id,
            "sync_run_id": c.sync_run_id,
            "attestation_type": c.attestation_type,
            "coverage_start_date": c.coverage_start_date.isoformat(),
            "coverage_end_date": c.coverage_end_date.isoformat(),
            "is_authoritative": False,
        }
        for c in unauth_rows
        if c.coverage_start_date <= summary_date <= c.coverage_end_date
    ]
    return "partial_historical_coverage", unauth_meta, None


def mark_affected_periods_stale(
    db,
    *,
    dates_by_currency: dict[str, set[date]],
    coverage_ranges: list[tuple[str, date, date]] | None = None,
) -> int:
    """Mark daily, weekly, and monthly summaries stale atomically inside the caller's DB session."""
    marked = 0
    for cur, dset in dates_by_currency.items():
        if not dset:
            continue
        sorted_days = sorted(dset)
        week_starts = sorted({week_bounds_ist(d)[0] for d in sorted_days})
        month_keys = sorted({month_bounds_ist(d)[2] for d in sorted_days})

        for idx in range(0, len(sorted_days), _QUERY_CHUNK):
            marked += int(
                db.query(DailySalesSummary)
                .filter(
                    DailySalesSummary.currency == cur,
                    DailySalesSummary.summary_date.in_(sorted_days[idx : idx + _QUERY_CHUNK]),
                )
                .update({"is_stale": True}, synchronize_session=False)
                or 0
            )
        for idx in range(0, len(week_starts), _QUERY_CHUNK):
            marked += int(
                db.query(WeeklySalesSummary)
                .filter(
                    WeeklySalesSummary.currency == cur,
                    WeeklySalesSummary.week_start_date.in_(week_starts[idx : idx + _QUERY_CHUNK]),
                )
                .update({"is_stale": True}, synchronize_session=False)
                or 0
            )
        for idx in range(0, len(month_keys), _QUERY_CHUNK):
            marked += int(
                db.query(MonthlySalesSummary)
                .filter(
                    MonthlySalesSummary.currency == cur,
                    MonthlySalesSummary.month_key.in_(month_keys[idx : idx + _QUERY_CHUNK]),
                )
                .update({"is_stale": True}, synchronize_session=False)
                or 0
            )

    for cur, start_d, end_d in coverage_ranges or ():
        marked += int(
            db.query(DailySalesSummary)
            .filter(
                DailySalesSummary.currency == cur,
                DailySalesSummary.summary_date >= start_d,
                DailySalesSummary.summary_date <= end_d,
            )
            .update({"is_stale": True}, synchronize_session=False)
            or 0
        )
        marked += int(
            db.query(WeeklySalesSummary)
            .filter(
                WeeklySalesSummary.currency == cur,
                WeeklySalesSummary.week_end_date >= start_d,
                WeeklySalesSummary.week_start_date <= end_d,
            )
            .update({"is_stale": True}, synchronize_session=False)
            or 0
        )
        marked += int(
            db.query(MonthlySalesSummary)
            .filter(
                MonthlySalesSummary.currency == cur,
                MonthlySalesSummary.month_end_date >= start_d,
                MonthlySalesSummary.month_start_date <= end_d,
            )
            .update({"is_stale": True}, synchronize_session=False)
            or 0
        )
    return marked


def record_returns_coverage_attestation(
    *,
    coverage_start_date: date,
    coverage_end_date: date,
    currency: str = "INR",
    attestation_type: str = "empty_period_attestation",
    notes: str | None = None,
    sync_run_id: str | None = None,
    principal: AuthenticatedPrincipal | None = None,
) -> dict[str, Any]:
    """Record an explicit authoritative coverage window or empty-period attestation for returns."""
    clean_cur = _normalize_currency(currency)
    if not clean_cur:
        raise EcomAggregationValidationError("currency is required.")
    if not isinstance(coverage_start_date, date) or not isinstance(coverage_end_date, date):
        raise EcomAggregationValidationError("Valid coverage_start_date and coverage_end_date are required.")
    if coverage_end_date < coverage_start_date:
        raise EcomAggregationValidationError(
            f"coverage_end_date ({coverage_end_date}) cannot be earlier than coverage_start_date ({coverage_start_date})."
        )
    att_clean = (attestation_type or "empty_period_attestation").strip().lower()
    if att_clean not in {"declared_upload_window", "empty_period_attestation"}:
        raise EcomAggregationValidationError(
            "attestation_type must be 'declared_upload_window' or 'empty_period_attestation'."
        )

    actor = principal.reviewer_id if principal else "scheduler"
    uid = principal.user_id if (principal and isinstance(principal.user_id, int)) else None

    db = SessionLocal()
    try:
        with _acquire_agg_lock(db, lock_key=f"ecom_rfc:{clean_cur}"):
            if att_clean == "empty_period_attestation":
                existing = (
                    db.query(EcomReturn)
                    .filter(EcomReturn.currency == clean_cur)
                    .all()
                )
                for ret in existing:
                    settled, eff_d, _, _ = _return_settlement_info(ret)
                    if settled and eff_d is not None and coverage_start_date <= eff_d <= coverage_end_date:
                        raise EcomAggregationConflictError(
                            f"CONFLICTING_EMPTY_PERIOD_ATTESTATION: Settled return '{ret.return_id}' already exists on {eff_d} ({clean_cur}) inside [{coverage_start_date}, {coverage_end_date}]."
                        )

            cov = ReturnsFeedCoverage(
                coverage_id=f"rfc-{uuid4().hex[:14]}",
                sync_run_id=sync_run_id,
                file_history_id=None,
                currency=clean_cur,
                coverage_start_date=coverage_start_date,
                coverage_end_date=coverage_end_date,
                attestation_type=att_clean,
                is_authoritative=True,
                declared_by_actor=actor,
                declared_by_user_id=uid,
                notes=(notes.strip()[:1000] if isinstance(notes, str) and notes.strip() else None),
                provenance_payload={
                    "manual_or_scheduled_attestation": True,
                    "declared_by_actor": actor,
                },
                created_at=datetime.now(timezone.utc),
            )
            db.add(cov)
            mark_affected_periods_stale(db, dates_by_currency={}, coverage_ranges=[(clean_cur, coverage_start_date, coverage_end_date)])
            ecom_lock_protocol.bump_canonical_epochs_in_tx(db, currencies=[clean_cur], sync_run_id=sync_run_id)
            db.commit()
            db.refresh(cov)
            return {
                "coverage_id": cov.coverage_id,
                "sync_run_id": cov.sync_run_id,
                "currency": cov.currency,
                "coverage_start_date": cov.coverage_start_date.isoformat(),
                "coverage_end_date": cov.coverage_end_date.isoformat(),
                "attestation_type": cov.attestation_type,
                "is_authoritative": bool(cov.is_authoritative),
                "declared_by_actor": cov.declared_by_actor,
                "notes": cov.notes,
                "created_at": _utc_iso(cov.created_at),
            }
    except (EcomAggregationValidationError, EcomAggregationConflictError):
        db.rollback()
        raise
    finally:
        db.close()


def list_returns_feed_coverages(*, currency: str | None = None, limit: int = 100) -> dict[str, Any]:
    clean_cur = _normalize_currency(currency) if currency else None
    lim = max(1, min(500, int(limit)))
    db = SessionLocal()
    try:
        q = db.query(ReturnsFeedCoverage)
        if clean_cur:
            q = q.filter(ReturnsFeedCoverage.currency == clean_cur)
        rows = q.order_by(ReturnsFeedCoverage.created_at.desc(), ReturnsFeedCoverage.id.desc()).limit(lim).all()
        return {
            "items": [
                {
                    "coverage_id": r.coverage_id,
                    "sync_run_id": r.sync_run_id,
                    "file_history_id": r.file_history_id,
                    "currency": r.currency,
                    "coverage_start_date": r.coverage_start_date.isoformat(),
                    "coverage_end_date": r.coverage_end_date.isoformat(),
                    "attestation_type": r.attestation_type,
                    "is_authoritative": bool(r.is_authoritative),
                    "declared_by_actor": r.declared_by_actor,
                    "notes": r.notes,
                    "provenance_payload": dict(r.provenance_payload or {}),
                    "created_at": _utc_iso(r.created_at),
                }
                for r in rows
            ]
        }
    finally:
        db.close()



def _effective_item_field_val(item: EcomOrderItem, field: str) -> Decimal | None:
    """Resolve line-item monetary value respecting three-state provenance."""
    raw = _to_dec(getattr(item, field))
    prov = item.financial_provenance or {}
    if prov and prov.get(field) == "missing":
        return None
    if raw is not None:
        return raw
    if field == "line_gross_amount" and (not prov or prov.get(field) != "missing"):
        up = _to_dec(item.unit_price)
        if up is not None and item.quantity is not None:
            return _q2(up * Decimal(int(item.quantity)))
    return None


def _resolve_order_revenue_fields(
    order: EcomOrder,
    item_agg: dict[str, Any] | None,
    legacy_mapped_cols_cache: dict[str, set[str]],
    db,
) -> dict[str, Any]:
    """Resolve per-order financials using header priority and per-order line-item fallback without double counting."""
    hdr_gross = _effective_order_field_val(order, "subtotal_amount", legacy_mapped_cols_cache, db)
    hdr_disc = _effective_order_field_val(order, "discount_amount", legacy_mapped_cols_cache, db)
    hdr_net = _effective_order_field_val(order, "net_revenue", legacy_mapped_cols_cache, db)
    hdr_tax = _effective_order_field_val(order, "tax_amount", legacy_mapped_cols_cache, db)
    hdr_ship = _effective_order_field_val(order, "shipping_amount", legacy_mapped_cols_cache, db)
    hdr_cost = _effective_order_field_val(order, "cost_amount", legacy_mapped_cols_cache, db)
    hdr_total = _effective_order_field_val(order, "total_amount", legacy_mapped_cols_cache, db)

    if hdr_net is None and hdr_gross is not None and hdr_disc is not None:
        hdr_net = _q2(hdr_gross - hdr_disc)

    it_gross = item_agg["gross"] if item_agg else None
    it_disc = item_agg["disc"] if item_agg else None
    it_net = item_agg["net"] if item_agg else None
    it_cost = item_agg["cost"] if item_agg else None
    item_cnt = item_agg["item_count"] if item_agg else 0

    eff_gross = hdr_gross if hdr_gross is not None else it_gross
    eff_disc = hdr_disc if hdr_disc is not None else it_disc
    eff_net = hdr_net if hdr_net is not None else it_net
    if eff_net is None and eff_gross is not None and eff_disc is not None:
        eff_net = _q2(eff_gross - eff_disc)
    eff_cost = hdr_cost if hdr_cost is not None else it_cost

    variance: dict[str, Any] | None = None
    if hdr_net is not None and it_net is not None:
        tol = Decimal("0.05") * Decimal(max(1, item_cnt))
        diff = _q2(hdr_net - it_net)
        if abs(diff) > tol:
            variance = {
                "order_id": order.order_id,
                "header_net": str(_q2(hdr_net)),
                "items_net": str(_q2(it_net)),
                "difference": str(diff),
            }

    return {
        "gross": eff_gross,
        "disc": eff_disc,
        "net": eff_net,
        "tax": hdr_tax,
        "ship": hdr_ship,
        "cost": eff_cost,
        "total": hdr_total,
        "variance": variance,
    }


def _resolve_return_unit_cost(
    ret: EcomReturn,
    order_items_by_id: dict[str, EcomOrderItem],
    order_items_by_order_prod: dict[tuple[str, str], EcomOrderItem],
    product_cost_by_id: dict[str, Decimal],
) -> Decimal | None:
    """Resolve cost of returned units without substituting zero for unknown unit cost."""
    oi = order_items_by_id.get(ret.order_item_id) if ret.order_item_id else None
    if oi is None and ret.order_id and ret.product_id:
        oi = order_items_by_order_prod.get((ret.order_id, ret.product_id))
    if oi is not None:
        line_cost = _effective_item_field_val(oi, "line_cost_amount")
        if line_cost is not None and oi.quantity and int(oi.quantity) > 0:
            unit_cost = line_cost / Decimal(int(oi.quantity))
            return _q2(unit_cost * Decimal(int(ret.quantity_returned or 1)))
        prod_id = oi.product_id
    else:
        prod_id = ret.product_id
    if prod_id and prod_id in product_cost_by_id:
        return _q2(product_cost_by_id[prod_id] * Decimal(int(ret.quantity_returned or 1)))
    return None


def _is_return_recoverable(ret: EcomReturn) -> tuple[bool, str]:
    """Conservative COGS recovery rule: recoverable ONLY on explicit restock attestation."""
    extra = ret.extra_attributes or {}
    restock_status = str(extra.get("restock_status") or "").strip().lower()
    condition = str(extra.get("condition") or "").strip().lower()
    reason = (ret.return_reason or "").strip().lower()
    if restock_status in {"damaged", "non_recoverable", "scrapped", "defective"} or condition in {
        "damaged",
        "defective",
        "broken",
    }:
        return False, "damaged_nonrecoverable"
    if extra.get("restockable") is False:
        return False, "explicitly_nonrecoverable"
    if any(kw in reason for kw in _DAMAGED_REASON_KEYWORDS):
        return False, "damaged_nonrecoverable"
    if restock_status in {"restocked", "recoverable", "resellable"} or extra.get("restockable") is True:
        return True, "explicitly_restocked"
    return False, "unverified_conservative_writeoff"


def _top_map_key(totals: dict[str, Decimal], counts: dict[str, int]) -> str | None:
    if not counts:
        return None
    if totals:
        best_key = max(counts.keys(), key=lambda k: (totals.get(k, Decimal("0.00")), counts[k], k))
        return best_key
    return max(counts.keys(), key=lambda k: (counts[k], k))


def _partial_metric_meta(covered: int, total: int, partial_sum: Decimal) -> dict[str, Any]:
    return {
        "covered_orders": covered,
        "total_qualifying_orders": total,
        "partial_sum": str(_q2(partial_sum)),
        "status": "complete" if covered == total else ("missing" if covered == 0 else "partial"),
    }


def _recalc_single_day_in_tx(
    db,
    *,
    summary_date: date,
    currency: str,
    orders_for_day: list[EcomOrder],
    settled_returns_for_day: list[EcomReturn],
    all_day_returns_lifecycle: dict[str, int],
    requested_fallback_returns: list[str],
    item_agg_by_order: dict[str, dict[str, Any]],
    order_items_by_id: dict[str, EcomOrderItem],
    order_items_by_order_prod: dict[tuple[str, str], EcomOrderItem],
    product_cost_by_id: dict[str, Decimal],
    orders_by_id: dict[str, EcomOrder],
    paid_sum_by_order: dict[str, Decimal],
    returns_by_order: dict[str, list[EcomReturn]],
    coverages_for_cur: list[ReturnsFeedCoverage],
    legacy_cache: dict[str, set[str]],
    sync_run_id: str | None,
) -> dict[str, Any]:
    """Compute and upsert one DailySalesSummary row inside the caller's locked transaction."""
    total_orders = len(orders_for_day)
    qualifying = [o for o in orders_for_day if (o.order_status or "").strip().lower() not in _CANCELLED_ORDER_STATUSES]
    cancelled_orders = total_orders - len(qualifying)
    qualifying_count = len(qualifying)
    unique_customers = len({o.customer_id for o in qualifying if o.customer_id})
    cancellation_rate = round(float(cancelled_orders) / float(total_orders), 6) if total_orders > 0 else 0.0

    max_ts: datetime | None = None
    for o in orders_for_day:
        max_ts = _max_ts(max_ts, o.updated_at)
    for r in settled_returns_for_day:
        max_ts = _max_ts(max_ts, r.updated_at)

    gross_cov = disc_cov = net_cov = tax_cov = ship_cov = cost_cov = 0
    gross_sum = disc_sum = net_sum = tax_sum = ship_sum = cost_sum = Decimal("0.00")
    total_units_sold = 0
    variances: list[dict[str, Any]] = []
    currency_mismatches: list[dict[str, Any]] = []
    cat_totals: dict[str, Decimal] = {}
    cat_counts: dict[str, int] = {}
    chan_totals: dict[str, Decimal] = {}
    chan_counts: dict[str, int] = {}

    for o in qualifying:
        iagg = item_agg_by_order.get(o.order_id)
        if iagg:
            total_units_sold += int(iagg["units"])
            currency_mismatches.extend(iagg["currency_mismatches"])
        resolved = _resolve_order_revenue_fields(o, iagg, legacy_cache, db)
        if resolved["variance"]:
            variances.append(resolved["variance"])
        if resolved["gross"] is not None:
            gross_cov += 1
            gross_sum += resolved["gross"]
        if resolved["disc"] is not None:
            disc_cov += 1
            disc_sum += resolved["disc"]
        if resolved["net"] is not None:
            net_cov += 1
            net_sum += resolved["net"]
        if resolved["tax"] is not None:
            tax_cov += 1
            tax_sum += resolved["tax"]
        if resolved["ship"] is not None:
            ship_cov += 1
            ship_sum += resolved["ship"]
        if resolved["cost"] is not None:
            cost_cov += 1
            cost_sum += resolved["cost"]

        ch = (o.sales_channel or "").strip() or None
        if ch:
            chan_counts[ch] = chan_counts.get(ch, 0) + 1
            if resolved["net"] is not None:
                chan_totals[ch] = chan_totals.get(ch, Decimal("0.00")) + resolved["net"]
        if iagg:
            for cname, c_amt in iagg["category_sales"].items():
                cat_counts[cname] = cat_counts.get(cname, 0) + 1
                if c_amt is not None:
                    cat_totals[cname] = cat_totals.get(cname, Decimal("0.00")) + c_amt
            for cname in iagg["category_counts_only"]:
                cat_counts[cname] = cat_counts.get(cname, 0) + 1

    if qualifying_count == 0:
        eff_gross: Decimal | None = Decimal("0.00")
        eff_disc: Decimal | None = Decimal("0.00")
        eff_net: Decimal | None = Decimal("0.00")
        eff_tax: Decimal | None = Decimal("0.00")
        eff_ship: Decimal | None = Decimal("0.00")
        gross_cogs: Decimal | None = Decimal("0.00")
        avg_order_value: Decimal | None = None
    else:
        eff_gross = _q2(gross_sum) if gross_cov == qualifying_count else None
        eff_disc = _q2(disc_sum) if disc_cov == qualifying_count else None
        eff_net = _q2(net_sum) if net_cov == qualifying_count else None
        eff_tax = _q2(tax_sum) if tax_cov == qualifying_count else None
        eff_ship = _q2(ship_sum) if ship_cov == qualifying_count else None
        gross_cogs = _q2(cost_sum) if cost_cov == qualifying_count else None
        avg_order_value = _q2(eff_net / Decimal(qualifying_count)) if eff_net is not None else None

    # Evaluate returns coverage and return accounting/reconciliation
    settled_count = len(settled_returns_for_day)
    cov_status, cov_meta, cov_conflict = _evaluate_returns_coverage_for_day(
        summary_date=summary_date,
        currency=currency,
        coverages_for_cur=coverages_for_cur,
        settled_return_count=settled_count,
    )
    auth_covering = [
        c
        for c in coverages_for_cur
        if bool(c.is_authoritative) and c.coverage_start_date <= summary_date <= c.coverage_end_date
    ]
    auth_types = {c.attestation_type for c in auth_covering}
    conflicts_list: list[str] = []
    if cov_conflict:
        conflicts_list.append(cov_conflict)
    if "empty_period_attestation" in auth_types and "declared_upload_window" in auth_types:
        conflicts_list.append("CONFLICTING_EMPTY_AND_UPLOAD_ATTESTATION")

    observed_settled_refunds = _q2(
        sum(((_to_dec(r.refund_amount) or Decimal("0.00")) for r in settled_returns_for_day), Decimal("0.00"))
    )
    if cov_status in {"fully_covered", "fully_covered_zero_refunds"}:
        eff_refund: Decimal | None = observed_settled_refunds
    else:
        eff_refund = None

    # Return COGS recovery + return reconciliation discrepancies
    recoverable_cogs_credit = Decimal("0.00")
    damaged_nonrec_cogs = Decimal("0.00")
    unknown_cogs_return_count = 0
    recoverable_unknown_cost_count = 0
    over_refund_confirmed: list[dict[str, Any]] = []
    cap_unverifiable: list[dict[str, Any]] = []
    cancelled_order_refunds: list[dict[str, Any]] = []
    suspected_dup_refunds: list[dict[str, Any]] = []
    over_returned_qty: list[dict[str, Any]] = []
    ret_currency_mismatches: list[dict[str, Any]] = []

    for r in settled_returns_for_day:
        is_recov, cogs_bucket = _is_return_recoverable(r)
        rcost = _resolve_return_unit_cost(r, order_items_by_id, order_items_by_order_prod, product_cost_by_id)
        if rcost is None:
            unknown_cogs_return_count += 1
            if is_recov:
                recoverable_unknown_cost_count += 1
        elif is_recov:
            recoverable_cogs_credit += rcost
        elif cogs_bucket == "damaged_nonrecoverable":
            damaged_nonrec_cogs += rcost

    reconciled_orders: set[str] = set()
    for r in settled_returns_for_day:
        oid = r.order_id
        if oid in reconciled_orders:
            continue
        reconciled_orders.add(oid)
        parent = orders_by_id.get(oid)
        all_o_rets = [xr for xr in returns_by_order.get(oid, []) if _return_settlement_info(xr)[3] != "rejected"]
        for xr in all_o_rets:
            if parent is not None and xr.currency != parent.currency:
                ret_currency_mismatches.append(
                    {"return_id": xr.return_id, "order_id": oid, "return_currency": xr.currency, "order_currency": parent.currency}
                )
        if parent is not None and (parent.order_status or "").strip().lower() in _CANCELLED_ORDER_STATUSES:
            for xr in all_o_rets:
                if _return_settlement_info(xr)[0]:
                    cancelled_order_refunds.append(
                        {"return_id": xr.return_id, "order_id": oid, "refund_amount": str(_q2(_to_dec(xr.refund_amount) or Decimal("0.00")))}
                    )

        # Duplicate refund heuristic on same order & item & identical refund amount
        seen_sig: dict[tuple[str, str], list[str]] = {}
        qty_by_item: dict[str, int] = {}
        for xr in all_o_rets:
            item_key = xr.order_item_id or xr.product_id or "__order__"
            sig = (item_key, str(_q2(_to_dec(xr.refund_amount) or Decimal("0.00"))))
            seen_sig.setdefault(sig, []).append(xr.return_id)
            qty_by_item[item_key] = qty_by_item.get(item_key, 0) + int(xr.quantity_returned or 1)
        for (ikey, amt_s), rids in seen_sig.items():
            if len(rids) > 1:
                suspected_dup_refunds.append({"order_id": oid, "item_key": ikey, "refund_amount": amt_s, "return_ids": rids})

        if parent is not None:
            for ikey, rq in qty_by_item.items():
                oi = order_items_by_id.get(ikey) or (order_items_by_order_prod.get((oid, ikey)) if ikey != "__order__" else None)
                if oi is not None and oi.quantity is not None and rq > int(oi.quantity):
                    over_returned_qty.append(
                        {"order_id": oid, "item_key": ikey, "returned_qty": rq, "ordered_qty": int(oi.quantity)}
                    )

            ord_tot = _effective_order_field_val(parent, "total_amount", legacy_cache, db)
            ord_net = _effective_order_field_val(parent, "net_revenue", legacy_cache, db)
            ord_tax = _effective_order_field_val(parent, "tax_amount", legacy_cache, db)
            ord_ship = _effective_order_field_val(parent, "shipping_amount", legacy_cache, db)
            it_fallback = item_agg_by_order.get(oid, {}).get("net")
            cap, cap_st, floor_net = _compute_order_refundable_cap(
                order=parent,
                order_total_val=ord_tot,
                order_net_val=ord_net,
                order_tax_val=ord_tax,
                order_ship_val=ord_ship,
                paid_sum=paid_sum_by_order.get(oid),
                items_net_fallback=it_fallback,
            )
            cum_settled = _q2(
                sum(
                    ((_to_dec(xr.refund_amount) or Decimal("0.00")) for xr in all_o_rets if _return_settlement_info(xr)[0]),
                    Decimal("0.00"),
                )
            )
            if cap is not None:
                if cum_settled > cap:
                    over_refund_confirmed.append(
                        {
                            "order_id": oid,
                            "cumulative_settled_refund": str(cum_settled),
                            "refundable_cap": str(_q2(cap)),
                            "cap_status": cap_st,
                        }
                    )
            else:
                cap_unverifiable.append(
                    {
                        "order_id": oid,
                        "cumulative_settled_refund": str(cum_settled),
                        "cap_status": cap_st,
                        "known_net_floor": str(_q2(floor_net)) if floor_net is not None else None,
                        "exceeds_known_net_floor": bool(floor_net is not None and cum_settled > floor_net),
                    }
                )

    if gross_cogs is None or recoverable_unknown_cost_count > 0:
        adjusted_cogs: Decimal | None = None
    else:
        adjusted_cogs = _q2(gross_cogs - recoverable_cogs_credit)

    eff_net_after_refunds: Decimal | None = None
    if eff_net is not None and eff_refund is not None:
        eff_net_after_refunds = _q2(eff_net - eff_refund)

    gross_profit: Decimal | None = None
    if eff_net is not None and gross_cogs is not None:
        gross_profit = _q2(eff_net - gross_cogs)

    net_profit: Decimal | None = None
    if eff_net_after_refunds is not None and adjusted_cogs is not None:
        net_profit = _q2(eff_net_after_refunds - adjusted_cogs)

    db_total_cost: Decimal | None = (
        max(Decimal("0.00"), adjusted_cogs) if adjusted_cogs is not None else None
    )

    breakdown: dict[str, Any] = {
        "returns_coverage_status": cov_status,
        "coverage_provenance": cov_meta,
        "coverage_conflicts": conflicts_list,
        "returns_lifecycle_counts": dict(all_day_returns_lifecycle),
        "requested_date_fallback_return_ids": list(requested_fallback_returns),
        "partial_cost_analytics": _partial_metric_meta(cost_cov, qualifying_count, cost_sum),
        "partial_tax_analytics": _partial_metric_meta(tax_cov, qualifying_count, tax_sum),
        "partial_shipping_analytics": _partial_metric_meta(ship_cov, qualifying_count, ship_sum),
        "partial_gross_analytics": _partial_metric_meta(gross_cov, qualifying_count, gross_sum),
        "partial_discount_analytics": _partial_metric_meta(disc_cov, qualifying_count, disc_sum),
        "partial_net_revenue_analytics": _partial_metric_meta(net_cov, qualifying_count, net_sum),
        "return_cogs_breakdown": {
            "recoverable_cogs_credit": str(_q2(recoverable_cogs_credit)),
            "damaged_nonrecoverable_cogs": str(_q2(damaged_nonrec_cogs)),
            "unknown_cost_return_count": unknown_cogs_return_count,
            "recoverable_unknown_cost_count": recoverable_unknown_cost_count,
            "gross_cogs": str(gross_cogs) if gross_cogs is not None else None,
            "adjusted_cogs": str(adjusted_cogs) if adjusted_cogs is not None else None,
            "cogs_credit_exceeds_period_cost": bool(
                adjusted_cogs is not None and adjusted_cogs < Decimal("0.00")
            ),
        },
        "reconciliation_variances": variances + currency_mismatches + ret_currency_mismatches,
        "return_reconciliation": {
            "over_refund_confirmed": over_refund_confirmed,
            "cap_unverifiable_order_count": len(cap_unverifiable),
            "cap_unverifiable_orders": cap_unverifiable[:25],
            "cancelled_order_refunds": cancelled_order_refunds,
            "suspected_duplicate_refunds": suspected_dup_refunds,
            "over_returned_item_qty": over_returned_qty,
        },
        "category_revenue": {k: str(_q2(v)) for k, v in sorted(cat_totals.items())},
        "channel_revenue": {k: str(_q2(v)) for k, v in sorted(chan_totals.items())},
    }
    if eff_refund is None and settled_count > 0:
        breakdown["partial_refund_analytics"] = {
            "observed_settled_refunds": str(observed_settled_refunds),
            "observed_settled_count": settled_count,
            "status": cov_status,
            "note": "Returns-feed coverage for this date is incomplete or unattested; top-level refund_amount remains NULL.",
        }

    top_cat = _top_map_key(cat_totals, cat_counts)
    top_chan = _top_map_key(chan_totals, chan_counts)
    now_utc = datetime.now(timezone.utc)

    existing = (
        db.query(DailySalesSummary)
        .filter(DailySalesSummary.summary_date == summary_date, DailySalesSummary.currency == currency)
        .first()
    )
    if existing is None:
        existing = DailySalesSummary(
            summary_id=f"dsum-{uuid4().hex[:20]}",
            summary_date=summary_date,
            currency=currency,
            timezone_name="Asia/Kolkata",
            recalculation_version=1,
            computed_at=now_utc,
        )
        db.add(existing)
    else:
        existing.recalculation_version = int(existing.recalculation_version or 0) + 1

    existing.total_orders = total_orders
    existing.qualifying_orders = qualifying_count
    existing.cancelled_orders = cancelled_orders
    existing.unique_customers = unique_customers
    existing.total_units_sold = total_units_sold
    existing.gross_revenue = eff_gross
    existing.total_discounts = eff_disc
    existing.net_revenue = eff_net
    existing.tax_amount = eff_tax
    existing.shipping_amount = eff_ship
    existing.refund_amount = eff_refund
    existing.net_revenue_after_refunds = eff_net_after_refunds
    existing.return_count = settled_count
    existing.total_cost = db_total_cost
    existing.gross_profit = gross_profit
    existing.net_profit = net_profit
    existing.avg_order_value = avg_order_value
    existing.cancellation_rate = cancellation_rate
    existing.top_category = top_cat
    existing.top_channel = top_chan
    existing.metrics_breakdown = breakdown
    existing.is_stale = False
    if sync_run_id:
        existing.last_sync_run_id = sync_run_id
    existing.source_max_updated_at = max_ts
    existing.last_recalculated_at = now_utc
    db.flush()

    return {
        "summary_id": existing.summary_id,
        "summary_date": summary_date.isoformat(),
        "currency": currency,
        "recalculation_version": int(existing.recalculation_version),
        "returns_coverage_status": cov_status,
    }


def _recalc_daily_in_tx(
    db,
    *,
    dates_by_currency: dict[str, set[date]],
    sync_run_id: str | None = None,
) -> list[dict[str, Any]]:
    """Recalculate specified (summary_date, currency) daily summaries inside an open locked transaction."""
    results: list[dict[str, Any]] = []
    if not dates_by_currency:
        return results

    prod_cat_map: dict[str, str] = {}
    prod_cost_map: dict[str, Decimal] = {}
    cat_name_map: dict[str, str] = {c.category_id: c.category_name for c in db.query(EcomCategory).all()}
    for p in db.query(EcomProduct).all():
        if p.category_id and p.category_id in cat_name_map:
            prod_cat_map[p.product_id] = cat_name_map[p.category_id]
        uc = _to_dec(p.unit_cost)
        if uc is not None:
            prod_cost_map[p.product_id] = uc

    legacy_cache: dict[str, set[str]] = {}

    for cur, dset in sorted(dates_by_currency.items()):
        clean_cur = _normalize_currency(cur)
        if not clean_cur or not dset:
            continue
        sorted_days = sorted(dset)
        d_min = sorted_days[0] - timedelta(days=1)
        d_max = sorted_days[-1] + timedelta(days=1)

        candidate_orders = (
            db.query(EcomOrder)
            .filter(
                EcomOrder.currency == clean_cur,
                EcomOrder.order_date >= d_min,
                EcomOrder.order_date <= d_max,
            )
            .all()
        )
        # Also include orders whose order_timestamp falls near boundaries
        ts_lo = datetime.combine(sorted_days[0] - timedelta(days=1), datetime.min.time(), tzinfo=timezone.utc)
        ts_hi = datetime.combine(sorted_days[-1] + timedelta(days=2), datetime.min.time(), tzinfo=timezone.utc)
        extra_ts_orders = (
            db.query(EcomOrder)
            .filter(
                EcomOrder.currency == clean_cur,
                EcomOrder.order_timestamp.isnot(None),
                EcomOrder.order_timestamp >= ts_lo,
                EcomOrder.order_timestamp <= ts_hi,
            )
            .all()
        )
        orders_by_date: dict[date, list[EcomOrder]] = {}
        orders_by_id: dict[str, EcomOrder] = {}
        for o in candidate_orders + extra_ts_orders:
            eff_d = _effective_order_date(o)
            if eff_d in dset and o.order_id not in orders_by_id:
                orders_by_id[o.order_id] = o
                orders_by_date.setdefault(eff_d, []).append(o)

        all_cur_returns = db.query(EcomReturn).filter(EcomReturn.currency == clean_cur).all()
        settled_returns_by_date: dict[date, list[EcomReturn]] = {}
        lifecycle_by_date: dict[date, dict[str, int]] = {}
        fallback_by_date: dict[date, list[str]] = {}
        returns_by_order: dict[str, list[EcomReturn]] = {}
        missing_parent_order_ids: set[str] = set()

        for r in all_cur_returns:
            is_settled, ist_d, used_fb, bucket = _return_settlement_info(r)
            if ist_d in dset:
                lc = lifecycle_by_date.setdefault(ist_d, {"settled": 0, "pending": 0, "rejected": 0})
                lc[bucket] = lc.get(bucket, 0) + 1
                if is_settled:
                    settled_returns_by_date.setdefault(ist_d, []).append(r)
                    if used_fb:
                        fallback_by_date.setdefault(ist_d, []).append(r.return_id)
                    if r.order_id not in orders_by_id:
                        missing_parent_order_ids.add(r.order_id)
            returns_by_order.setdefault(r.order_id, []).append(r)

        if missing_parent_order_ids:
            mids = sorted(missing_parent_order_ids)
            for idx in range(0, len(mids), _QUERY_CHUNK):
                for po in db.query(EcomOrder).filter(EcomOrder.order_id.in_(mids[idx : idx + _QUERY_CHUNK])).all():
                    orders_by_id[po.order_id] = po

        # Pre-aggregate order_items strictly per order_id
        needed_order_ids = sorted(orders_by_id.keys())
        item_agg_by_order: dict[str, dict[str, Any]] = {}
        order_items_by_id: dict[str, EcomOrderItem] = {}
        order_items_by_order_prod: dict[tuple[str, str], EcomOrderItem] = {}
        paid_sum_by_order: dict[str, Decimal] = {}

        for idx in range(0, len(needed_order_ids), _QUERY_CHUNK):
            chunk_ids = needed_order_ids[idx : idx + _QUERY_CHUNK]
            chunk_items = db.query(EcomOrderItem).filter(EcomOrderItem.order_id.in_(chunk_ids)).all()
            by_oid: dict[str, list[EcomOrderItem]] = {}
            for it in chunk_items:
                order_items_by_id[it.order_item_id] = it
                order_items_by_order_prod[(it.order_id, it.product_id)] = it
                by_oid.setdefault(it.order_id, []).append(it)
            for oid, items in by_oid.items():
                po = orders_by_id[oid]
                gross_vals: list[Decimal] = []
                disc_vals: list[Decimal] = []
                net_vals: list[Decimal] = []
                cost_vals: list[Decimal] = []
                gross_ok = disc_ok = net_ok = cost_ok = True
                units = 0
                cmismatches: list[dict[str, Any]] = []
                cat_sales: dict[str, Decimal | None] = {}
                cat_counts_only: list[str] = []
                for it in items:
                    units += int(it.quantity or 0)
                    if it.currency != po.currency:
                        cmismatches.append(
                            {
                                "order_id": oid,
                                "order_item_id": it.order_item_id,
                                "item_currency": it.currency,
                                "order_currency": po.currency,
                            }
                        )
                        continue
                    lg = _effective_item_field_val(it, "line_gross_amount")
                    ld = _effective_item_field_val(it, "discount_amount")
                    ln = _effective_item_field_val(it, "line_sales_amount")
                    if ln is None and lg is not None and ld is not None:
                        ln = _q2(lg - ld)
                    lc = _effective_item_field_val(it, "line_cost_amount")
                    if lg is None:
                        gross_ok = False
                    else:
                        gross_vals.append(lg)
                    if ld is None:
                        disc_ok = False
                    else:
                        disc_vals.append(ld)
                    if ln is None:
                        net_ok = False
                    else:
                        net_vals.append(ln)
                    if lc is None:
                        cost_ok = False
                    else:
                        cost_vals.append(lc)
                    cname = prod_cat_map.get(it.product_id) or "Uncategorized"
                    if ln is not None:
                        prev_c = cat_sales.get(cname)
                        cat_sales[cname] = (prev_c or Decimal("0.00")) + ln
                    else:
                        cat_counts_only.append(cname)

                item_agg_by_order[oid] = {
                    "item_count": len(items),
                    "units": units,
                    "gross": _q2(sum(gross_vals, Decimal("0.00"))) if (items and gross_ok) else None,
                    "disc": _q2(sum(disc_vals, Decimal("0.00"))) if (items and disc_ok) else None,
                    "net": _q2(sum(net_vals, Decimal("0.00"))) if (items and net_ok) else None,
                    "cost": _q2(sum(cost_vals, Decimal("0.00"))) if (items and cost_ok) else None,
                    "currency_mismatches": cmismatches,
                    "category_sales": cat_sales,
                    "category_counts_only": cat_counts_only,
                }

            chunk_pays = db.query(EcomPayment).filter(EcomPayment.order_id.in_(chunk_ids)).all()
            for pay in chunk_pays:
                if (pay.payment_status or "").strip().lower() in _CONFIRMED_PAYMENT_STATUSES:
                    pa = _to_dec(pay.paid_amount)
                    if pa is not None:
                        paid_sum_by_order[pay.order_id] = paid_sum_by_order.get(pay.order_id, Decimal("0.00")) + pa

        coverages_for_cur = db.query(ReturnsFeedCoverage).filter(ReturnsFeedCoverage.currency == clean_cur).all()

        for d in sorted_days:
            row_res = _recalc_single_day_in_tx(
                db,
                summary_date=d,
                currency=clean_cur,
                orders_for_day=orders_by_date.get(d, []),
                settled_returns_for_day=settled_returns_by_date.get(d, []),
                all_day_returns_lifecycle=lifecycle_by_date.get(d, {"settled": 0, "pending": 0, "rejected": 0}),
                requested_fallback_returns=fallback_by_date.get(d, []),
                item_agg_by_order=item_agg_by_order,
                order_items_by_id=order_items_by_id,
                order_items_by_order_prod=order_items_by_order_prod,
                product_cost_by_id=prod_cost_map,
                orders_by_id=orders_by_id,
                paid_sum_by_order=paid_sum_by_order,
                returns_by_order=returns_by_order,
                coverages_for_cur=coverages_for_cur,
                legacy_cache=legacy_cache,
                sync_run_id=sync_run_id,
            )
            results.append(row_res)

    return results


def _rollup_period_in_tx(
    db,
    *,
    granularity: str,
    currency: str,
    period_start: date,
    period_end: date,
    period_key: str,
    sync_run_id: str | None = None,
) -> dict[str, Any]:
    """Roll up DailySalesSummary rows into WeeklySalesSummary or MonthlySalesSummary with strict NULL rules."""
    daily_rows = (
        db.query(DailySalesSummary)
        .filter(
            DailySalesSummary.currency == currency,
            DailySalesSummary.summary_date >= period_start,
            DailySalesSummary.summary_date <= period_end,
        )
        .order_by(DailySalesSummary.summary_date.asc())
        .all()
    )
    daily_by_date = {r.summary_date: r for r in daily_rows}
    has_unbackfilled_daily = any(r.qualifying_orders is None for r in daily_rows)

    # Check if canonical orders/returns exist in window without a corresponding daily summary row
    ts_lo = datetime.combine(period_start - timedelta(days=1), datetime.min.time(), tzinfo=timezone.utc)
    ts_hi = datetime.combine(period_end + timedelta(days=2), datetime.min.time(), tzinfo=timezone.utc)
    orders_in_window = (
        db.query(EcomOrder)
        .filter(
            EcomOrder.currency == currency,
            or_(
                and_(EcomOrder.order_date >= period_start - timedelta(days=1), EcomOrder.order_date <= period_end + timedelta(days=1)),
                and_(EcomOrder.order_timestamp.isnot(None), EcomOrder.order_timestamp >= ts_lo, EcomOrder.order_timestamp <= ts_hi),
            ),
        )
        .all()
    )
    qual_customer_ids: set[str] = set()
    canonical_event_dates: set[date] = set()
    for o in orders_in_window:
        eff_d = _effective_order_date(o)
        if period_start <= eff_d <= period_end:
            canonical_event_dates.add(eff_d)
            if (o.order_status or "").strip().lower() not in _CANCELLED_ORDER_STATUSES and o.customer_id:
                qual_customer_ids.add(o.customer_id)

    for r in db.query(EcomReturn).filter(EcomReturn.currency == currency).all():
        is_set, ist_d, _, _ = _return_settlement_info(r)
        if is_set and ist_d is not None and period_start <= ist_d <= period_end:
            canonical_event_dates.add(ist_d)

    missing_daily_dates = sorted(d.isoformat() for d in canonical_event_dates if d not in daily_by_date)

    # Evaluate returns coverage across every calendar day in [period_start, period_end]
    coverages_for_cur = db.query(ReturnsFeedCoverage).filter(ReturnsFeedCoverage.currency == currency).all()
    period_len_days = (period_end - period_start).days + 1
    covered_cal_days = 0
    partial_or_unattested_days = 0
    cov_conflict_flags: list[str] = []
    cov_ids_used: set[str] = set()
    for offset in range(period_len_days):
        cd = period_start + timedelta(days=offset)
        auth_c = [
            c for c in coverages_for_cur if bool(c.is_authoritative) and c.coverage_start_date <= cd <= c.coverage_end_date
        ]
        if auth_c:
            covered_cal_days += 1
            for c in auth_c:
                cov_ids_used.add(c.coverage_id)
            atypes = {c.attestation_type for c in auth_c}
            if "empty_period_attestation" in atypes and "declared_upload_window" in atypes:
                if "CONFLICTING_EMPTY_AND_UPLOAD_ATTESTATION" not in cov_conflict_flags:
                    cov_conflict_flags.append("CONFLICTING_EMPTY_AND_UPLOAD_ATTESTATION")
        else:
            partial_or_unattested_days += 1

    if not coverages_for_cur and all(
        (r.metrics_breakdown or {}).get("returns_coverage_status") == "no_returns_feed" for r in daily_rows
    ):
        period_cov_status = "no_returns_feed"
    elif covered_cal_days == period_len_days and not cov_conflict_flags:
        total_ret_cnt = sum(int(r.return_count or 0) for r in daily_rows)
        period_cov_status = "fully_covered_zero_refunds" if total_ret_cnt == 0 else "fully_covered"
    elif coverages_for_cur or any(int(r.return_count or 0) > 0 for r in daily_rows):
        period_cov_status = "partial_historical_coverage"
    else:
        period_cov_status = "no_returns_feed"

    if any((r.metrics_breakdown or {}).get("coverage_conflicts") for r in daily_rows):
        for r in daily_rows:
            for cf in (r.metrics_breakdown or {}).get("coverage_conflicts") or []:
                if cf not in cov_conflict_flags:
                    cov_conflict_flags.append(cf)

    # Aggregate daily rows (zero-order days do NOT trigger NULL propagation for order revenue/cost/tax/shipping)
    total_orders = sum(int(r.total_orders or 0) for r in daily_rows)
    total_units = sum(int(r.total_units_sold or 0) for r in daily_rows)
    total_returns = sum(int(r.return_count or 0) for r in daily_rows)

    if has_unbackfilled_daily or missing_daily_dates:
        qualifying_sum: int | None = None
        cancelled_sum: int | None = None
    else:
        qualifying_sum = sum(int(r.qualifying_orders or 0) for r in daily_rows)
        cancelled_sum = sum(int(r.cancelled_orders or 0) for r in daily_rows)

    active_rows = [r for r in daily_rows if (r.qualifying_orders or 0) > 0]
    def _rollup_col(attr: str) -> tuple[Decimal | None, dict[str, Any]]:
        if has_unbackfilled_daily or missing_daily_dates:
            return None, {"status": "incomplete_daily_rows", "covered_days": 0, "total_active_days": len(active_rows)}
        if not active_rows:
            return Decimal("0.00"), {"status": "zero_active_days", "covered_days": 0, "total_active_days": 0}
        vals = [getattr(r, attr) for r in active_rows]
        non_null = [_to_dec(v) for v in vals if v is not None]
        partial_s = _q2(sum(non_null, Decimal("0.00")))
        all_ok = len(non_null) == len(active_rows)
        return (partial_s if all_ok else None), {
            "status": "complete" if all_ok else ("missing" if not non_null else "partial"),
            "covered_days": len(non_null),
            "total_active_days": len(active_rows),
            "partial_sum": str(partial_s),
        }

    gross_rev, gross_meta = _rollup_col("gross_revenue")
    total_disc, disc_meta = _rollup_col("total_discounts")
    net_rev, net_meta = _rollup_col("net_revenue")
    tax_amt, tax_meta = _rollup_col("tax_amount")
    ship_amt, ship_meta = _rollup_col("shipping_amount")
    raw_cost_amt, cost_meta = _rollup_col("total_cost")

    # Compute period gross_cogs and signed adjusted_cogs across all days (preserving cross-day return COGS credits)
    gross_cogs_sum: Decimal | None = None
    adj_cogs_sum: Decimal | None = None
    if not has_unbackfilled_daily and not missing_daily_dates:
        if not daily_rows:
            gross_cogs_sum = Decimal("0.00")
            adj_cogs_sum = Decimal("0.00")
        else:
            g_vals: list[Decimal] = []
            a_vals: list[Decimal] = []
            g_ok = a_ok = True
            for dr in daily_rows:
                rcb = (dr.metrics_breakdown or {}).get("return_cogs_breakdown") or {}
                gv = _to_dec(rcb.get("gross_cogs")) if "gross_cogs" in rcb else _to_dec(dr.total_cost)
                av = _to_dec(rcb.get("adjusted_cogs")) if "adjusted_cogs" in rcb else _to_dec(dr.total_cost)
                if (dr.qualifying_orders or 0) > 0:
                    if gv is None:
                        g_ok = False
                    else:
                        g_vals.append(gv)
                if av is None:
                    a_ok = False
                else:
                    a_vals.append(av)
            if g_ok:
                gross_cogs_sum = _q2(sum(g_vals, Decimal("0.00")))
            if a_ok:
                adj_cogs_sum = _q2(sum(a_vals, Decimal("0.00")))

    cost_amt: Decimal | None = max(Decimal("0.00"), adj_cogs_sum) if adj_cogs_sum is not None else raw_cost_amt

    # Refunds require full calendar coverage across the period (and no missing daily settled-return days)
    all_daily_refunds_known = (
        not has_unbackfilled_daily
        and not missing_daily_dates
        and period_cov_status in {"fully_covered", "fully_covered_zero_refunds"}
        and all(r.refund_amount is not None for r in daily_rows)
    )
    if all_daily_refunds_known:
        refund_amt: Decimal | None = _q2(
            sum(((_to_dec(r.refund_amount) or Decimal("0.00")) for r in daily_rows), Decimal("0.00"))
        )
    else:
        refund_amt = None

    net_rev_after_refunds = _q2(net_rev - refund_amt) if (net_rev is not None and refund_amt is not None) else None
    gross_profit = _q2(net_rev - gross_cogs_sum) if (net_rev is not None and gross_cogs_sum is not None) else None
    net_profit = _q2(net_rev_after_refunds - adj_cogs_sum) if (net_rev_after_refunds is not None and adj_cogs_sum is not None) else None

    if qualifying_sum and qualifying_sum > 0 and net_rev is not None:
        aov: Decimal | None = _q2(net_rev / Decimal(qualifying_sum))
    else:
        aov = None

    cancel_rate = round(float(cancelled_sum) / float(total_orders), 6) if (cancelled_sum is not None and total_orders > 0) else 0.0

    # Top category & channel across daily breakdowns
    cat_tot: dict[str, Decimal] = {}
    cat_cnt: dict[str, int] = {}
    chan_tot: dict[str, Decimal] = {}
    chan_cnt: dict[str, int] = {}
    max_ts: datetime | None = None
    for r in daily_rows:
        max_ts = _max_ts(max_ts, r.source_max_updated_at)
        mb = r.metrics_breakdown or {}
        for k, v in (mb.get("category_revenue") or {}).items():
            dv = _to_dec(v)
            if dv is not None:
                cat_tot[k] = cat_tot.get(k, Decimal("0.00")) + dv
                cat_cnt[k] = cat_cnt.get(k, 0) + 1
        for k, v in (mb.get("channel_revenue") or {}).items():
            dv = _to_dec(v)
            if dv is not None:
                chan_tot[k] = chan_tot.get(k, Decimal("0.00")) + dv
                chan_cnt[k] = chan_cnt.get(k, 0) + 1
        if r.top_category and r.top_category not in cat_cnt:
            cat_cnt[r.top_category] = cat_cnt.get(r.top_category, 0) + 1
        if r.top_channel and r.top_channel not in chan_cnt:
            chan_cnt[r.top_channel] = chan_cnt.get(r.top_channel, 0) + 1

    # Compare vs immediate prior period
    if granularity == "weekly":
        prev_start = period_start - timedelta(days=7)
        prev_row = (
            db.query(WeeklySalesSummary)
            .filter(WeeklySalesSummary.week_start_date == prev_start, WeeklySalesSummary.currency == currency)
            .first()
        )
    else:
        py, pm = (period_start.year - 1, 12) if period_start.month == 1 else (period_start.year, period_start.month - 1)
        prev_key = f"{py:04d}-{pm:02d}"
        prev_row = (
            db.query(MonthlySalesSummary)
            .filter(MonthlySalesSummary.month_key == prev_key, MonthlySalesSummary.currency == currency)
            .first()
        )

    prev_cov = (prev_row.metrics_breakdown or {}).get("returns_coverage_status") if prev_row else None
    if prev_row is not None and net_rev_after_refunds is not None and prev_row.net_revenue_after_refunds is not None:
        rev_delta_pct, rev_delta_meta = compute_pct_delta(
            net_rev_after_refunds, _to_dec(prev_row.net_revenue_after_refunds)
        )
        rev_delta_meta["basis"] = "net_revenue_after_refunds"
    elif (
        prev_row is not None
        and period_cov_status == "no_returns_feed"
        and prev_cov == "no_returns_feed"
        and net_rev is not None
        and prev_row.net_revenue is not None
    ):
        rev_delta_pct, rev_delta_meta = compute_pct_delta(net_rev, _to_dec(prev_row.net_revenue))
        rev_delta_meta["basis"] = "net_revenue_pre_refund"
    else:
        rev_delta_pct = None
        rev_delta_meta = {"pct": None, "status": "unavailable_or_inconsistent_coverage_basis"}

    if prev_row is not None and net_profit is not None and prev_row.net_profit is not None:
        prof_delta_pct, prof_delta_meta = compute_pct_delta(net_profit, _to_dec(prev_row.net_profit))
        prof_delta_meta["basis"] = "net_profit"
    elif (
        prev_row is not None
        and period_cov_status == "no_returns_feed"
        and prev_cov == "no_returns_feed"
        and gross_profit is not None
        and prev_row.gross_profit is not None
    ):
        prof_delta_pct, prof_delta_meta = compute_pct_delta(gross_profit, _to_dec(prev_row.gross_profit))
        prof_delta_meta["basis"] = "gross_profit_pre_refund"
    else:
        prof_delta_pct = None
        prof_delta_meta = {"pct": None, "status": "unavailable_or_inconsistent_coverage_basis"}

    breakdown = {
        "returns_coverage_status": period_cov_status,
        "covered_calendar_days": covered_cal_days,
        "period_calendar_days": period_len_days,
        "uncovered_calendar_days_count": partial_or_unattested_days,
        "coverage_ids": sorted(cov_ids_used),
        "coverage_conflicts": cov_conflict_flags,
        "missing_canonical_daily_dates": missing_daily_dates,
        "has_unbackfilled_daily_rows": has_unbackfilled_daily,
        "partial_gross_analytics": gross_meta,
        "partial_discount_analytics": disc_meta,
        "partial_net_revenue_analytics": net_meta,
        "partial_tax_analytics": tax_meta,
        "partial_shipping_analytics": ship_meta,
        "partial_cost_analytics": cost_meta,
        "return_cogs_breakdown": {
            "gross_cogs": str(gross_cogs_sum) if gross_cogs_sum is not None else None,
            "adjusted_cogs": str(adj_cogs_sum) if adj_cogs_sum is not None else None,
        },
        "delta_details": {"revenue": rev_delta_meta, "profit": prof_delta_meta},
        "category_revenue": {k: str(_q2(v)) for k, v in sorted(cat_tot.items())},
        "channel_revenue": {k: str(_q2(v)) for k, v in sorted(chan_tot.items())},
    }
    if refund_amt is None:
        obs_partial_ret = sum(
            ((_to_dec(r.refund_amount) or Decimal("0.00")) for r in daily_rows if r.refund_amount is not None),
            Decimal("0.00"),
        )
        obs_unattested_ret = Decimal("0.00")
        for r in daily_rows:
            pr = (r.metrics_breakdown or {}).get("partial_refund_analytics")
            if pr and pr.get("observed_settled_refunds"):
                obs_unattested_ret += _to_dec(pr["observed_settled_refunds"]) or Decimal("0.00")
        if obs_partial_ret > 0 or obs_unattested_ret > 0:
            breakdown["partial_refund_analytics"] = {
                "observed_settled_refunds": str(_q2(obs_partial_ret + obs_unattested_ret)),
                "status": period_cov_status,
            }

    now_utc = datetime.now(timezone.utc)
    if granularity == "weekly":
        existing = (
            db.query(WeeklySalesSummary)
            .filter(WeeklySalesSummary.week_start_date == period_start, WeeklySalesSummary.currency == currency)
            .first()
        )
        if existing is None:
            existing = WeeklySalesSummary(
                summary_id=f"wsum-{uuid4().hex[:20]}",
                week_start_date=period_start,
                week_end_date=period_end,
                iso_year_week=period_key,
                currency=currency,
                timezone_name="Asia/Kolkata",
                recalculation_version=1,
                computed_at=now_utc,
            )
            db.add(existing)
        else:
            existing.recalculation_version = int(existing.recalculation_version or 0) + 1
            existing.week_end_date = period_end
            existing.iso_year_week = period_key
        existing.wow_revenue_delta_pct = rev_delta_pct
        existing.wow_profit_delta_pct = prof_delta_pct
    else:
        existing = (
            db.query(MonthlySalesSummary)
            .filter(MonthlySalesSummary.month_key == period_key, MonthlySalesSummary.currency == currency)
            .first()
        )
        if existing is None:
            existing = MonthlySalesSummary(
                summary_id=f"msum-{uuid4().hex[:20]}",
                month_key=period_key,
                month_start_date=period_start,
                month_end_date=period_end,
                currency=currency,
                timezone_name="Asia/Kolkata",
                recalculation_version=1,
                computed_at=now_utc,
            )
            db.add(existing)
        else:
            existing.recalculation_version = int(existing.recalculation_version or 0) + 1
            existing.month_start_date = period_start
            existing.month_end_date = period_end
        existing.mom_revenue_delta_pct = rev_delta_pct
        existing.mom_profit_delta_pct = prof_delta_pct

    existing.total_orders = total_orders
    existing.qualifying_orders = qualifying_sum
    existing.cancelled_orders = cancelled_sum
    existing.unique_customers = len(qual_customer_ids)
    existing.total_units_sold = total_units
    existing.gross_revenue = gross_rev
    existing.total_discounts = total_disc
    existing.net_revenue = net_rev
    existing.tax_amount = tax_amt
    existing.shipping_amount = ship_amt
    existing.refund_amount = refund_amt
    existing.net_revenue_after_refunds = net_rev_after_refunds
    existing.return_count = total_returns
    existing.total_cost = cost_amt
    existing.gross_profit = gross_profit
    existing.net_profit = net_profit
    existing.avg_order_value = aov
    existing.cancellation_rate = cancel_rate
    existing.top_category = _top_map_key(cat_tot, cat_cnt)
    existing.top_channel = _top_map_key(chan_tot, chan_cnt)
    existing.metrics_breakdown = breakdown
    existing.is_stale = bool(has_unbackfilled_daily or missing_daily_dates)
    if sync_run_id:
        existing.last_sync_run_id = sync_run_id
    existing.source_max_updated_at = max_ts
    existing.last_recalculated_at = now_utc
    db.flush()

    return {
        "summary_id": existing.summary_id,
        "period_key": period_key,
        "period_start": period_start.isoformat(),
        "period_end": period_end.isoformat(),
        "currency": currency,
        "recalculation_version": int(existing.recalculation_version),
        "returns_coverage_status": period_cov_status,
        "is_stale": bool(existing.is_stale),
    }


def _collect_candidate_dates_by_currency(
    db,
    *,
    currency: str | None = None,
    start_date: date | None = None,
    end_date: date | None = None,
    target_dates_by_cur: dict[str, set[date]] | None = None,
    stale_only: bool = False,
    force_all: bool = False,
) -> dict[str, set[date]]:
    out: dict[str, set[date]] = {}
    if target_dates_by_cur:
        for cur, ds in target_dates_by_cur.items():
            cc = _normalize_currency(cur)
            if cc and ds:
                out.setdefault(cc, set()).update(ds)
        return out

    clean_cur = _normalize_currency(currency) if currency else None
    if start_date and end_date:
        if end_date < start_date:
            raise EcomAggregationValidationError("end_date cannot be earlier than start_date.")
        curs: list[str]
        if clean_cur:
            curs = [clean_cur]
        else:
            curs = sorted(
                {
                    r[0]
                    for r in db.query(EcomOrder.currency).distinct().all()
                    if r[0]
                }
                | {
                    r[0]
                    for r in db.query(DailySalesSummary.currency).distinct().all()
                    if r[0]
                }
                | {
                    r[0]
                    for r in db.query(ReturnsFeedCoverage.currency).distinct().all()
                    if r[0]
                }
            )
        cur_d = start_date
        all_days: set[date] = set()
        while cur_d <= end_date:
            all_days.add(cur_d)
            cur_d += timedelta(days=1)
        for cc in curs:
            if stale_only and not force_all:
                ex_map = {
                    r[0]: (bool(r[1]) or r[2] is None)
                    for r in db.query(
                        DailySalesSummary.summary_date,
                        DailySalesSummary.is_stale,
                        DailySalesSummary.qualifying_orders,
                    )
                    .filter(
                        DailySalesSummary.currency == cc,
                        DailySalesSummary.summary_date >= start_date,
                        DailySalesSummary.summary_date <= end_date,
                    )
                    .all()
                }
                need_days = {d for d in all_days if (d not in ex_map) or ex_map[d]}
                if need_days:
                    out.setdefault(cc, set()).update(need_days)
            else:
                out.setdefault(cc, set()).update(all_days)
        return out

    # Always include stale or un-backfilled (qualifying_orders IS NULL) DailySalesSummary rows
    q_stale = db.query(DailySalesSummary).filter(
        or_(DailySalesSummary.is_stale.is_(True), DailySalesSummary.qualifying_orders.is_(None))
    )
    if clean_cur:
        q_stale = q_stale.filter(DailySalesSummary.currency == clean_cur)
    if force_all:
        q_stale = db.query(DailySalesSummary)
        if clean_cur:
            q_stale = q_stale.filter(DailySalesSummary.currency == clean_cur)
    for ds_row in q_stale.all():
        out.setdefault(ds_row.currency, set()).add(ds_row.summary_date)

    # Also find canonical order & settled return dates lacking summary rows (or all dates when force_all/not stale_only)
    q_ord = db.query(EcomOrder)
    if clean_cur:
        q_ord = q_ord.filter(EcomOrder.currency == clean_cur)
    order_dates_by_cur: dict[str, set[date]] = {}
    for o in q_ord.all():
        order_dates_by_cur.setdefault(o.currency, set()).add(_effective_order_date(o))

    q_ret = db.query(EcomReturn)
    if clean_cur:
        q_ret = q_ret.filter(EcomReturn.currency == clean_cur)
    for r in q_ret.all():
        is_set, ist_d, _, _ = _return_settlement_info(r)
        if is_set and ist_d is not None:
            order_dates_by_cur.setdefault(r.currency, set()).add(ist_d)

    if force_all or not stale_only:
        for cc, ds in order_dates_by_cur.items():
            out.setdefault(cc, set()).update(ds)
    else:
        existing_by_cur: dict[str, set[date]] = {}
        q_ex = db.query(DailySalesSummary.currency, DailySalesSummary.summary_date)
        if clean_cur:
            q_ex = q_ex.filter(DailySalesSummary.currency == clean_cur)
        for c_code, sd in q_ex.all():
            existing_by_cur.setdefault(c_code, set()).add(sd)
        for cc, ds in order_dates_by_cur.items():
            missing = ds - existing_by_cur.get(cc, set())
            if missing:
                out.setdefault(cc, set()).update(missing)

    return out


def recalculate_daily_summaries(
    *,
    target_dates_by_cur: dict[str, set[date]] | None = None,
    start_date: date | None = None,
    end_date: date | None = None,
    currency: str | None = None,
    stale_only: bool = False,
    force_all: bool = False,
    sync_run_id: str | None = None,
) -> dict[str, Any]:
    """Recalculate daily currency-safe summaries inside a REPEATABLE READ epoch-guarded transaction."""
    clean_cur = _normalize_currency(currency) if currency else None

    def _op(db):
        dates_map = _collect_candidate_dates_by_currency(
            db,
            currency=currency,
            start_date=start_date,
            end_date=end_date,
            target_dates_by_cur=target_dates_by_cur,
            stale_only=stale_only,
            force_all=force_all,
        )
        recalculated = _recalc_daily_in_tx(db, dates_by_currency=dates_map, sync_run_id=sync_run_id)
        touched = set(dates_map.keys())
        if clean_cur:
            touched.add(clean_cur)
        return {"recalculated_count": len(recalculated), "items": recalculated}, touched

    return _run_agg_with_epoch_snapshot(
        clean_cur=clean_cur,
        lock_key=f"ecom_agg:{clean_cur or 'ALL'}",
        operation_fn=_op,
    )


def recalculate_weekly_summaries(
    *,
    target_weeks_by_cur: dict[str, set[date]] | None = None,
    currency: str | None = None,
    stale_only: bool = False,
    force_all: bool = False,
    sync_run_id: str | None = None,
) -> dict[str, Any]:
    """Recalculate Monday-Sunday IST weekly summaries and cascade WoW deltas under REPEATABLE READ."""
    clean_cur = _normalize_currency(currency) if currency else None

    def _op(db):
        weeks_map: dict[str, set[date]] = {}
        if target_weeks_by_cur:
            for cur, ws in target_weeks_by_cur.items():
                cc = _normalize_currency(cur)
                if cc and ws:
                    weeks_map.setdefault(cc, set()).update(week_bounds_ist(d)[0] for d in ws)
        else:
            q_w = db.query(WeeklySalesSummary)
            if clean_cur:
                q_w = q_w.filter(WeeklySalesSummary.currency == clean_cur)
            if stale_only and not force_all:
                q_w = q_w.filter(
                    or_(WeeklySalesSummary.is_stale.is_(True), WeeklySalesSummary.qualifying_orders.is_(None))
                )
            for wr in q_w.all():
                weeks_map.setdefault(wr.currency, set()).add(wr.week_start_date)

            q_d = db.query(DailySalesSummary.currency, DailySalesSummary.summary_date)
            if clean_cur:
                q_d = q_d.filter(DailySalesSummary.currency == clean_cur)
            if not stale_only or force_all:
                for cc, sd in q_d.all():
                    weeks_map.setdefault(cc, set()).add(week_bounds_ist(sd)[0])

        items: list[dict[str, Any]] = []
        for cc, wstarts in sorted(weeks_map.items()):
            sorted_ws = sorted(wstarts)
            cascade_ws = set(sorted_ws)
            existing_ws = {
                r[0]
                for r in db.query(WeeklySalesSummary.week_start_date)
                .filter(WeeklySalesSummary.currency == cc)
                .all()
            }
            for ws in sorted_ws:
                nxt = ws + timedelta(days=7)
                if nxt in existing_ws:
                    cascade_ws.add(nxt)
            for ws in sorted(cascade_ws):
                mon, sun, iso_yw = week_bounds_ist(ws)
                items.append(
                    _rollup_period_in_tx(
                        db,
                        granularity="weekly",
                        currency=cc,
                        period_start=mon,
                        period_end=sun,
                        period_key=iso_yw,
                        sync_run_id=sync_run_id,
                    )
                )
        touched = set(weeks_map.keys())
        if clean_cur:
            touched.add(clean_cur)
        return {"recalculated_count": len(items), "items": items}, touched

    return _run_agg_with_epoch_snapshot(
        clean_cur=clean_cur,
        lock_key=f"ecom_agg:{clean_cur or 'ALL'}",
        operation_fn=_op,
    )


def recalculate_monthly_summaries(
    *,
    target_months_by_cur: dict[str, set[str]] | None = None,
    currency: str | None = None,
    stale_only: bool = False,
    force_all: bool = False,
    sync_run_id: str | None = None,
) -> dict[str, Any]:
    """Recalculate calendar month summaries and cascade MoM deltas under REPEATABLE READ."""
    clean_cur = _normalize_currency(currency) if currency else None

    def _op(db):
        months_map: dict[str, set[str]] = {}
        if target_months_by_cur:
            for cur, ms in target_months_by_cur.items():
                cc = _normalize_currency(cur)
                if cc and ms:
                    months_map.setdefault(cc, set()).update(ms)
        else:
            q_m = db.query(MonthlySalesSummary)
            if clean_cur:
                q_m = q_m.filter(MonthlySalesSummary.currency == clean_cur)
            if stale_only and not force_all:
                q_m = q_m.filter(
                    or_(MonthlySalesSummary.is_stale.is_(True), MonthlySalesSummary.qualifying_orders.is_(None))
                )
            for mr in q_m.all():
                months_map.setdefault(mr.currency, set()).add(mr.month_key)

            q_d = db.query(DailySalesSummary.currency, DailySalesSummary.summary_date)
            if clean_cur:
                q_d = q_d.filter(DailySalesSummary.currency == clean_cur)
            if not stale_only or force_all:
                for cc, sd in q_d.all():
                    months_map.setdefault(cc, set()).add(month_bounds_ist(sd)[2])

        items: list[dict[str, Any]] = []
        for cc, mkeys in sorted(months_map.items()):
            existing_ms = {
                r[0]
                for r in db.query(MonthlySalesSummary.month_key)
                .filter(MonthlySalesSummary.currency == cc)
                .all()
            }
            cascade_ms = set(mkeys)
            for mk in mkeys:
                y, m = int(mk[:4]), int(mk[5:7])
                ny, nm = (y + 1, 1) if m == 12 else (y, m + 1)
                nxt_k = f"{ny:04d}-{nm:02d}"
                if nxt_k in existing_ms:
                    cascade_ms.add(nxt_k)
            for mk in sorted(cascade_ms):
                y, m = int(mk[:4]), int(mk[5:7])
                ms, me, _ = month_bounds_ist(date(y, m, 1))
                items.append(
                    _rollup_period_in_tx(
                        db,
                        granularity="monthly",
                        currency=cc,
                        period_start=ms,
                        period_end=me,
                        period_key=mk,
                        sync_run_id=sync_run_id,
                    )
                )
        touched = set(months_map.keys())
        if clean_cur:
            touched.add(clean_cur)
        return {"recalculated_count": len(items), "items": items}, touched

    return _run_agg_with_epoch_snapshot(
        clean_cur=clean_cur,
        lock_key=f"ecom_agg:{clean_cur or 'ALL'}",
        operation_fn=_op,
    )


def recalculate_stale_periods(
    *,
    currency: str | None = None,
    start_date: date | None = None,
    end_date: date | None = None,
    granularities: tuple[str, ...] = ("daily", "weekly", "monthly"),
    force_all: bool = False,
    sync_run_id: str | None = None,
) -> dict[str, Any]:
    """Bottom-up epoch-guarded recalculation of stale, un-backfilled, or newly touched daily -> weekly -> monthly periods."""
    clean_cur = _normalize_currency(currency) if currency else None
    gran_set = {g.strip().lower() for g in granularities}
    invalid_g = gran_set - {"daily", "weekly", "monthly"}
    if invalid_g:
        raise EcomAggregationValidationError(f"Unsupported granularities: {sorted(invalid_g)}")

    def _op(db):
        dates_map = _collect_candidate_dates_by_currency(
            db,
            currency=clean_cur,
            start_date=start_date,
            end_date=end_date,
            stale_only=not force_all,
            force_all=force_all,
        )

        daily_items: list[dict[str, Any]] = []
        if "daily" in gran_set or "weekly" in gran_set or "monthly" in gran_set:
            if "daily" in gran_set and dates_map:
                daily_items = _recalc_daily_in_tx(db, dates_by_currency=dates_map, sync_run_id=sync_run_id)
            elif dates_map:
                stale_in_target: dict[str, set[date]] = {}
                for cc, ds in dates_map.items():
                    ex = {
                        r[0]: (bool(r[1]) or r[2] is None)
                        for r in db.query(
                            DailySalesSummary.summary_date,
                            DailySalesSummary.is_stale,
                            DailySalesSummary.qualifying_orders,
                        )
                        .filter(DailySalesSummary.currency == cc, DailySalesSummary.summary_date.in_(sorted(ds)))
                        .all()
                    }
                    need = {d for d in ds if (d not in ex) or ex[d]}
                    if need:
                        stale_in_target[cc] = need
                if stale_in_target:
                    _recalc_daily_in_tx(db, dates_by_currency=stale_in_target, sync_run_id=sync_run_id)

        weekly_items: list[dict[str, Any]] = []
        touched_curs: set[str] = set(dates_map.keys())
        if "weekly" in gran_set:
            weeks_map: dict[str, set[date]] = {}
            for cc, ds in dates_map.items():
                for d in ds:
                    weeks_map.setdefault(cc, set()).add(week_bounds_ist(d)[0])
            if start_date and end_date:
                target_curs = [clean_cur] if clean_cur else sorted(
                    {r[0] for r in db.query(DailySalesSummary.currency).distinct().all() if r[0]}
                )
                ws_set: set[date] = set()
                cur_w = start_date
                while cur_w <= end_date:
                    ws_set.add(week_bounds_ist(cur_w)[0])
                    cur_w += timedelta(days=1)
                for cc in target_curs:
                    ex_ws = {
                        r[0]
                        for r in db.query(WeeklySalesSummary.week_start_date)
                        .filter(WeeklySalesSummary.currency == cc, WeeklySalesSummary.week_start_date.in_(sorted(ws_set)))
                        .all()
                    }
                    for ws in ws_set:
                        if force_all or ws not in ex_ws:
                            weeks_map.setdefault(cc, set()).add(ws)
            q_sw = db.query(WeeklySalesSummary).filter(
                or_(WeeklySalesSummary.is_stale.is_(True), WeeklySalesSummary.qualifying_orders.is_(None))
            )
            if clean_cur:
                q_sw = q_sw.filter(WeeklySalesSummary.currency == clean_cur)
            if force_all and not (start_date and end_date):
                q_sw = db.query(WeeklySalesSummary)
                if clean_cur:
                    q_sw = q_sw.filter(WeeklySalesSummary.currency == clean_cur)
            for wr in q_sw.all():
                if start_date and end_date and (wr.week_end_date < start_date or wr.week_start_date > end_date):
                    continue
                weeks_map.setdefault(wr.currency, set()).add(wr.week_start_date)

            for cc, wstarts in sorted(weeks_map.items()):
                touched_curs.add(cc)
                existing_ws = {
                    r[0]
                    for r in db.query(WeeklySalesSummary.week_start_date)
                    .filter(WeeklySalesSummary.currency == cc)
                    .all()
                }
                cascade_ws = set(wstarts)
                for ws in list(wstarts):
                    nxt = ws + timedelta(days=7)
                    if nxt in existing_ws:
                        cascade_ws.add(nxt)
                for ws in sorted(cascade_ws):
                    mon, sun, iso_yw = week_bounds_ist(ws)
                    weekly_items.append(
                        _rollup_period_in_tx(
                            db,
                            granularity="weekly",
                            currency=cc,
                            period_start=mon,
                            period_end=sun,
                            period_key=iso_yw,
                            sync_run_id=sync_run_id,
                        )
                    )

        monthly_items: list[dict[str, Any]] = []
        if "monthly" in gran_set:
            months_map: dict[str, set[str]] = {}
            for cc, ds in dates_map.items():
                for d in ds:
                    months_map.setdefault(cc, set()).add(month_bounds_ist(d)[2])
            if start_date and end_date:
                target_curs = [clean_cur] if clean_cur else sorted(
                    {r[0] for r in db.query(DailySalesSummary.currency).distinct().all() if r[0]}
                )
                mk_set: set[str] = set()
                cur_m = start_date
                while cur_m <= end_date:
                    mk_set.add(month_bounds_ist(cur_m)[2])
                    cur_m += timedelta(days=1)
                for cc in target_curs:
                    ex_ms = {
                        r[0]
                        for r in db.query(MonthlySalesSummary.month_key)
                        .filter(MonthlySalesSummary.currency == cc, MonthlySalesSummary.month_key.in_(sorted(mk_set)))
                        .all()
                    }
                    for mk in mk_set:
                        if force_all or mk not in ex_ms:
                            months_map.setdefault(cc, set()).add(mk)
            q_sm = db.query(MonthlySalesSummary).filter(
                or_(MonthlySalesSummary.is_stale.is_(True), MonthlySalesSummary.qualifying_orders.is_(None))
            )
            if clean_cur:
                q_sm = q_sm.filter(MonthlySalesSummary.currency == clean_cur)
            if force_all and not (start_date and end_date):
                q_sm = db.query(MonthlySalesSummary)
                if clean_cur:
                    q_sm = q_sm.filter(MonthlySalesSummary.currency == clean_cur)
            for mr in q_sm.all():
                if start_date and end_date and (mr.month_end_date < start_date or mr.month_start_date > end_date):
                    continue
                months_map.setdefault(mr.currency, set()).add(mr.month_key)

            for cc, mkeys in sorted(months_map.items()):
                touched_curs.add(cc)
                existing_ms = {
                    r[0]
                    for r in db.query(MonthlySalesSummary.month_key)
                    .filter(MonthlySalesSummary.currency == cc)
                    .all()
                }
                cascade_ms = set(mkeys)
                for mk in list(mkeys):
                    y, m = int(mk[:4]), int(mk[5:7])
                    ny, nm = (y + 1, 1) if m == 12 else (y, m + 1)
                    nxt_k = f"{ny:04d}-{nm:02d}"
                    if nxt_k in existing_ms:
                        cascade_ms.add(nxt_k)
                for mk in sorted(cascade_ms):
                    y, m = int(mk[:4]), int(mk[5:7])
                    ms, me, _ = month_bounds_ist(date(y, m, 1))
                    monthly_items.append(
                        _rollup_period_in_tx(
                            db,
                            granularity="monthly",
                            currency=cc,
                            period_start=ms,
                            period_end=me,
                            period_key=mk,
                            sync_run_id=sync_run_id,
                        )
                    )

        if clean_cur:
            touched_curs.add(clean_cur)
        return {
            "daily_recalculated": len(daily_items),
            "weekly_recalculated": len(weekly_items),
            "monthly_recalculated": len(monthly_items),
            "daily_items": daily_items,
            "weekly_items": weekly_items,
            "monthly_items": monthly_items,
        }, touched_curs

    return _run_agg_with_epoch_snapshot(
        clean_cur=clean_cur,
        lock_key=f"ecom_agg:{clean_cur or 'ALL'}",
        operation_fn=_op,
    )


def _serialize_summary_row(granularity: str, row) -> dict[str, Any]:
    def _num(v) -> float | None:
        return float(v) if v is not None else None

    backfill_req = row.qualifying_orders is None or row.cancelled_orders is None
    mb = dict(row.metrics_breakdown or {})
    base = {
        "summary_id": row.summary_id,
        "granularity": granularity,
        "currency": row.currency,
        "timezone_name": row.timezone_name,
        "total_orders": int(row.total_orders),
        "qualifying_orders": int(row.qualifying_orders) if row.qualifying_orders is not None else None,
        "cancelled_orders": int(row.cancelled_orders) if row.cancelled_orders is not None else None,
        "backfill_required": backfill_req,
        "unique_customers": int(row.unique_customers),
        "total_units_sold": int(row.total_units_sold),
        "gross_revenue": _num(row.gross_revenue),
        "total_discounts": _num(row.total_discounts),
        "net_revenue": _num(row.net_revenue),
        "tax_amount": _num(row.tax_amount),
        "shipping_amount": _num(row.shipping_amount),
        "refund_amount": _num(row.refund_amount),
        "net_revenue_after_refunds": _num(row.net_revenue_after_refunds),
        "return_count": int(row.return_count),
        "total_cost": _num(row.total_cost),
        "gross_profit": _num(row.gross_profit),
        "net_profit": _num(row.net_profit),
        "avg_order_value": _num(row.avg_order_value),
        "cancellation_rate": float(row.cancellation_rate),
        "top_category": row.top_category,
        "top_channel": row.top_channel,
        "returns_coverage_status": mb.get("returns_coverage_status", "no_returns_feed"),
        "metrics_breakdown": mb,
        "recalculation_version": int(row.recalculation_version),
        "is_stale": bool(row.is_stale),
        "last_sync_run_id": row.last_sync_run_id,
        "source_max_updated_at": _utc_iso(row.source_max_updated_at),
        "computed_at": _utc_iso(row.computed_at),
        "last_recalculated_at": _utc_iso(row.last_recalculated_at),
    }
    if granularity == "daily":
        base["period_key"] = row.summary_date.isoformat()
        base["summary_date"] = row.summary_date.isoformat()
        base["period_start"] = row.summary_date.isoformat()
        base["period_end"] = row.summary_date.isoformat()
    elif granularity == "weekly":
        base["period_key"] = row.iso_year_week
        base["iso_year_week"] = row.iso_year_week
        base["week_start_date"] = row.week_start_date.isoformat()
        base["week_end_date"] = row.week_end_date.isoformat()
        base["period_start"] = row.week_start_date.isoformat()
        base["period_end"] = row.week_end_date.isoformat()
        base["wow_revenue_delta_pct"] = row.wow_revenue_delta_pct
        base["wow_profit_delta_pct"] = row.wow_profit_delta_pct
    else:
        base["period_key"] = row.month_key
        base["month_key"] = row.month_key
        base["month_start_date"] = row.month_start_date.isoformat()
        base["month_end_date"] = row.month_end_date.isoformat()
        base["period_start"] = row.month_start_date.isoformat()
        base["period_end"] = row.month_end_date.isoformat()
        base["mom_revenue_delta_pct"] = row.mom_revenue_delta_pct
        base["mom_profit_delta_pct"] = row.mom_profit_delta_pct
    return base


def query_period_summaries(
    *,
    granularity: str,
    currency: str | None = None,
    start_date: date | None = None,
    end_date: date | None = None,
    include_stale: bool = True,
    limit: int = 120,
) -> dict[str, Any]:
    """Query daily, weekly, or monthly summaries grouped strictly by ISO currency (never mixed)."""
    gran = (granularity or "").strip().lower()
    if gran not in {"daily", "weekly", "monthly"}:
        raise EcomAggregationValidationError(f"Unsupported granularity '{granularity}'.")
    clean_cur = _normalize_currency(currency) if currency else None
    lim = max(1, min(500, int(limit)))

    db = SessionLocal()
    try:
        if gran == "daily":
            model = DailySalesSummary
            date_col = DailySalesSummary.summary_date
            q = db.query(DailySalesSummary)
            if start_date:
                q = q.filter(DailySalesSummary.summary_date >= start_date)
            if end_date:
                q = q.filter(DailySalesSummary.summary_date <= end_date)
        elif gran == "weekly":
            model = WeeklySalesSummary
            date_col = WeeklySalesSummary.week_start_date
            q = db.query(WeeklySalesSummary)
            if start_date:
                q = q.filter(WeeklySalesSummary.week_end_date >= start_date)
            if end_date:
                q = q.filter(WeeklySalesSummary.week_start_date <= end_date)
        else:
            model = MonthlySalesSummary
            date_col = MonthlySalesSummary.month_start_date
            q = db.query(MonthlySalesSummary)
            if start_date:
                q = q.filter(MonthlySalesSummary.month_end_date >= start_date)
            if end_date:
                q = q.filter(MonthlySalesSummary.month_start_date <= end_date)

        if clean_cur:
            q = q.filter(model.currency == clean_cur)
        if not include_stale:
            q = q.filter(model.is_stale.is_(False))

        rows = q.order_by(date_col.desc(), model.currency.asc()).limit(lim).all()
        serialized = [_serialize_summary_row(gran, r) for r in rows]
        by_currency: dict[str, list[dict[str, Any]]] = {}
        for item in serialized:
            by_currency.setdefault(item["currency"], []).append(item)

        stale_count = sum(1 for item in serialized if item["is_stale"])
        backfill_count = sum(1 for item in serialized if item["backfill_required"])
        return {
            "granularity": gran,
            "currencies": sorted(by_currency.keys()),
            "summaries_by_currency": by_currency,
            "items": serialized,
            "count": len(serialized),
            "stale_count": stale_count,
            "backfill_required": backfill_count > 0,
            "backfill_required_count": backfill_count,
        }
    finally:
        db.close()
