from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import os
import threading
import time
from typing import Any, Iterable

from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from app.models import EcomCanonicalEpoch


class EcomCanonicalConflictError(RuntimeError):
    """Raised when canonical concurrency limits, lock timeouts, or stale watermarks collide (HTTP 409)."""


class EcomCanonicalServiceUnavailableError(RuntimeError):
    """Raised when PostgreSQL cluster lock capacity is below the minimum safe floor (HTTP 503)."""


_LOCK_NAMESPACE = "datapilot.ecom.canonical"
CANONICAL_GLOBAL_WRITE_TAG = f"{_LOCK_NAMESPACE}:global_write"
SHIPMENT_BULK_ESCALATION_TAG = f"{_LOCK_NAMESPACE}:shipment_bulk_gate"
INGESTION_SLOT_TAGS = tuple(f"{_LOCK_NAMESPACE}:ingest_slot:{i}" for i in range(4))
AGGREGATION_SLOT_TAGS = tuple(f"{_LOCK_NAMESPACE}:agg_slot:{i}" for i in range(2))
SHIPMENT_EXACT_SLOT_TAGS = tuple(f"{_LOCK_NAMESPACE}:shipment_exact_slot:{i}" for i in range(4))

EST_NON_ADVISORY_LOCKS_PER_INGEST_TX = 252
PER_TX_ADVISORY_OVERHEAD = 8
CLUSTER_BASE_HEADROOM = 160
EXACT_WRITER_SLOTS = 4
MIN_OPERATIONAL_EXACT_CAP = 16
MAX_TRACKING_LOCKS_PER_TX = 256
FAIL_CLOSED_MIN_SLOTS = 600
EXACT_MODE_MIN_SLOTS = 1806
DEFAULT_LOCK_TIMEOUT_MS = max(1000, int(os.getenv("ECOM_PG_LOCK_TIMEOUT_MS", "10000")))


def advisory_pair(tag: str) -> tuple[int, int]:
    """Deterministically map a string lock tag to two signed 32-bit PostgreSQL advisory lock keys."""
    digest = hashlib.sha256(tag.encode("utf-8")).digest()
    k1 = int.from_bytes(digest[:4], "big", signed=True)
    k2 = int.from_bytes(digest[4:8], "big", signed=True)
    return k1, k2


def shipment_tracking_lock_tag(order_id: str, tracking_number: str) -> str:
    """Canonical tag for (order_id, lower(trim(tracking_number))) advisory lock."""
    oid = str(order_id or "").strip()
    norm_trk = str(tracking_number or "").strip().lower()
    raw = f"{len(oid)}:{oid}|{len(norm_trk)}:{norm_trk}"
    return f"{_LOCK_NAMESPACE}:ship_trk:{hashlib.sha256(raw.encode('utf-8')).hexdigest()}"


@dataclass(frozen=True)
class PgLockCapacityPlan:
    dialect: str
    nominal_slots: int
    max_locks_per_transaction: int
    max_connections: int
    max_prepared_transactions: int
    safe_target: int
    raw_safe_cap: int
    mode: str  # "fail_closed" | "global_serialized_bulk" | "exact_4_writer" | "sqlite_local"
    effective_exact_cap: int
    max_concurrent_writers: int


def get_pg_lock_capacity_plan(db) -> PgLockCapacityPlan:
    """Evaluate dynamic PostgreSQL shared lock-table planning estimate from pg_settings."""
    dialect_name = db.bind.dialect.name if getattr(db, "bind", None) is not None else "sqlite"
    if dialect_name != "postgresql":
        return PgLockCapacityPlan(
            dialect=dialect_name,
            nominal_slots=0,
            max_locks_per_transaction=0,
            max_connections=0,
            max_prepared_transactions=0,
            safe_target=0,
            raw_safe_cap=MAX_TRACKING_LOCKS_PER_TX,
            mode="sqlite_local",
            effective_exact_cap=MAX_TRACKING_LOCKS_PER_TX,
            max_concurrent_writers=1,
        )

    rows = db.execute(
        text(
            "SELECT name, setting::bigint FROM pg_settings "
            "WHERE name IN ('max_locks_per_transaction', 'max_connections', 'max_prepared_transactions')"
        )
    ).fetchall()
    settings = {str(r[0]): int(r[1]) for r in rows}
    mlpt = settings.get("max_locks_per_transaction", 64)
    mc = settings.get("max_connections", 100)
    mp = settings.get("max_prepared_transactions", 0)
    nominal_slots = max(0, mlpt * (mc + mp))
    safe_target = int((nominal_slots * 70) // 100)
    raw_safe_cap = (safe_target - 1200) // EXACT_WRITER_SLOTS

    if nominal_slots < FAIL_CLOSED_MIN_SLOTS:
        mode = "fail_closed"
        eff_cap = 0
        writers = 0
    elif nominal_slots < EXACT_MODE_MIN_SLOTS or raw_safe_cap < MIN_OPERATIONAL_EXACT_CAP:
        mode = "global_serialized_bulk"
        eff_cap = 0
        writers = 1
    else:
        mode = "exact_4_writer"
        eff_cap = min(MAX_TRACKING_LOCKS_PER_TX, int(raw_safe_cap))
        writers = EXACT_WRITER_SLOTS

    return PgLockCapacityPlan(
        dialect="postgresql",
        nominal_slots=nominal_slots,
        max_locks_per_transaction=mlpt,
        max_connections=mc,
        max_prepared_transactions=mp,
        safe_target=safe_target,
        raw_safe_cap=raw_safe_cap,
        mode=mode,
        effective_exact_cap=eff_cap,
        max_concurrent_writers=writers,
    )


def check_pg_locks_pressure(db, *, plan: PgLockCapacityPlan) -> dict[str, Any]:
    """Best-effort heuristic checking live pg_locks pressure (70% escalate, 85% backpressure 409).

    NOTE: Best-effort preflight check subject to TOCTOU races under concurrent external tenants;
    it complements rather than guarantees cluster-wide lock-table capacity.
    """
    if plan.dialect != "postgresql" or plan.nominal_slots <= 0:
        return {"active_locks": 0, "pressure_ratio": 0.0, "status": "ok"}

    active = int(db.execute(text("SELECT COUNT(*) FROM pg_locks")).scalar() or 0)
    ratio = active / float(plan.nominal_slots)
    if ratio >= 0.85:
        raise EcomCanonicalConflictError(
            f"Cluster lock pressure critical ({active}/{plan.nominal_slots} slots, {ratio:.1%}); retry shortly."
        )
    return {
        "active_locks": active,
        "pressure_ratio": round(ratio, 4),
        "status": "escalate_bulk" if ratio >= 0.70 else "ok",
    }


class _ProcessLocalRWLock:
    """Process-local fair-ish shared/exclusive lock used for SQLite single-process concurrency tests."""

    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._readers = 0
        self._writer = False
        self._waiting_writers = 0
        self._owner_thread: int | None = None
        self._writer_depth = 0
        self._reader_threads: dict[int, int] = {}

    @contextmanager
    def shared(self, timeout: float = 10.0):
        tid = threading.get_ident()
        deadline = time.monotonic() + timeout
        with self._cond:
            if self._owner_thread == tid:
                self._writer_depth += 1
                try:
                    yield
                finally:
                    self._writer_depth -= 1
                return
            if self._reader_threads.get(tid, 0) > 0:
                self._reader_threads[tid] += 1
                try:
                    yield
                finally:
                    self._reader_threads[tid] -= 1
                return
            while self._writer or self._waiting_writers > 0:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise EcomCanonicalConflictError("Timeout acquiring canonical SHARED lock (SQLite local).")
                self._cond.wait(rem)
            self._readers += 1
            self._reader_threads[tid] = 1
        try:
            yield
        finally:
            with self._cond:
                self._reader_threads.pop(tid, None)
                self._readers = max(0, self._readers - 1)
                if self._readers == 0:
                    self._cond.notify_all()

    @contextmanager
    def exclusive(self, timeout: float = 10.0):
        tid = threading.get_ident()
        deadline = time.monotonic() + timeout
        with self._cond:
            if self._owner_thread == tid:
                self._writer_depth += 1
                try:
                    yield
                finally:
                    self._writer_depth -= 1
                return
            self._waiting_writers += 1
            try:
                while self._writer or self._readers > 0:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise EcomCanonicalConflictError("Timeout acquiring canonical EXCLUSIVE lock (SQLite local).")
                    self._cond.wait(rem)
                self._writer = True
                self._owner_thread = tid
                self._writer_depth = 1
            finally:
                self._waiting_writers -= 1
        try:
            yield
        finally:
            with self._cond:
                self._writer_depth -= 1
                if self._writer_depth == 0:
                    self._writer = False
                    self._owner_thread = None
                    self._cond.notify_all()


_SQLITE_GLOBAL_RW_LOCK = _ProcessLocalRWLock()
_SQLITE_NAMED_LOCKS_GUARD = threading.Lock()
_SQLITE_NAMED_LOCKS: dict[str, threading.RLock] = {}


def _get_sqlite_named_lock(name: str) -> threading.RLock:
    with _SQLITE_NAMED_LOCKS_GUARD:
        lk = _SQLITE_NAMED_LOCKS.get(name)
        if lk is None:
            lk = threading.RLock()
            _SQLITE_NAMED_LOCKS[name] = lk
        return lk


def _is_lock_timeout_exc(exc: BaseException) -> bool:
    low = str(exc).lower()
    return any(
        m in low
        for m in (
            "lock timeout",
            "canceling statement due to lock timeout",
            "locknotavailable",
            "55p03",
            "could not obtain lock",
            "deadlock detected",
        )
    )


def _acquire_pg_xact_lock(db, tag: str, *, shared: bool = False) -> None:
    k1, k2 = advisory_pair(tag)
    fn = "pg_advisory_xact_lock_shared" if shared else "pg_advisory_xact_lock"
    try:
        db.execute(text(f"SELECT {fn}(:k1, :k2)"), {"k1": k1, "k2": k2})
    except OperationalError as exc:
        if _is_lock_timeout_exc(exc):
            raise EcomCanonicalConflictError(f"Canonical lock timeout on {tag}.") from exc
        raise


def _try_acquire_pg_slot(db, slot_tags: tuple[str, ...], *, seed: str = "", timeout_seconds: float = 10.0) -> str:
    start_idx = int.from_bytes(hashlib.sha256(seed.encode("utf-8")).digest()[:2], "big") % len(slot_tags)
    ordered = [slot_tags[(start_idx + i) % len(slot_tags)] for i in range(len(slot_tags))]
    deadline = time.monotonic() + timeout_seconds
    while True:
        for tag in ordered:
            k1, k2 = advisory_pair(tag)
            got = bool(db.execute(text("SELECT pg_try_advisory_xact_lock(:k1, :k2)"), {"k1": k1, "k2": k2}).scalar())
            if got:
                return tag
        if time.monotonic() >= deadline:
            raise EcomCanonicalConflictError("All canonical concurrency worker slots are busy; retry shortly.")
        time.sleep(0.05)


@contextmanager
def canonical_global_lock(
    db,
    *,
    exclusive: bool = False,
    lock_timeout_ms: int | None = None,
    enforce_capacity: bool = True,
):
    """Acquire CANONICAL_GLOBAL_WRITE lock (SHARED or EXCLUSIVE) BEFORE any canonical DB write.

    On PostgreSQL with 600 <= nominal_slots < 1806, normal writers automatically escalate to
    EXCLUSIVE global lock ('global_serialized_bulk' mode). Below 600 slots, fails closed (HTTP 503).
    """
    plan = get_pg_lock_capacity_plan(db)
    if enforce_capacity and plan.mode == "fail_closed":
        raise EcomCanonicalServiceUnavailableError(
            f"PostgreSQL cluster nominal lock capacity ({plan.nominal_slots} slots) is below the minimum safe floor ({FAIL_CLOSED_MIN_SLOTS}); refusing canonical write."
        )

    eff_exclusive = bool(exclusive or plan.mode == "global_serialized_bulk")
    if plan.dialect == "postgresql":
        timeout_val = max(500, int(lock_timeout_ms if lock_timeout_ms is not None else DEFAULT_LOCK_TIMEOUT_MS))
        db.execute(text(f"SET LOCAL lock_timeout = '{timeout_val}ms'"))
        if enforce_capacity:
            check_pg_locks_pressure(db, plan=plan)
        _acquire_pg_xact_lock(db, CANONICAL_GLOBAL_WRITE_TAG, shared=(not eff_exclusive))
        yield {
            "plan": plan,
            "global_mode": "exclusive" if eff_exclusive else "shared",
        }
        return

    timeout_sec = max(1.0, (lock_timeout_ms or DEFAULT_LOCK_TIMEOUT_MS) / 1000.0)
    cm = _SQLITE_GLOBAL_RW_LOCK.exclusive(timeout=timeout_sec) if eff_exclusive else _SQLITE_GLOBAL_RW_LOCK.shared(timeout=timeout_sec)
    with cm:
        yield {
            "plan": plan,
            "global_mode": "exclusive" if eff_exclusive else "shared",
        }


@contextmanager
def acquire_ingestion_locks(
    db,
    *,
    bundle_sha256: str,
    sync_run_id: str,
    exclusive_global: bool = False,
    lock_timeout_ms: int | None = None,
):
    """Unified ingestion lock protocol: Global -> Slot (0..3) -> Bundle lock."""
    with canonical_global_lock(db, exclusive=exclusive_global, lock_timeout_ms=lock_timeout_ms, enforce_capacity=True) as ginfo:
        plan: PgLockCapacityPlan = ginfo["plan"]
        if plan.dialect == "postgresql":
            timeout_sec = max(1.0, (lock_timeout_ms or DEFAULT_LOCK_TIMEOUT_MS) / 1000.0)
            slot_tag = (
                INGESTION_SLOT_TAGS[0]
                if ginfo["global_mode"] == "exclusive"
                else _try_acquire_pg_slot(db, INGESTION_SLOT_TAGS, seed=sync_run_id, timeout_seconds=timeout_sec)
            )
            if ginfo["global_mode"] == "exclusive":
                _acquire_pg_xact_lock(db, slot_tag, shared=False)
            if bundle_sha256:
                _acquire_pg_xact_lock(db, f"{_LOCK_NAMESPACE}:bundle:{bundle_sha256}", shared=False)
            yield {**ginfo, "slot": slot_tag}
            return

        bundle_lk = _get_sqlite_named_lock(f"bundle:{bundle_sha256}") if bundle_sha256 else None
        if bundle_lk is not None:
            with bundle_lk:
                yield {**ginfo, "slot": "sqlite_slot_0"}
        else:
            yield {**ginfo, "slot": "sqlite_slot_0"}


def acquire_shipment_tracking_locks_in_tx(
    db,
    *,
    pairs: Iterable[tuple[str, str]],
    plan: PgLockCapacityPlan,
    seed: str = "",
    cumulative_tracking_count: int = 0,
    held_slot: str | None = None,
) -> dict[str, Any]:
    """Acquire two-tier shipment tracking locks cleanly within an active transaction.

    - If pressure >= 70% OR mode == 'global_serialized_bulk' OR unique tracking keys > effective_exact_cap:
      acquires EXCLUSIVE SHIPMENT_BULK_ESCALATION_LOCK_KEY.
    - Otherwise: acquires SHARED SHIPMENT_BULK_ESCALATION_LOCK_KEY, <= 1 SHIPMENT_EXACT_SLOT,
      and deterministic sorted per-tracking locks.
    """
    unique_pairs = sorted({(str(oid).strip(), str(trk).strip().lower()) for oid, trk in pairs if str(oid).strip() and str(trk).strip()})
    if not unique_pairs:
        return {"mode": "none", "locked_count": 0}

    if plan.dialect != "postgresql":
        return {"mode": "sqlite_local", "locked_count": len(unique_pairs)}

    pressure = check_pg_locks_pressure(db, plan=plan)
    projected_total = cumulative_tracking_count + len(unique_pairs)
    use_bulk = (
        plan.mode == "global_serialized_bulk"
        or pressure["status"] == "escalate_bulk"
        or projected_total > plan.effective_exact_cap
    )
    if use_bulk:
        _acquire_pg_xact_lock(db, SHIPMENT_BULK_ESCALATION_TAG, shared=False)
        return {"mode": "bulk_gate", "locked_count": 0, "unique_pairs": len(unique_pairs)}

    _acquire_pg_xact_lock(db, SHIPMENT_BULK_ESCALATION_TAG, shared=True)
    slot_tag = held_slot or _try_acquire_pg_slot(db, SHIPMENT_EXACT_SLOT_TAGS, seed=seed, timeout_seconds=10.0)
    tags = sorted({shipment_tracking_lock_tag(oid, trk) for oid, trk in unique_pairs})
    for tag in tags:
        _acquire_pg_xact_lock(db, tag, shared=False)
    return {"mode": "exact", "locked_count": len(tags), "slot": slot_tag}


def has_canonical_epochs_table(db) -> bool:
    """Return True when ecom_canonical_epochs exists on the active bind (pre-015 upgrade guard)."""
    bind = db.get_bind() if hasattr(db, "get_bind") else getattr(db, "bind", None)
    dialect_name = bind.dialect.name if bind is not None else "sqlite"
    if dialect_name == "postgresql":
        return bool(db.execute(text("SELECT to_regclass('public.ecom_canonical_epochs')")).scalar())
    return bool(
        db.execute(
            text("SELECT name FROM sqlite_master WHERE type='table' AND name='ecom_canonical_epochs'")
        ).scalar()
    )


def ensure_currency_epochs_initialized(db, *, currencies: Iterable[str]) -> list[str]:
    """Atomically ensure ecom_canonical_epochs rows exist for each currency without overwriting higher epochs."""
    clean_curs = sorted({str(c).strip().upper() for c in currencies if isinstance(c, str) and len(c.strip()) == 3})
    if not clean_curs or not has_canonical_epochs_table(db):
        return []
    dialect_name = db.bind.dialect.name if getattr(db, "bind", None) is not None else "sqlite"
    now_utc = datetime.now(timezone.utc)
    if dialect_name == "postgresql":
        for cur in clean_curs:
            db.execute(
                text(
                    "INSERT INTO ecom_canonical_epochs (currency, mutation_epoch, recalculated_epoch, last_mutated_at) "
                    "VALUES (:cur, 1, 0, :now_ts) "
                    "ON CONFLICT (currency) DO NOTHING"
                ),
                {"cur": cur, "now_ts": now_utc},
            )
    else:
        for cur in clean_curs:
            row = db.query(EcomCanonicalEpoch).filter(EcomCanonicalEpoch.currency == cur).first()
            if row is None:
                db.add(
                    EcomCanonicalEpoch(
                        currency=cur,
                        mutation_epoch=1,
                        recalculated_epoch=0,
                        last_mutated_at=now_utc,
                    )
                )
        db.flush()
    return clean_curs


def bump_canonical_epochs_in_tx(
    db,
    *,
    currencies: Iterable[str],
    sync_run_id: str | None = None,
) -> dict[str, int]:
    """Atomically initialize or increment ecom_canonical_epochs.mutation_epoch per currency inside active TX."""
    clean_curs = sorted({str(c).strip().upper() for c in currencies if isinstance(c, str) and len(c.strip()) == 3})
    if not clean_curs or not has_canonical_epochs_table(db):
        return {}
    dialect_name = db.bind.dialect.name if getattr(db, "bind", None) is not None else "sqlite"
    now_utc = datetime.now(timezone.utc)
    out: dict[str, int] = {}
    if dialect_name == "postgresql":
        for cur in clean_curs:
            ep = db.execute(
                text(
                    "INSERT INTO ecom_canonical_epochs "
                    "(currency, mutation_epoch, recalculated_epoch, last_mutated_at, last_sync_run_id) "
                    "VALUES (:cur, 1, 0, :now_ts, :sid) "
                    "ON CONFLICT (currency) DO UPDATE SET "
                    "mutation_epoch = ecom_canonical_epochs.mutation_epoch + 1, "
                    "last_mutated_at = EXCLUDED.last_mutated_at, "
                    "last_sync_run_id = COALESCE(EXCLUDED.last_sync_run_id, ecom_canonical_epochs.last_sync_run_id) "
                    "RETURNING mutation_epoch"
                ),
                {"cur": cur, "now_ts": now_utc, "sid": sync_run_id},
            ).scalar()
            out[cur] = int(ep or 1)
    else:
        for cur in clean_curs:
            row = db.query(EcomCanonicalEpoch).filter(EcomCanonicalEpoch.currency == cur).first()
            if row is None:
                row = EcomCanonicalEpoch(
                    currency=cur,
                    mutation_epoch=1,
                    recalculated_epoch=0,
                    last_mutated_at=now_utc,
                    last_sync_run_id=sync_run_id,
                )
                db.add(row)
                out[cur] = 1
            else:
                row.mutation_epoch = int(row.mutation_epoch or 0) + 1
                row.last_mutated_at = now_utc
                if sync_run_id:
                    row.last_sync_run_id = sync_run_id
                out[cur] = int(row.mutation_epoch)
        db.flush()
    return out


def read_epoch_watermarks(db) -> dict[str, int]:
    """Return sorted {currency: mutation_epoch} snapshot from ecom_canonical_epochs."""
    if not has_canonical_epochs_table(db):
        return {}
    rows = db.query(EcomCanonicalEpoch).order_by(EcomCanonicalEpoch.currency.asc()).all()
    return {str(r.currency): int(r.mutation_epoch) for r in rows}
