from __future__ import annotations

from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import re
from string import Template
import threading
from time import perf_counter
from typing import Any
from uuid import uuid4
from zoneinfo import ZoneInfo

from sqlalchemy import func, text
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import sessionmaker

from app.core.auth import AuthenticatedPrincipal
from app.database import engine
from app.models import (
    DailySalesSummary,
    DataQualityResult,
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
    EcomSyncRun,
    IngestionFileHistory,
    IngestionRowError,
    MonthlySalesSummary,
    ReturnsFeedCoverage,
    SchemaMappingProfile,
    WeeklySalesSummary,
)
from app.services.ecom_mapping_service import (
    CANONICAL_ENTITIES_ORDER,
    CANONICAL_ENTITY_SPECS,
    ENTITY_TIER_RANK,
    EcomMappingValidationError,
    build_column_mapping_plan,
    compute_header_signature_hash,
)
from app.services.ecom_staging_service import (
    MODEL_BY_ENTITY,
    EcomStagingNotFoundError,
    EcomStagingValidationError,
    StagedCsvInput,
    _compute_row_hash,
    _deterministic_composite_key,
    _infer_currency_from_headers,
    _is_empty_val,
    clean_and_normalize_canonical_row,
    collect_staged_csv_inputs,
    iter_csv_chunks_from_path,
)
from app.services.failure_analyzer import sanitize_error_summary
from app.services import ecom_lock_protocol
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

STREAM_CHUNK_SIZE = 2000
_FK_LOOKUP_CHUNK = 500
_VALID_IDENT_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")
_CONCURRENCY_GUARD = threading.Lock()
_IN_PROCESS_LOCKS: dict[str, threading.RLock] = {}
_IST_TZ = ZoneInfo("Asia/Kolkata")
_CURRENCY_CODE_RE = re.compile(r"^[A-Z]{3}$")

_ENTITY_STATIC_DEFAULTS: dict[str, dict[str, Any]] = {
    "categories": {"is_active": True},
    "customers": {"country": "India", "is_active": True},
    "products": {"currency": "INR", "is_active": True},
    "orders": {
        "order_status": "placed",
        "currency": "INR",
    },
    "inventory": {
        "warehouse_code": "DEFAULT",
        "stock_on_hand": 0,
        "reserved_qty": 0,
        "reorder_level": 0,
        "currency": "INR",
    },
    "product_reviews": {"verified_purchase": False, "helpful_votes": 0},
    "order_items": {
        "line_number": 1,
        "currency": "INR",
    },
    "payments": {
        "payment_status": "completed",
        "currency": "INR",
    },
    "shipments": {"shipment_status": "pending", "currency": "INR"},
    "returns": {
        "return_status": "requested",
        "quantity_returned": 1,
        "currency": "INR",
    },
}


class EcomIngestionValidationError(ValueError):
    """Raised when ingestion mode, confirmation, or schema input is invalid."""


class EcomIngestionConflictError(ecom_lock_protocol.EcomCanonicalConflictError):
    """Raised when batch state conflicts, lock contention hits timeout, or confirmation is missing."""


class EcomIngestionServiceUnavailableError(ecom_lock_protocol.EcomCanonicalServiceUnavailableError):
    """Raised when cluster lock capacity falls below minimum safe operational bounds (HTTP 503)."""


# Precompute static PostgreSQL COPY and MERGE SQL templates purely from validated ORM metadata.
# Keeping templates static avoids dynamic SQL string interpolation in execution paths.
_TPL_CREATE_TEMP = Template("CREATE TEMP TABLE IF NOT EXISTS _stg_$tbl (LIKE $tbl) ON COMMIT DROP")
_TPL_TRUNCATE_TEMP = Template("TRUNCATE TABLE _stg_$tbl")
_TPL_COPY_TEMP = Template("COPY _stg_$tbl ($cols) FROM STDIN")
_TPL_APPEND_MERGE = Template(
    "WITH merged AS ("
    " INSERT INTO $tbl ($cols) SELECT $cols FROM _stg_$tbl"
    " ON CONFLICT ($pk) DO NOTHING"
    " RETURNING 1 AS ins"
    ") SELECT COUNT(*) FROM merged"
)
_TPL_UPSERT_MERGE = Template(
    "WITH merged AS ("
    " INSERT INTO $tbl ($cols) SELECT $cols FROM _stg_$tbl"
    " ON CONFLICT ($pk) DO UPDATE SET $updates"
    " WHERE $tbl.row_hash IS DISTINCT FROM EXCLUDED.row_hash"
    " RETURNING (xmax::text = '0') AS inserted_flag"
    ") SELECT "
    " COALESCE(SUM(CASE WHEN inserted_flag THEN 1 ELSE 0 END), 0), "
    " COALESCE(SUM(CASE WHEN NOT inserted_flag THEN 1 ELSE 0 END), 0) "
    "FROM merged"
)


def _build_pg_merge_registry() -> dict[str, dict[str, Any]]:
    registry: dict[str, dict[str, Any]] = {}
    for et, spec in CANONICAL_ENTITY_SPECS.items():
        if not _VALID_IDENT_RE.match(et) or not _VALID_IDENT_RE.match(spec.primary_key):
            raise ValueError(f"Unsafe canonical identifier: {et}")
        model_cls = MODEL_BY_ENTITY[et]
        col_objs = list(model_cls.__table__.columns)
        col_names = [c.name for c in col_objs]
        for cname in col_names:
            if not _VALID_IDENT_RE.match(cname):
                raise ValueError(f"Unsafe column identifier: {cname}")
        cols_csv = ", ".join(col_names)
        updatable = [c for c in col_names if c not in {spec.primary_key, "created_at"}]
        updates_sql = ", ".join(f"{c} = EXCLUDED.{c}" for c in updatable)
        col_types = {
            f.name: f.field_type for f in spec.fields
        }
        registry[et] = {
            "table": et,
            "pk": spec.primary_key,
            "col_names": col_names,
            "col_types": col_types,
            "field_set": set(col_names),
            "create_temp_sql": _TPL_CREATE_TEMP.substitute(tbl=et),
            "truncate_temp_sql": _TPL_TRUNCATE_TEMP.substitute(tbl=et),
            "copy_temp_sql": _TPL_COPY_TEMP.substitute(tbl=et, cols=cols_csv),
            "append_sql": _TPL_APPEND_MERGE.substitute(tbl=et, cols=cols_csv, pk=spec.primary_key),
            "upsert_sql": _TPL_UPSERT_MERGE.substitute(tbl=et, cols=cols_csv, pk=spec.primary_key, updates=updates_sql),
        }
    return registry


_PG_MERGE_META = _build_pg_merge_registry()


@contextmanager
def _acquire_concurrency_lock(db, *, lock_key: str):
    """Unified concurrency lock wrapper delegating to ecom_lock_protocol."""
    with ecom_lock_protocol.canonical_global_lock(db, exclusive=False) as ginfo:
        yield ginfo


def _coerce_db_record_values(
    *,
    entity_type: str,
    normalized: dict[str, Any],
    extra_attrs: dict[str, Any],
    row_hash: str,
    sync_run_id: str,
    file_history_id: str,
    now: datetime,
    for_postgres_copy: bool,
    financial_provenance: dict[str, str] | None = None,
) -> dict[str, Any]:
    meta = _PG_MERGE_META[entity_type]
    col_types = meta["col_types"]
    defaults = _ENTITY_STATIC_DEFAULTS.get(entity_type, {})
    row_dict: dict[str, Any] = {}

    for col in meta["col_names"]:
        if col == "row_hash":
            row_dict[col] = row_hash
            continue
        if col == "extra_attributes":
            row_dict[col] = json.dumps(extra_attrs, sort_keys=True, ensure_ascii=False) if for_postgres_copy else dict(extra_attrs)
            continue
        if col == "financial_provenance":
            row_dict[col] = (
                json.dumps(financial_provenance or {}, sort_keys=True, ensure_ascii=False)
                if for_postgres_copy
                else dict(financial_provenance or {})
            )
            continue
        if col == "last_sync_run_id":
            row_dict[col] = sync_run_id
            continue
        if col == "last_file_history_id":
            row_dict[col] = file_history_id
            continue
        if col in {"created_at", "updated_at"}:
            row_dict[col] = now
            continue
        if col in {"snapshot_at", "reviewed_at", "requested_at"} and normalized.get(col) is None:
            row_dict[col] = now
            continue

        val = normalized.get(col)
        if val is None:
            if col in defaults:
                row_dict[col] = defaults[col]
            else:
                row_dict[col] = None
            continue

        ftype = col_types.get(col, "string")
        if ftype == "date":
            row_dict[col] = val if isinstance(val, date) and not isinstance(val, datetime) else date.fromisoformat(str(val))
        elif ftype == "datetime":
            if isinstance(val, datetime):
                row_dict[col] = val if val.tzinfo else val.replace(tzinfo=timezone.utc)
            else:
                row_dict[col] = datetime.fromisoformat(str(val))
        elif ftype in {"decimal", "decimal_nonneg", "percent_fraction", "rating_1_5"}:
            row_dict[col] = val if isinstance(val, Decimal) else Decimal(str(val))
        elif ftype in {"integer", "integer_pos", "integer_nonneg"}:
            row_dict[col] = int(val)
        elif ftype == "boolean":
            row_dict[col] = bool(val)
        else:
            row_dict[col] = str(val)

    return row_dict


def _merge_chunk_postgres(
    db,
    *,
    entity_type: str,
    chunk_rows: list[dict[str, Any]],
    ingest_mode: str,
) -> tuple[int, int, int]:
    """Load chunk into session temp table via psycopg COPY and execute set-based ON CONFLICT merge."""
    if not chunk_rows:
        return 0, 0, 0
    meta = _PG_MERGE_META[entity_type]
    sa_conn = db.connection()
    sa_conn.execute(text(meta["create_temp_sql"]))
    sa_conn.execute(text(meta["truncate_temp_sql"]))

    raw_driver_conn = sa_conn.connection.driver_connection
    col_names = meta["col_names"]
    with raw_driver_conn.cursor() as raw_cur:
        with raw_cur.copy(meta["copy_temp_sql"]) as copy:
            for item in chunk_rows:
                copy.write_row(tuple(item[c] for c in col_names))

        if ingest_mode == "append":
            ins_cnt = int(raw_cur.execute(meta["append_sql"]).fetchone()[0] or 0)
            upd_cnt = 0
        else:
            row = raw_cur.execute(meta["upsert_sql"]).fetchone()
            ins_cnt = int(row[0] or 0)
            upd_cnt = int(row[1] or 0)

    unchanged = max(0, len(chunk_rows) - ins_cnt - upd_cnt)
    return ins_cnt, upd_cnt, unchanged


def _merge_chunk_sqlite(
    db,
    *,
    entity_type: str,
    chunk_rows: list[dict[str, Any]],
    ingest_mode: str,
) -> tuple[int, int, int]:
    """Execute chunk upsert/append parity on SQLite via SQLAlchemy ON CONFLICT."""
    if not chunk_rows:
        return 0, 0, 0
    spec = CANONICAL_ENTITY_SPECS[entity_type]
    model_cls = MODEL_BY_ENTITY[entity_type]
    pk_name = spec.primary_key
    pk_attr = getattr(model_cls, pk_name)
    hash_attr = getattr(model_cls, "row_hash")

    keys = [str(r[pk_name]) for r in chunk_rows]
    existing_hashes: dict[str, str] = {}
    for i in range(0, len(keys), _FK_LOOKUP_CHUNK):
        slice_keys = keys[i : i + _FK_LOOKUP_CHUNK]
        for k, h in db.query(pk_attr, hash_attr).filter(pk_attr.in_(slice_keys)).all():
            existing_hashes[str(k)] = str(h)

    to_insert_or_update: list[dict[str, Any]] = []
    ins_cnt = 0
    upd_cnt = 0
    unchanged = 0
    for r in chunk_rows:
        k = str(r[pk_name])
        old_h = existing_hashes.get(k)
        if old_h is None:
            ins_cnt += 1
            to_insert_or_update.append(r)
        elif ingest_mode == "upsert" and old_h != r["row_hash"]:
            upd_cnt += 1
            to_insert_or_update.append(r)
        else:
            unchanged += 1

    if to_insert_or_update:
        for i in range(0, len(to_insert_or_update), 100):
            batch_slice = to_insert_or_update[i : i + 100]
            stmt = sqlite_insert(model_cls).values(batch_slice)
            if ingest_mode == "append":
                stmt = stmt.on_conflict_do_nothing(index_elements=[pk_name])
            else:
                update_cols = {
                    c.name: getattr(stmt.excluded, c.name)
                    for c in model_cls.__table__.columns
                    if c.name not in {pk_name, "created_at"}
                }
                stmt = stmt.on_conflict_do_update(
                    index_elements=[pk_name],
                    set_=update_cols,
                    where=(model_cls.row_hash != stmt.excluded.row_hash),
                )
            db.execute(stmt)
        db.flush()

    return ins_cnt, upd_cnt, unchanged


def _merge_entity_chunk(
    db,
    *,
    entity_type: str,
    chunk_rows: list[dict[str, Any]],
    ingest_mode: str,
) -> tuple[int, int, int]:
    if not chunk_rows:
        return 0, 0, 0
    if db.get_bind().dialect.name == "postgresql":
        return _merge_chunk_postgres(db, entity_type=entity_type, chunk_rows=chunk_rows, ingest_mode=ingest_mode)
    return _merge_chunk_sqlite(db, entity_type=entity_type, chunk_rows=chunk_rows, ingest_mode=ingest_mode)


def _derive_hydrated_dimensions_from_orders_chunk(
    *,
    valid_orders: list[dict[str, Any]],
    sync_run_id: str,
    file_history_id: str,
    now: datetime,
    for_postgres_copy: bool,
) -> dict[str, list[dict[str, Any]]]:
    """Derive deduplicated parent/companion dimension rows when hydrate_parent_entities=True."""
    cats: dict[str, dict[str, Any]] = {}
    custs: dict[str, dict[str, Any]] = {}
    prods: dict[str, dict[str, Any]] = {}

    for item in valid_orders:
        raw_row = item["raw_row"]
        norm = item["normalized"]
        cust_id = str(norm["customer_id"])
        if cust_id not in custs:
            cnorm = {
                "customer_id": cust_id,
                "customer_name": (raw_row.get("Customer_Name") or raw_row.get("customer_name") or "").strip() or None,
                "gender": (raw_row.get("Gender") or raw_row.get("gender") or "").strip() or None,
                "region": norm.get("shipping_region"),
                "state": norm.get("shipping_state"),
                "city": norm.get("shipping_city"),
                "country": "India",
            }
            age_raw = raw_row.get("Customer_Age") or raw_row.get("customer_age")
            if age_raw and str(age_raw).strip().isdigit():
                age_int = int(str(age_raw).strip())
                if 0 <= age_int <= 130:
                    cnorm["customer_age"] = age_int
            rhash = _compute_row_hash(cnorm, {})
            custs[cust_id] = _coerce_db_record_values(
                entity_type="customers",
                normalized=cnorm,
                extra_attrs={},
                row_hash=rhash,
                sync_run_id=sync_run_id,
                file_history_id=file_history_id,
                now=now,
                for_postgres_copy=for_postgres_copy,
            )

        cat_raw = (raw_row.get("Category") or raw_row.get("category") or "").strip()
        cat_id = None
        if cat_raw:
            cat_id = _deterministic_composite_key("cat", hashlib.sha256(cat_raw.lower().encode()).hexdigest()[:16], prefix="cat")
            if cat_id not in cats:
                cat_norm = {"category_id": cat_id, "category_name": cat_raw}
                cats[cat_id] = _coerce_db_record_values(
                    entity_type="categories",
                    normalized=cat_norm,
                    extra_attrs={},
                    row_hash=_compute_row_hash(cat_norm, {}),
                    sync_run_id=sync_run_id,
                    file_history_id=file_history_id,
                    now=now,
                    for_postgres_copy=for_postgres_copy,
                )

        prod_raw = (raw_row.get("Product") or raw_row.get("product") or raw_row.get("product_name") or "").strip()
        if prod_raw:
            prod_id = _deterministic_composite_key("prod", hashlib.sha256(prod_raw.lower().encode()).hexdigest()[:16], prefix="prod")
            if prod_id not in prods:
                pnorm: dict[str, Any] = {
                    "product_id": prod_id,
                    "product_name": prod_raw,
                    "category_id": cat_id,
                    "currency": norm.get("currency", "INR"),
                }
                prods[prod_id] = _coerce_db_record_values(
                    entity_type="products",
                    normalized=pnorm,
                    extra_attrs={},
                    row_hash=_compute_row_hash(pnorm, {}),
                    sync_run_id=sync_run_id,
                    file_history_id=file_history_id,
                    now=now,
                    for_postgres_copy=for_postgres_copy,
                )

    return {
        "categories": list(cats.values()),
        "customers": list(custs.values()),
        "products": list(prods.values()),
    }


def _filter_chunk_foreign_keys(
    db,
    *,
    entity_type: str,
    valid_items: list[dict[str, Any]],
    hydrate_parent_entities: bool,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Validate parent foreign keys cleanly against the active DB transaction before merge."""
    spec = CANONICAL_ENTITY_SPECS[entity_type]
    if not spec.foreign_keys or not valid_items:
        return valid_items, []

    in_chunk_pks = {str(it["bkey"]) for it in valid_items} if entity_type == "categories" else set()
    existing_parents: dict[str, set[str]] = {}

    for fk in spec.foreign_keys:
        if entity_type == "orders" and fk.parent_entity == "customers" and hydrate_parent_entities:
            continue
        needed = {
            str(it["normalized"][fk.local_field])
            for it in valid_items
            if it["normalized"].get(fk.local_field) not in (None, "")
        }
        if not needed:
            existing_parents[fk.local_field] = set()
            continue
        found: set[str] = set()
        if entity_type == "categories" and fk.parent_entity == "categories":
            found.update(needed & in_chunk_pks)
            needed = needed - in_chunk_pks
        if needed:
            parent_model = MODEL_BY_ENTITY[fk.parent_entity]
            parent_col = getattr(parent_model, fk.parent_field)
            needed_list = sorted(needed)
            for idx in range(0, len(needed_list), _FK_LOOKUP_CHUNK):
                chunk = needed_list[idx : idx + _FK_LOOKUP_CHUNK]
                found.update(str(r[0]) for r in db.query(parent_col).filter(parent_col.in_(chunk)).all())
        existing_parents[fk.local_field] = found

    passed: list[dict[str, Any]] = []
    fk_errors: list[dict[str, Any]] = []
    for it in valid_items:
        norm = it["normalized"]
        failed = None
        for fk in spec.foreign_keys:
            if entity_type == "orders" and fk.parent_entity == "customers" and hydrate_parent_entities:
                continue
            fk_val = norm.get(fk.local_field)
            if fk_val in (None, ""):
                continue
            if str(fk_val) not in existing_parents.get(fk.local_field, set()):
                failed = (fk, str(fk_val))
                break
        if failed:
            fk_spec, missing_val = failed
            fk_errors.append(
                {
                    "row_number": int(it["row_number"]),
                    "business_key": str(it["bkey"]),
                    "error_stage": "fk_referential",
                    "error_code": f"MISSING_PARENT_{fk_spec.parent_entity.upper()}",
                    "error_message": (
                        f"Foreign key '{fk_spec.local_field}={missing_val}' does not exist in "
                        f"'{fk_spec.parent_entity}'."
                    ),
                    "raw_row": dict(it["raw_row"]),
                }
            )
        else:
            passed.append(it)

    return passed, fk_errors


def _norm_dt_cmp(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, datetime):
        dt = val.replace(tzinfo=timezone.utc) if val.tzinfo is None else val.astimezone(timezone.utc)
        return dt.replace(microsecond=0).isoformat()
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return ""
        try:
            dt = datetime.fromisoformat(s[:-1] + "+00:00" if s.endswith("Z") else s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat()
        except ValueError:
            return s
    return str(val)


def _shipment_fingerprint(src: dict[str, Any] | EcomShipment) -> tuple[str, ...]:
    if isinstance(src, EcomShipment):
        sc_val = f"{Decimal(src.shipping_cost):.2f}" if src.shipping_cost is not None else ""
        return (
            (src.shipment_status or "").strip().lower(),
            (src.carrier or "").strip(),
            (src.warehouse_code or "").strip(),
            (src.currency or "INR").strip().upper(),
            sc_val,
            _norm_dt_cmp(src.shipped_at),
            _norm_dt_cmp(src.estimated_delivery_at),
            _norm_dt_cmp(src.delivered_at),
        )
    sc_raw = src.get("shipping_cost")
    sc_val = f"{Decimal(str(sc_raw)):.2f}" if sc_raw is not None and str(sc_raw).strip() != "" else ""
    return (
        str(src.get("shipment_status") or "pending").strip().lower(),
        str(src.get("carrier") or "").strip(),
        str(src.get("warehouse_code") or "").strip(),
        str(src.get("currency") or "INR").strip().upper(),
        sc_val,
        _norm_dt_cmp(src.get("shipped_at")),
        _norm_dt_cmp(src.get("estimated_delivery_at")),
        _norm_dt_cmp(src.get("delivered_at")),
    )


def _resolve_secondary_unique_conflicts(
    db,
    *,
    entity_type: str,
    valid_items: list[dict[str, Any]],
    identicals_out: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Ensure products.sku & shipments.(order_id, lower(trim(tracking_number))) never collide mid-COPY."""
    if not valid_items:
        return valid_items, []

    if entity_type == "products":
        skus = {str(it["normalized"]["sku"]) for it in valid_items if it["normalized"].get("sku")}
        if not skus:
            return valid_items, []
        existing_sku_owner: dict[str, str] = {}
        sku_list = sorted(skus)
        for i in range(0, len(sku_list), _FK_LOOKUP_CHUNK):
            for pid, sku in db.query(EcomProduct.product_id, EcomProduct.sku).filter(EcomProduct.sku.in_(sku_list[i : i + _FK_LOOKUP_CHUNK])).all():
                if sku:
                    existing_sku_owner[str(sku)] = str(pid)
        seen_sku: dict[str, str] = {}
        ok_items: list[dict[str, Any]] = []
        errs: list[dict[str, Any]] = []
        for it in valid_items:
            sku = it["normalized"].get("sku")
            bkey = str(it["bkey"])
            owner = existing_sku_owner.get(sku) if sku else None
            seen_owner = seen_sku.get(sku) if sku else None
            if (owner and owner != bkey) or (seen_owner and seen_owner != bkey):
                errs.append(
                    {
                        "row_number": int(it["row_number"]),
                        "business_key": bkey,
                        "error_stage": "duplicate",
                        "error_code": "DUPLICATE_PRODUCT_SKU",
                        "error_message": f"SKU '{sku}' already assigned to product '{owner or seen_owner}'.",
                        "raw_row": dict(it["raw_row"]),
                    }
                )
            else:
                if sku:
                    seen_sku[sku] = bkey
                ok_items.append(it)
        return ok_items, errs

    if entity_type == "shipments":
        tracked = [
            (
                str(it["normalized"].get("order_id") or "").strip(),
                str(it["normalized"].get("tracking_number") or "").strip().lower(),
            )
            for it in valid_items
            if str(it["normalized"].get("tracking_number") or "").strip()
        ]
        if not tracked:
            return valid_items, []

        order_ids = sorted({oid for oid, _ in tracked if oid})
        existing_by_pair: dict[tuple[str, str], tuple[str, tuple[str, ...]]] = {}
        for i in range(0, len(order_ids), _FK_LOOKUP_CHUNK):
            rows = (
                db.query(EcomShipment)
                .filter(
                    EcomShipment.order_id.in_(order_ids[i : i + _FK_LOOKUP_CHUNK]),
                    EcomShipment.tracking_number.isnot(None),
                )
                .all()
            )
            for ex in rows:
                ntrk = (ex.tracking_number or "").strip().lower()
                if ntrk:
                    existing_by_pair[(str(ex.order_id), ntrk)] = (str(ex.shipment_id), _shipment_fingerprint(ex))

        seen_in_chunk: dict[tuple[str, str], tuple[str, tuple[str, ...]]] = {}
        ok_items = []
        errs = []
        for it in valid_items:
            norm = it["normalized"]
            raw_trk = norm.get("tracking_number")
            if raw_trk is None or not str(raw_trk).strip():
                ok_items.append(it)
                continue
            oid = str(norm.get("order_id") or "").strip()
            ntrk = str(raw_trk).strip().lower()
            pair = (oid, ntrk)
            bkey = str(it["bkey"])
            cand_fp = _shipment_fingerprint(norm)

            other = seen_in_chunk.get(pair) or existing_by_pair.get(pair)
            if other is not None and other[0] != bkey:
                if other[1] == cand_fp:
                    if identicals_out is not None:
                        identicals_out.append(it)
                    continue
                errs.append(
                    {
                        "row_number": int(it["row_number"]),
                        "business_key": bkey,
                        "error_stage": "duplicate",
                        "error_code": "CONFLICTING_DUPLICATE_TRACKING",
                        "error_message": (
                            f"Tracking number '{ntrk}' on order '{oid}' conflicts with existing shipment '{other[0]}'."
                        ),
                        "raw_row": dict(it["raw_row"]),
                    }
                )
                continue

            seen_in_chunk[pair] = (bkey, cand_fp)
            ok_items.append(it)
        return ok_items, errs

    return valid_items, []


def _to_ist_date(val: Any) -> date | None:
    if val is None:
        return None
    if isinstance(val, datetime):
        dt = val.replace(tzinfo=timezone.utc) if val.tzinfo is None else val
        return dt.astimezone(_IST_TZ).date()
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
        return dt.astimezone(_IST_TZ).date()
    except ValueError:
        return None


def _parse_iso_date_strict(raw: Any, label: str) -> date:
    if isinstance(raw, date) and not isinstance(raw, datetime):
        return raw
    if isinstance(raw, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw.strip()):
        try:
            return date.fromisoformat(raw.strip())
        except ValueError as exc:
            raise EcomIngestionValidationError(f"Invalid calendar date for '{label}': '{raw}'.") from exc
    raise EcomIngestionValidationError(f"'{label}' must be a valid YYYY-MM-DD date.")


def _validate_returns_coverage_map(raw_cov: dict[str, dict[str, Any]] | None) -> dict[str, dict[str, Any]]:
    """Validate explicit returns coverage declarations before any DB mutations."""
    if not raw_cov:
        return {}
    if not isinstance(raw_cov, dict):
        raise EcomIngestionValidationError("declared_returns_coverage must be a dictionary keyed by filename or '*'.")
    cleaned: dict[str, dict[str, Any]] = {}
    for key, cfg in raw_cov.items():
        if not isinstance(cfg, dict):
            raise EcomIngestionValidationError(f"Coverage specification for '{key}' must be a JSON object.")
        s_raw = cfg.get("coverage_start_date")
        e_raw = cfg.get("coverage_end_date")
        if s_raw is None or e_raw is None:
            raise EcomIngestionValidationError(
                f"Incomplete returns coverage declaration for '{key}': both coverage_start_date and coverage_end_date are required."
            )
        start_d = _parse_iso_date_strict(s_raw, f"{key}.coverage_start_date")
        end_d = _parse_iso_date_strict(e_raw, f"{key}.coverage_end_date")
        if end_d < start_d:
            raise EcomIngestionValidationError(
                f"Invalid returns coverage window for '{key}': coverage_end_date ({end_d}) < coverage_start_date ({start_d})."
            )
        att_type = str(cfg.get("attestation_type") or "declared_upload_window").strip().lower()
        if att_type not in {"declared_upload_window", "empty_period_attestation"}:
            raise EcomIngestionValidationError(
                f"Unsupported returns attestation_type '{att_type}'; use 'declared_upload_window' or 'empty_period_attestation'."
            )
        cur_raw = cfg.get("currency")
        clean_cur: str | None = None
        if cur_raw is not None and str(cur_raw).strip():
            clean_cur = str(cur_raw).strip().upper()
            if not _CURRENCY_CODE_RE.match(clean_cur):
                raise EcomIngestionValidationError(f"Invalid ISO currency '{cur_raw}' in coverage for '{key}'.")
        cleaned[str(key)] = {
            "coverage_start_date": start_d,
            "coverage_end_date": end_d,
            "attestation_type": att_type,
            "currency": clean_cur,
            "notes": (str(cfg["notes"]).strip()[:1000] if cfg.get("notes") else None),
        }
    return cleaned


def _add_touched_period(touched_periods: dict[str, set[date]], currency: str | None, d: date | None) -> None:
    if not currency or d is None:
        return
    touched_periods.setdefault(str(currency).upper(), set()).add(d)


def _return_effective_ist_date(status_val: Any, resolved_val: Any, requested_val: Any) -> date | None:
    low_st = str(status_val or "").strip().lower()
    if low_st in {"rejected", "denied", "cancelled", "canceled"}:
        return None
    if resolved_val is not None:
        return _to_ist_date(resolved_val)
    if low_st in {"refunded", "completed"}:
        return _to_ist_date(requested_val)
    return None


def _collect_touched_periods_before_merge(
    db,
    *,
    entity_type: str,
    db_rows: list[dict[str, Any]],
    ingest_mode: str,
    touched_periods: dict[str, set[date]],
    order_date_cache: dict[str, tuple[date, str]],
) -> None:
    """Capture both pre-merge old and post-merge new (date, currency) buckets for changed rows inside active TX."""
    if not db_rows:
        return
    if entity_type == "orders":
        keys = [str(r["order_id"]) for r in db_rows]
        existing: dict[str, tuple[str, date, str]] = {}
        for idx in range(0, len(keys), _FK_LOOKUP_CHUNK):
            slice_k = keys[idx : idx + _FK_LOOKUP_CHUNK]
            for oid, rh, od, cur in (
                db.query(EcomOrder.order_id, EcomOrder.row_hash, EcomOrder.order_date, EcomOrder.currency)
                .filter(EcomOrder.order_id.in_(slice_k))
                .all()
            ):
                existing[str(oid)] = (str(rh), _to_ist_date(od), str(cur))

        for r in db_rows:
            oid = str(r["order_id"])
            new_d = _to_ist_date(r["order_date"])
            new_cur = str(r["currency"])
            if new_d is not None:
                order_date_cache[oid] = (new_d, new_cur)
            old_info = existing.get(oid)
            if old_info is None:
                _add_touched_period(touched_periods, new_cur, new_d)
            elif ingest_mode == "upsert" and old_info[0] != r["row_hash"]:
                _add_touched_period(touched_periods, old_info[2], old_info[1])
                _add_touched_period(touched_periods, new_cur, new_d)

    elif entity_type == "order_items":
        keys = [str(r["order_item_id"]) for r in db_rows]
        existing_hashes: dict[str, str] = {}
        for idx in range(0, len(keys), _FK_LOOKUP_CHUNK):
            slice_k = keys[idx : idx + _FK_LOOKUP_CHUNK]
            for oi_id, rh in (
                db.query(EcomOrderItem.order_item_id, EcomOrderItem.row_hash)
                .filter(EcomOrderItem.order_item_id.in_(slice_k))
                .all()
            ):
                existing_hashes[str(oi_id)] = str(rh)

        needed_order_ids: set[str] = set()
        changed_rows: list[dict[str, Any]] = []
        for r in db_rows:
            old_h = existing_hashes.get(str(r["order_item_id"]))
            if old_h is None or (ingest_mode == "upsert" and old_h != r["row_hash"]):
                changed_rows.append(r)
                oid = str(r["order_id"])
                if oid not in order_date_cache:
                    needed_order_ids.add(oid)

        if needed_order_ids:
            need_list = sorted(needed_order_ids)
            for idx in range(0, len(need_list), _FK_LOOKUP_CHUNK):
                slice_k = need_list[idx : idx + _FK_LOOKUP_CHUNK]
                for oid, od, ocur in (
                    db.query(EcomOrder.order_id, EcomOrder.order_date, EcomOrder.currency)
                    .filter(EcomOrder.order_id.in_(slice_k))
                    .all()
                ):
                    od_clean = _to_ist_date(od)
                    if od_clean is not None:
                        order_date_cache[str(oid)] = (od_clean, str(ocur))

        for r in changed_rows:
            oid = str(r["order_id"])
            cached = order_date_cache.get(oid)
            if cached is not None:
                _add_touched_period(touched_periods, str(r["currency"]), cached[0])
                _add_touched_period(touched_periods, cached[1], cached[0])

    elif entity_type == "returns":
        keys = [str(r["return_id"]) for r in db_rows]
        existing_ret: dict[str, tuple[str, Any, Any, Any, str]] = {}
        for idx in range(0, len(keys), _FK_LOOKUP_CHUNK):
            slice_k = keys[idx : idx + _FK_LOOKUP_CHUNK]
            for rid, rh, rst, rres, rreq, rcur in (
                db.query(
                    EcomReturn.return_id,
                    EcomReturn.row_hash,
                    EcomReturn.return_status,
                    EcomReturn.resolved_at,
                    EcomReturn.requested_at,
                    EcomReturn.currency,
                )
                .filter(EcomReturn.return_id.in_(slice_k))
                .all()
            ):
                existing_ret[str(rid)] = (str(rh), rst, rres, rreq, str(rcur))

        for r in db_rows:
            rid = str(r["return_id"])
            new_cur = str(r["currency"])
            new_eff_d = _return_effective_ist_date(r.get("return_status"), r.get("resolved_at"), r.get("requested_at"))
            old_info = existing_ret.get(rid)
            if old_info is None:
                _add_touched_period(touched_periods, new_cur, new_eff_d)
            elif ingest_mode == "upsert" and old_info[0] != r["row_hash"]:
                old_eff_d = _return_effective_ist_date(old_info[1], old_info[2], old_info[3])
                _add_touched_period(touched_periods, old_info[4], old_eff_d)
                _add_touched_period(touched_periods, new_cur, new_eff_d)


def _mark_affected_periods_stale_in_tx(
    db,
    *,
    dates_by_currency: dict[str, set[date]],
    coverage_ranges: list[tuple[str, date, date]] | None = None,
) -> int:
    """Atomically mark impacted daily/weekly/monthly summary rows stale inside the active DB transaction."""
    marked = 0
    for cur, dset in dates_by_currency.items():
        if not dset:
            continue
        sorted_days = sorted(dset)
        week_starts = sorted({d - timedelta(days=d.weekday()) for d in sorted_days})
        month_keys = sorted({d.strftime("%Y-%m") for d in sorted_days})

        for idx in range(0, len(sorted_days), _FK_LOOKUP_CHUNK):
            marked += int(
                db.query(DailySalesSummary)
                .filter(
                    DailySalesSummary.currency == cur,
                    DailySalesSummary.summary_date.in_(sorted_days[idx : idx + _FK_LOOKUP_CHUNK]),
                )
                .update({"is_stale": True}, synchronize_session=False)
                or 0
            )
        for idx in range(0, len(week_starts), _FK_LOOKUP_CHUNK):
            marked += int(
                db.query(WeeklySalesSummary)
                .filter(
                    WeeklySalesSummary.currency == cur,
                    WeeklySalesSummary.week_start_date.in_(week_starts[idx : idx + _FK_LOOKUP_CHUNK]),
                )
                .update({"is_stale": True}, synchronize_session=False)
                or 0
            )
        for idx in range(0, len(month_keys), _FK_LOOKUP_CHUNK):
            marked += int(
                db.query(MonthlySalesSummary)
                .filter(
                    MonthlySalesSummary.currency == cur,
                    MonthlySalesSummary.month_key.in_(month_keys[idx : idx + _FK_LOOKUP_CHUNK]),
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


def _record_returns_coverage_in_tx(
    db,
    *,
    sync_run_id: str,
    fh_record: IngestionFileHistory,
    inferred_currency: str,
    observed_dates_by_cur: dict[str, set[date]],
    returns_cov_spec: dict[str, Any] | None,
    actor: str,
    uid: int | None,
    now: datetime,
    coverage_ranges_out: list[tuple[str, date, date]],
) -> list[dict[str, Any]]:
    """Persist explicit declared/empty-period returns coverage OR non-authoritative observed bounds."""
    recorded: list[dict[str, Any]] = []
    if returns_cov_spec is not None:
        cov_cur = str(returns_cov_spec.get("currency") or inferred_currency).upper()
        start_d: date = returns_cov_spec["coverage_start_date"]
        end_d: date = returns_cov_spec["coverage_end_date"]
        att_type: str = returns_cov_spec["attestation_type"]
        if att_type == "empty_period_attestation":
            if any(observed_dates_by_cur.values()):
                raise EcomIngestionValidationError(
                    "empty_period_attestation cannot be declared for a returns CSV containing return rows."
                )
            # Check DB for existing settled returns in [start_d, end_d] for cov_cur
            existing_rows = (
                db.query(EcomReturn.return_id, EcomReturn.return_status, EcomReturn.resolved_at, EcomReturn.requested_at)
                .filter(EcomReturn.currency == cov_cur)
                .all()
            )
            for rid, rstat, rres, rreq in existing_rows:
                eff_d = _return_effective_ist_date(rstat, rres, rreq)
                if eff_d is not None and start_d <= eff_d <= end_d:
                    raise EcomIngestionConflictError(
                        f"CONFLICTING_EMPTY_PERIOD_ATTESTATION: Settled return '{rid}' already exists on {eff_d} ({cov_cur}) inside [{start_d}, {end_d}]."
                    )
        else:
            extra_curs = [c for c in observed_dates_by_cur if c != cov_cur and observed_dates_by_cur[c]]
            if extra_curs:
                raise EcomIngestionValidationError(
                    f"Declared returns coverage currency '{cov_cur}' does not match file return currencies {sorted(extra_curs)}."
                )
            for d in observed_dates_by_cur.get(cov_cur, set()):
                if d < start_d or d > end_d:
                    raise EcomIngestionValidationError(
                        f"Return event date {d} ({cov_cur}) falls outside declared coverage window [{start_d}, {end_d}]."
                    )

        cov = ReturnsFeedCoverage(
            coverage_id=f"rfc-{uuid4().hex[:14]}",
            sync_run_id=sync_run_id,
            file_history_id=fh_record.file_history_id,
            currency=cov_cur,
            coverage_start_date=start_d,
            coverage_end_date=end_d,
            attestation_type=att_type,
            is_authoritative=True,
            declared_by_actor=actor,
            declared_by_user_id=uid,
            notes=returns_cov_spec.get("notes"),
            provenance_payload={
                "source_filename": fh_record.source_filename,
                "file_sha256": fh_record.file_sha256,
                "observed_dates": [d.isoformat() for d in sorted(observed_dates_by_cur.get(cov_cur, set()))],
            },
            created_at=now,
        )
        db.add(cov)
        coverage_ranges_out.append((cov_cur, start_d, end_d))
        recorded.append(
            {
                "coverage_id": cov.coverage_id,
                "currency": cov_cur,
                "coverage_start_date": start_d.isoformat(),
                "coverage_end_date": end_d.isoformat(),
                "attestation_type": att_type,
                "is_authoritative": True,
            }
        )
        return recorded

    # Without explicit continuous declaration, record non-authoritative observed event bounds only (Rule 1-3!)
    for cur, dset in sorted(observed_dates_by_cur.items()):
        if not dset:
            continue
        sorted_d = sorted(dset)
        cov = ReturnsFeedCoverage(
            coverage_id=f"rfc-{uuid4().hex[:14]}",
            sync_run_id=sync_run_id,
            file_history_id=fh_record.file_history_id,
            currency=cur,
            coverage_start_date=sorted_d[0],
            coverage_end_date=sorted_d[-1],
            attestation_type="observed_event_bounds_only",
            is_authoritative=False,
            declared_by_actor=actor,
            declared_by_user_id=uid,
            notes="Observed return event bounds only; does not imply continuous zero-return coverage across intermediate dates.",
            provenance_payload={
                "source_filename": fh_record.source_filename,
                "file_sha256": fh_record.file_sha256,
                "observed_dates": [d.isoformat() for d in sorted_d],
                "continuous_coverage_guaranteed": False,
            },
            created_at=now,
        )
        db.add(cov)
        recorded.append(
            {
                "coverage_id": cov.coverage_id,
                "currency": cur,
                "coverage_start_date": sorted_d[0].isoformat(),
                "coverage_end_date": sorted_d[-1].isoformat(),
                "attestation_type": "observed_event_bounds_only",
                "is_authoritative": False,
            }
        )
    return recorded


def _execute_streaming_file_merge_in_tx(
    db,
    *,
    sync_run_id: str,
    fh_record: IngestionFileHistory,
    raw_path: Path,
    mapping_plan: dict[str, Any],
    ingest_mode: str,
    hydrate_parent_entities: bool,
    actor: str = "scheduler",
    uid: int | None = None,
    returns_cov_spec: dict[str, Any] | None = None,
    touched_periods: dict[str, set[date]] | None = None,
    order_date_cache: dict[str, tuple[date, str]] | None = None,
    coverage_ranges_out: list[tuple[str, date, date]] | None = None,
    lock_plan: ecom_lock_protocol.PgLockCapacityPlan | None = None,
    tracking_lock_state: dict[str, Any] | None = None,
    mutated_currencies: set[str] | None = None,
    inject_mid_tx_error_hook=None,
) -> dict[str, Any]:
    """Stream chunks of a CSV from disk, clean, quarantine bad rows, check FKs, and COPY/ON CONFLICT merge."""
    entity_type = mapping_plan["entity_type"]
    column_mapping: dict[str, str] = mapping_plan["column_mapping"]
    unknown_columns: list[str] = mapping_plan["unknown_columns"]
    inferred_currency = _infer_currency_from_headers(column_mapping)
    spec = CANONICAL_ENTITY_SPECS[entity_type]
    field_spec_map = {f.name: f for f in spec.fields}
    reverse_map = {tgt: src for src, tgt in column_mapping.items()}
    for_pg = db.get_bind().dialect.name == "postgresql"
    now = datetime.now(timezone.utc)

    seen_keys: set[str] = set()
    seen_order_item_tuples: set[tuple[str, str, int]] = set()
    line_seq_counter: dict[tuple[str, str], int] = {}

    tot_rows = 0
    tot_ins = 0
    tot_upd = 0
    tot_unch = 0
    missing_cell_count = 0
    total_cell_count = 0
    missing_req_cnt = 0
    type_err_cnt = 0
    dup_cnt = 0
    fk_err_cnt = 0
    quarantine_reason_counts: dict[str, int] = {}

    observed_return_dates_by_cur: dict[str, set[date]] = {}
    local_touched = touched_periods if touched_periods is not None else {}
    local_order_cache = order_date_cache if order_date_cache is not None else {}
    allow_empty_ret = bool(
        entity_type == "returns"
        and returns_cov_spec is not None
        and returns_cov_spec.get("attestation_type") == "empty_period_attestation"
    )

    chunk_index = 0
    for headers, chunk_rows, chunk_malformed in iter_csv_chunks_from_path(
        raw_path,
        filename=fh_record.source_filename,
        chunk_size=STREAM_CHUNK_SIZE,
        allow_empty_data=allow_empty_ret,
    ):
        chunk_index += 1
        total_cell_count += len(chunk_rows) * max(1, len(headers))
        tot_rows += len(chunk_rows) + len(chunk_malformed)

        chunk_errors: list[dict[str, Any]] = list(chunk_malformed)
        type_err_cnt += len(chunk_malformed)
        valid_items: list[dict[str, Any]] = []

        for row_num, raw_row in chunk_rows:
            res = clean_and_normalize_canonical_row(
                entity_type=entity_type,
                spec=spec,
                field_spec_map=field_spec_map,
                headers=headers,
                reverse_map=reverse_map,
                unknown_columns=unknown_columns,
                inferred_currency=inferred_currency,
                raw_row=raw_row,
                row_idx=row_num,
                filename=fh_record.source_filename,
                hydrate_parent_entities=hydrate_parent_entities,
                seen_keys=seen_keys,
                seen_order_item_tuples=seen_order_item_tuples,
                line_seq_counter=line_seq_counter,
            )
            missing_cell_count += res["missing_cells"]
            if not res["ok"]:
                if res["is_missing_req"]:
                    missing_req_cnt += 1
                elif res["is_type_err"]:
                    type_err_cnt += 1
                elif res["is_dup"]:
                    dup_cnt += 1
                chunk_errors.append(res["error"])
                continue
            valid_items.append(
                {
                    "row_number": row_num,
                    "bkey": res["bkey"],
                    "row_hash": res["row_hash"],
                    "normalized": res["normalized"],
                    "extra_attributes": res["extra_attributes"],
                    "financial_provenance": res.get("financial_provenance", {}),
                    "raw_row": raw_row,
                }
            )

        # Self-parent sorting for categories so parent rows precede child rows
        if entity_type == "categories" and valid_items:
            valid_items.sort(key=lambda it: (0 if not it["normalized"].get("parent_category_id") else 1, it["row_number"]))

        fk_passed, fk_errs = _filter_chunk_foreign_keys(
            db,
            entity_type=entity_type,
            valid_items=valid_items,
            hydrate_parent_entities=hydrate_parent_entities,
        )
        fk_err_cnt += len(fk_errs)
        chunk_errors.extend(fk_errs)

        if entity_type == "shipments" and fk_passed and lock_plan is not None:
            trk_pairs = [
                (str(it["normalized"].get("order_id") or ""), str(it["normalized"].get("tracking_number") or ""))
                for it in fk_passed
                if str(it["normalized"].get("tracking_number") or "").strip()
            ]
            if trk_pairs:
                t_state = tracking_lock_state if tracking_lock_state is not None else {"cum_count": 0, "held_slot": None}
                trk_res = ecom_lock_protocol.acquire_shipment_tracking_locks_in_tx(
                    db,
                    pairs=trk_pairs,
                    plan=lock_plan,
                    seed=sync_run_id,
                    cumulative_tracking_count=int(t_state.get("cum_count") or 0),
                    held_slot=t_state.get("held_slot"),
                )
                t_state["cum_count"] = int(t_state.get("cum_count") or 0) + int(trk_res.get("locked_count") or 0)
                if trk_res.get("slot"):
                    t_state["held_slot"] = trk_res["slot"]

        identical_dups: list[dict[str, Any]] = []
        uniq_passed, uniq_errs = _resolve_secondary_unique_conflicts(
            db,
            entity_type=entity_type,
            valid_items=fk_passed,
            identicals_out=identical_dups,
        )
        tot_unch += len(identical_dups)
        dup_cnt += len(uniq_errs)
        chunk_errors.extend(uniq_errs)

        if entity_type == "orders" and hydrate_parent_entities and uniq_passed:
            hydrated = _derive_hydrated_dimensions_from_orders_chunk(
                valid_orders=uniq_passed,
                sync_run_id=sync_run_id,
                file_history_id=fh_record.file_history_id,
                now=now,
                for_postgres_copy=for_pg,
            )
            for parent_et in ("categories", "customers", "products"):
                p_rows = hydrated.get(parent_et) or []
                if p_rows:
                    _merge_entity_chunk(db, entity_type=parent_et, chunk_rows=p_rows, ingest_mode=ingest_mode)

        if inject_mid_tx_error_hook is not None:
            inject_mid_tx_error_hook(entity_type=entity_type, chunk_index=chunk_index)

        if uniq_passed:
            if entity_type == "returns":
                for it in uniq_passed:
                    norm_ret = it["normalized"]
                    ret_cur = str(norm_ret.get("currency") or inferred_currency).upper()
                    ret_dt = _to_ist_date(norm_ret.get("resolved_at")) or _to_ist_date(norm_ret.get("requested_at"))
                    if ret_dt is not None:
                        observed_return_dates_by_cur.setdefault(ret_cur, set()).add(ret_dt)

            db_rows = [
                _coerce_db_record_values(
                    entity_type=entity_type,
                    normalized=it["normalized"],
                    extra_attrs=it["extra_attributes"],
                    row_hash=it["row_hash"],
                    sync_run_id=sync_run_id,
                    file_history_id=fh_record.file_history_id,
                    now=now,
                    for_postgres_copy=for_pg,
                    financial_provenance=it.get("financial_provenance"),
                )
                for it in uniq_passed
            ]
            _collect_touched_periods_before_merge(
                db,
                entity_type=entity_type,
                db_rows=db_rows,
                ingest_mode=ingest_mode,
                touched_periods=local_touched,
                order_date_cache=local_order_cache,
            )
            ins, upd, unch = _merge_entity_chunk(
                db,
                entity_type=entity_type,
                chunk_rows=db_rows,
                ingest_mode=ingest_mode,
            )
            tot_ins += ins
            tot_upd += upd
            tot_unch += unch
            if mutated_currencies is not None and (ins > 0 or upd > 0):
                for row in db_rows:
                    rcur = row.get("currency") or inferred_currency
                    if isinstance(rcur, str) and len(rcur.strip()) == 3:
                        mutated_currencies.add(rcur.strip().upper())

        if chunk_errors:
            err_models = []
            for e in chunk_errors:
                code = str(e["error_code"])
                quarantine_reason_counts[code] = quarantine_reason_counts.get(code, 0) + 1
                err_models.append(
                    IngestionRowError(
                        row_error_id=f"rerr-{uuid4().hex[:14]}",
                        file_history_id=fh_record.file_history_id,
                        sync_run_id=sync_run_id,
                        entity_type=entity_type,
                        row_number=int(e["row_number"]),
                        business_key=e.get("business_key"),
                        error_stage=e["error_stage"],
                        error_code=code,
                        error_message=e["error_message"],
                        raw_row=dict(e.get("raw_row") or {}),
                        resolved=False,
                        created_at=now,
                    )
                )
            db.bulk_save_objects(err_models)

    quarantined_rows = missing_req_cnt + type_err_cnt + dup_cnt + fk_err_cnt
    completeness = round(max(0.0, (1.0 - (missing_cell_count / max(1, total_cell_count))) * 100.0), 2)
    validity = round(max(0.0, (1.0 - ((missing_req_cnt + type_err_cnt) / max(1, tot_rows))) * 100.0), 2)
    uniqueness = round(max(0.0, (1.0 - (dup_cnt / max(1, tot_rows))) * 100.0), 2)
    ri_score = round(max(0.0, (1.0 - (fk_err_cnt / max(1, tot_rows))) * 100.0), 2)
    overall = round(0.25 * completeness + 0.35 * validity + 0.20 * uniqueness + 0.20 * ri_score, 2)

    returns_coverages_recorded: list[dict[str, Any]] = []
    if entity_type == "returns":
        cov_ranges_target = coverage_ranges_out if coverage_ranges_out is not None else []
        returns_coverages_recorded = _record_returns_coverage_in_tx(
            db,
            sync_run_id=sync_run_id,
            fh_record=fh_record,
            inferred_currency=inferred_currency,
            observed_dates_by_cur=observed_return_dates_by_cur,
            returns_cov_spec=returns_cov_spec,
            actor=actor,
            uid=uid,
            now=now,
            coverage_ranges_out=cov_ranges_target,
        )

    fh_record.original_row_count = tot_rows
    fh_record.inserted_rows = tot_ins
    fh_record.updated_rows = tot_upd
    fh_record.unchanged_duplicate_rows = tot_unch
    fh_record.quarantined_rows = quarantined_rows
    fh_record.status = "completed"
    fh_record.completed_at = now
    db.flush()

    db.add(
        DataQualityResult(
            dq_result_id=f"dq-{uuid4().hex[:14]}",
            sync_run_id=sync_run_id,
            file_history_id=fh_record.file_history_id,
            entity_type=entity_type,
            completeness_score=completeness,
            validity_score=validity,
            uniqueness_score=uniqueness,
            referential_integrity_score=ri_score,
            overall_quality_score=overall,
            missing_cell_count=missing_cell_count,
            total_cell_count=total_cell_count,
            duplicate_row_count=dup_cnt,
            fk_violation_count=fk_err_cnt,
            details={
                "ingest_mode": ingest_mode,
                "missing_required_fields_count": missing_req_cnt,
                "type_validation_errors": type_err_cnt,
                "quarantine_reason_counts": quarantine_reason_counts,
                "unknown_columns": unknown_columns,
                "header_signature_hash": mapping_plan.get("header_signature_hash"),
                "returns_coverages": returns_coverages_recorded,
            },
            computed_at=now,
        )
    )

    return {
        "file_history_id": fh_record.file_history_id,
        "entity_type": entity_type,
        "source_filename": fh_record.source_filename,
        "file_sha256": fh_record.file_sha256,
        "status": fh_record.status,
        "original_rows": tot_rows,
        "inserted_rows": tot_ins,
        "updated_rows": tot_upd,
        "unchanged_duplicate_rows": tot_unch,
        "quarantined_rows": quarantined_rows,
        "quarantine_reason_counts": quarantine_reason_counts,
        "unknown_columns": unknown_columns,
        "quality_score": overall,
        "returns_coverages": returns_coverages_recorded,
    }


def _record_failed_run_outside_tx(
    *,
    sync_run_id: str,
    source_type: str,
    ingest_mode: str,
    bundle_sha256: str,
    hydrate_parent_entities: bool,
    actor: str,
    uid: int | None,
    idempotency_key: str | None,
    prepared_files: list[dict[str, Any]],
    error_message: str,
) -> None:
    """Persist failed run metadata cleanly after canonical transaction rollback for inspection and retry."""
    db = SessionLocal()
    try:
        now = datetime.now(timezone.utc)
        sr = db.query(EcomSyncRun).filter(EcomSyncRun.sync_run_id == sync_run_id).first()
        if sr is None:
            sr = EcomSyncRun(
                sync_run_id=sync_run_id,
                source_type=source_type,
                ingest_mode=ingest_mode,
                status="failed",
                triggered_by_user_id=uid,
                triggered_by_actor=actor,
                upload_filename=prepared_files[0]["staged_file"].source_filename if len(prepared_files) == 1 else f"{len(prepared_files)}_files",
                bundle_sha256=bundle_sha256,
                hydrate_parent_entities=hydrate_parent_entities,
                total_files=len(prepared_files),
                processed_files=0,
                error_summary=error_message[:1000],
                summary_payload={"idempotency_key": idempotency_key, "failed": True},
                started_at=now,
                completed_at=now,
                created_at=now,
            )
            db.add(sr)
            db.flush()
            for pf in prepared_files:
                sf: StagedCsvInput = pf["staged_file"]
                plan = pf["mapping_plan"]
                db.add(
                    IngestionFileHistory(
                        file_history_id=pf.get("file_history_id") or f"fh-{uuid4().hex[:14]}",
                        sync_run_id=sync_run_id,
                        entity_type=plan["entity_type"],
                        source_filename=sf.source_filename,
                        file_sha256=sf.file_sha256,
                        file_size_bytes=sf.file_size_bytes,
                        detection_confidence=float(plan["detection_confidence"]),
                        mapping_profile_id=plan.get("matched_profile_id"),
                        column_mapping=plan["column_mapping"],
                        unknown_columns=plan["unknown_columns"],
                        status="failed",
                        raw_artifact_path=pf["raw_artifact_path"],
                        error_summary=error_message[:1000],
                        created_at=now,
                        completed_at=now,
                    )
                )
        else:
            sr.status = "failed"
            sr.error_summary = error_message[:1000]
            sr.completed_at = now
            for fh in db.query(IngestionFileHistory).filter(IngestionFileHistory.sync_run_id == sync_run_id).all():
                if fh.status not in {"completed", "duplicate_skipped"}:
                    fh.status = "failed"
                    fh.error_summary = error_message[:1000]
                    fh.completed_at = now
        db.commit()
    except Exception:
        db.rollback()
    finally:
        db.close()


def _prepare_files_and_save_raw_artifacts(
    db,
    *,
    sync_run_id: str,
    staged_inputs: list[StagedCsvInput],
    file_mapping_overrides: dict[str, dict[str, Any]],
    hydrate_parent_entities: bool,
    storage_backend: LocalFilesystemStorageBackend,
    raw_dir: Path,
    declared_returns_coverage: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    cov_map = declared_returns_coverage or {}
    prepared: list[dict[str, Any]] = []
    for sf in staged_inputs:
        raw_target = raw_dir / sf.source_filename
        storage_backend.save_artifact(raw_target, sf.raw_bytes)
        safe_raw = storage_backend.validate_contained_path(raw_target, must_exist=True)
        # Drop in-memory raw byte buffer immediately after flushing immutable file to disk!
        sf.raw_bytes = b""

        cov_for_file = cov_map.get(sf.source_filename) or cov_map.get("*")
        allow_empty = bool(cov_for_file and cov_for_file.get("attestation_type") == "empty_period_attestation")

        # Stream just header + first batch of rows? Reading only the header line for detection keeps RAM minimal!
        first_chunk_gen = iter_csv_chunks_from_path(
            safe_raw,
            filename=sf.source_filename,
            chunk_size=25,
            allow_empty_data=allow_empty,
        )
        try:
            headers, _, _ = next(first_chunk_gen)
        finally:
            first_chunk_gen.close()

        f_ov = file_mapping_overrides.get(sf.source_filename, {})
        forced_et = f_ov.get("entity_type")
        col_ov = f_ov.get("column_mapping")
        prof_id = f_ov.get("profile_id")
        f_hydrate = bool(f_ov.get("hydrate_parent_entities", hydrate_parent_entities))

        profile_dict = None
        sig_hash = compute_header_signature_hash(headers)
        if prof_id:
            prof = db.query(SchemaMappingProfile).filter(
                SchemaMappingProfile.profile_id == prof_id,
                SchemaMappingProfile.is_active.is_(True),
            ).first()
            if prof is None:
                raise EcomIngestionValidationError(f"Mapping profile '{prof_id}' not found or inactive.")
            profile_dict = {
                "profile_id": prof.profile_id,
                "entity_type": prof.entity_type,
                "column_mappings": dict(prof.column_mappings or {}),
                "hydrate_parent_entities": bool(prof.hydrate_parent_entities),
            }
        else:
            auto_prof = db.query(SchemaMappingProfile).filter(
                SchemaMappingProfile.header_signature_hash == sig_hash,
                SchemaMappingProfile.is_active.is_(True),
            ).order_by(SchemaMappingProfile.updated_at.desc()).first()
            if auto_prof is not None:
                profile_dict = {
                    "profile_id": auto_prof.profile_id,
                    "entity_type": auto_prof.entity_type,
                    "column_mappings": dict(auto_prof.column_mappings or {}),
                    "hydrate_parent_entities": bool(auto_prof.hydrate_parent_entities),
                }
                if "hydrate_parent_entities" not in f_ov:
                    f_hydrate = bool(auto_prof.hydrate_parent_entities or f_hydrate)

        plan = build_column_mapping_plan(
            headers=headers,
            filename=sf.source_filename,
            forced_entity_type=forced_et,
            mapping_overrides=col_ov,
            profile_mapping=profile_dict,
            hydrate_parent_entities=f_hydrate,
        )
        plan["matched_profile_id"] = profile_dict["profile_id"] if profile_dict else None
        plan["hydrate_parent_entities"] = f_hydrate

        prepared.append(
            {
                "file_history_id": f"fh-{uuid4().hex[:14]}",
                "staged_file": sf,
                "raw_artifact_path": str(safe_raw),
                "headers": headers,
                "mapping_plan": plan,
                "hydrate_parent_entities": f_hydrate,
            }
        )

    prepared.sort(
        key=lambda item: (
            ENTITY_TIER_RANK.get(item["mapping_plan"]["entity_type"], 99),
            item["staged_file"].source_filename.lower(),
        )
    )
    return prepared


def ingest_ecom_upload_bundle(
    *,
    uploaded_items: list[tuple[str, bytes]],
    ingest_mode: str = "upsert",
    hydrate_parent_entities: bool = False,
    force_reingest: bool = False,
    idempotency_key: str | None = None,
    file_mapping_overrides: dict[str, dict[str, Any]] | None = None,
    declared_returns_coverage: dict[str, dict[str, Any]] | None = None,
    principal: AuthenticatedPrincipal | None = None,
    inject_mid_tx_error_hook=None,
) -> dict[str, Any]:
    """Execute end-to-end atomic DAG cleaning, quarantine, COPY, and append/upsert across multi-CSV or ZIP uploads."""
    t0 = perf_counter()
    clean_mode = (ingest_mode or "upsert").strip().lower()
    if clean_mode not in {"append", "upsert"}:
        raise EcomIngestionValidationError(
            f"Unsupported commit ingest_mode '{ingest_mode}'. Use 'append' or 'upsert' (or staging for 'validation_only')."
        )

    clean_cov_map = _validate_returns_coverage_map(declared_returns_coverage)
    staged_inputs, bundle_sha256, source_type = collect_staged_csv_inputs(uploaded_items)
    sync_run_id = f"sync-{uuid4().hex[:14]}"
    uid = principal.user_id if (principal and isinstance(principal.user_id, int)) else None
    actor = principal.reviewer_id if principal else "scheduler"
    clean_idem = idempotency_key.strip()[:120] if isinstance(idempotency_key, str) and idempotency_key.strip() else None

    roots = default_storage_roots()
    backend = LocalFilesystemStorageBackend(list(roots.values()))
    raw_dir = roots["raw_upload"] / "ecom_sync" / sync_run_id

    prepared_files: list[dict[str, Any]] = []
    db = SessionLocal()
    try:
        # Step 1: Prepare headers, save immutable raw artifacts cleanly, and sort Topologically (Tier 1 -> Tier 5)
        prepared_files = _prepare_files_and_save_raw_artifacts(
            db,
            sync_run_id=sync_run_id,
            staged_inputs=staged_inputs,
            file_mapping_overrides=dict(file_mapping_overrides or {}),
            hydrate_parent_entities=hydrate_parent_entities,
            storage_backend=backend,
            raw_dir=raw_dir,
            declared_returns_coverage=clean_cov_map,
        )

        # Reject ambiguous/unconfirmed mappings strictly BEFORE mutating canonical business tables!
        unconfirmed = [
            pf["staged_file"].source_filename
            for pf in prepared_files
            if pf["mapping_plan"]["requires_confirmation"] or pf["mapping_plan"]["entity_type"] not in CANONICAL_ENTITY_SPECS
        ]
        if unconfirmed:
            raise EcomIngestionConflictError(
                f"Ambiguous or missing canonical mappings require confirmation before commit: {', '.join(unconfirmed)}."
            )

        with ecom_lock_protocol.acquire_ingestion_locks(
            db,
            bundle_sha256=bundle_sha256,
            sync_run_id=sync_run_id,
        ) as lock_ctx:
            lock_plan = lock_ctx["plan"]
            tracking_lock_state: dict[str, Any] = {"cum_count": 0, "held_slot": None}
            mutated_currencies: set[str] = set()
            # Explicit idempotency_key check inside serialized lock
            if clean_idem:
                existing_fh = (
                    db.query(IngestionFileHistory)
                    .filter(IngestionFileHistory.idempotency_key.like(f"{clean_idem}::%"))
                    .first()
                )
                if existing_fh is not None:
                    prior_sr = db.query(EcomSyncRun).filter(EcomSyncRun.sync_run_id == existing_fh.sync_run_id).first()
                    if prior_sr is not None and prior_sr.status in {"completed", "completed_with_errors"}:
                        return {
                            "sync_run_id": prior_sr.sync_run_id,
                            "source_type": prior_sr.source_type,
                            "ingest_mode": prior_sr.ingest_mode,
                            "status": prior_sr.status,
                            "idempotent_replay": True,
                            "duplicate_skipped": True,
                            "summary": dict(prior_sr.summary_payload or {}),
                            "files": [],
                            "duration_ms": round((perf_counter() - t0) * 1000.0, 2),
                        }

            # Duplicate bundle SHA-256 idempotency check (unless force_reingest=True)
            if not force_reingest:
                prior_bundle = (
                    db.query(EcomSyncRun)
                    .filter(
                        EcomSyncRun.bundle_sha256 == bundle_sha256,
                        EcomSyncRun.ingest_mode.in_(("append", "upsert")),
                        EcomSyncRun.status.in_(("completed", "completed_with_errors")),
                    )
                    .order_by(EcomSyncRun.created_at.desc())
                    .first()
                )
                if prior_bundle is not None:
                    return {
                        "sync_run_id": prior_bundle.sync_run_id,
                        "source_type": prior_bundle.source_type,
                        "ingest_mode": clean_mode,
                        "status": "duplicate_skipped",
                        "idempotent_replay": False,
                        "duplicate_skipped": True,
                        "existing_sync_run_id": prior_bundle.sync_run_id,
                        "summary": {
                            "inserted_rows": 0,
                            "updated_rows": 0,
                            "unchanged_rows": int(prior_bundle.total_rows),
                            "quarantined_rows": 0,
                            "original_rows": int(prior_bundle.total_rows),
                        },
                        "files": [],
                        "duration_ms": round((perf_counter() - t0) * 1000.0, 2),
                    }

            now = datetime.now(timezone.utc)
            sync_run = EcomSyncRun(
                sync_run_id=sync_run_id,
                source_type=source_type,
                ingest_mode=clean_mode,
                status="running",
                triggered_by_user_id=uid,
                triggered_by_actor=actor,
                upload_filename=prepared_files[0]["staged_file"].source_filename if len(prepared_files) == 1 else f"{len(prepared_files)}_files",
                bundle_sha256=bundle_sha256,
                hydrate_parent_entities=bool(hydrate_parent_entities),
                total_files=len(prepared_files),
                processed_files=0,
                started_at=now,
                created_at=now,
            )
            db.add(sync_run)
            db.flush()

            file_summaries: list[dict[str, Any]] = []
            tot_rows = tot_ins = tot_upd = tot_unch = tot_quar = 0
            combined_reasons: dict[str, int] = {}
            touched_periods: dict[str, set[date]] = {}
            order_date_cache: dict[str, tuple[date, str]] = {}
            coverage_ranges_to_stale: list[tuple[str, date, date]] = []

            for idx, pf in enumerate(prepared_files, start=1):
                sf: StagedCsvInput = pf["staged_file"]
                plan = pf["mapping_plan"]
                et = plan["entity_type"]

                # Check per-file duplicate when force_reingest=False (e.g., partial bundle overlap)
                prior_file = None
                if not force_reingest:
                    prior_file = (
                        db.query(IngestionFileHistory)
                        .filter(
                            IngestionFileHistory.file_sha256 == sf.file_sha256,
                            IngestionFileHistory.entity_type == et,
                            IngestionFileHistory.status == "completed",
                        )
                        .first()
                    )

                fh = IngestionFileHistory(
                    file_history_id=pf["file_history_id"],
                    sync_run_id=sync_run_id,
                    entity_type=et,
                    source_filename=sf.source_filename,
                    file_sha256=sf.file_sha256,
                    idempotency_key=f"{clean_idem}::{idx}" if clean_idem else None,
                    file_size_bytes=sf.file_size_bytes,
                    detection_confidence=float(plan["detection_confidence"]),
                    mapping_profile_id=plan.get("matched_profile_id"),
                    column_mapping=plan["column_mapping"],
                    unknown_columns=plan["unknown_columns"],
                    status="running",
                    raw_artifact_path=pf["raw_artifact_path"],
                    created_at=now,
                )
                db.add(fh)
                db.flush()

                if prior_file is not None:
                    fh.status = "duplicate_skipped"
                    fh.original_row_count = prior_file.original_row_count
                    fh.unchanged_duplicate_rows = prior_file.original_row_count
                    fh.completed_at = datetime.now(timezone.utc)
                    db.flush()
                    tot_rows += int(prior_file.original_row_count)
                    tot_unch += int(prior_file.original_row_count)
                    file_summaries.append(
                        {
                            "file_history_id": fh.file_history_id,
                            "entity_type": et,
                            "source_filename": sf.source_filename,
                            "file_sha256": sf.file_sha256,
                            "status": "duplicate_skipped",
                            "duplicate_skipped": True,
                            "existing_file_history_id": prior_file.file_history_id,
                            "original_rows": int(prior_file.original_row_count),
                            "inserted_rows": 0,
                            "updated_rows": 0,
                            "unchanged_duplicate_rows": int(prior_file.original_row_count),
                            "quarantined_rows": 0,
                            "quarantine_reason_counts": {},
                        }
                    )
                    continue

                file_cov_spec = (clean_cov_map.get(sf.source_filename) or clean_cov_map.get("*")) if et == "returns" else None
                fres = _execute_streaming_file_merge_in_tx(
                    db,
                    sync_run_id=sync_run_id,
                    fh_record=fh,
                    raw_path=Path(pf["raw_artifact_path"]),
                    mapping_plan=plan,
                    ingest_mode=clean_mode,
                    hydrate_parent_entities=bool(pf["hydrate_parent_entities"]),
                    actor=actor,
                    uid=uid,
                    returns_cov_spec=file_cov_spec,
                    touched_periods=touched_periods,
                    order_date_cache=order_date_cache,
                    coverage_ranges_out=coverage_ranges_to_stale,
                    lock_plan=lock_plan,
                    tracking_lock_state=tracking_lock_state,
                    mutated_currencies=mutated_currencies,
                    inject_mid_tx_error_hook=inject_mid_tx_error_hook,
                )
                tot_rows += fres["original_rows"]
                tot_ins += fres["inserted_rows"]
                tot_upd += fres["updated_rows"]
                tot_unch += fres["unchanged_duplicate_rows"]
                tot_quar += fres["quarantined_rows"]
                for rcode, rcnt in fres["quarantine_reason_counts"].items():
                    combined_reasons[rcode] = combined_reasons.get(rcode, 0) + rcnt
                file_summaries.append(fres)

            stale_marked = _mark_affected_periods_stale_in_tx(
                db,
                dates_by_currency=touched_periods,
                coverage_ranges=coverage_ranges_to_stale,
            )
            mutated_currencies.update(touched_periods.keys())
            mutated_currencies.update(c for c, _, _ in coverage_ranges_to_stale)
            ecom_lock_protocol.bump_canonical_epochs_in_tx(
                db, currencies=mutated_currencies, sync_run_id=sync_run_id
            )

            sync_run.processed_files = len(file_summaries)
            sync_run.total_rows = tot_rows
            sync_run.inserted_rows = tot_ins
            sync_run.updated_rows = tot_upd
            sync_run.unchanged_rows = tot_unch
            sync_run.quarantined_rows = tot_quar
            sync_run.status = "completed_with_errors" if tot_quar > 0 else "completed"
            sync_run.completed_at = datetime.now(timezone.utc)
            sync_run.summary_payload = {
                "ingest_mode": clean_mode,
                "original_rows": tot_rows,
                "inserted_rows": tot_ins,
                "updated_rows": tot_upd,
                "unchanged_rows": tot_unch,
                "quarantined_rows": tot_quar,
                "quarantine_reason_counts": combined_reasons,
                "idempotency_key": clean_idem,
                "canonical_mutations_executed": True,
                "stale_summaries_marked": stale_marked,
            }
            db.commit()
            db.refresh(sync_run)

            return {
                "sync_run_id": sync_run.sync_run_id,
                "source_type": sync_run.source_type,
                "ingest_mode": sync_run.ingest_mode,
                "status": sync_run.status,
                "idempotent_replay": False,
                "duplicate_skipped": False,
                "bundle_sha256": sync_run.bundle_sha256,
                "summary": dict(sync_run.summary_payload),
                "files": file_summaries,
                "duration_ms": round((perf_counter() - t0) * 1000.0, 2),
            }
    except (
        EcomStagingValidationError,
        EcomMappingValidationError,
        EcomIngestionValidationError,
        ecom_lock_protocol.EcomCanonicalConflictError,
        ecom_lock_protocol.EcomCanonicalServiceUnavailableError,
    ):
        db.rollback()
        raise
    except Exception as exc:
        db.rollback()
        err_msg = sanitize_error_summary(exc)
        _record_failed_run_outside_tx(
            sync_run_id=sync_run_id,
            source_type=source_type,
            ingest_mode=clean_mode,
            bundle_sha256=bundle_sha256,
            hydrate_parent_entities=hydrate_parent_entities,
            actor=actor,
            uid=uid,
            idempotency_key=clean_idem,
            prepared_files=prepared_files,
            error_message=err_msg,
        )
        raise RuntimeError(f"E-commerce ingestion failed and rolled back atomically: {err_msg}") from exc
    finally:
        db.close()


def _reexecute_existing_sync_run_from_raw(
    *,
    sync_run_id: str,
    target_ingest_mode: str,
    allow_statuses: set[str],
    require_validation_only: bool = False,
    principal: AuthenticatedPrincipal | None = None,
    force_reingest: bool = False,
    inject_mid_tx_error_hook=None,
) -> dict[str, Any]:
    """Commit a staged validation_only run OR safely retry a failed/interrupted run from immutable raw artifacts."""
    t0 = perf_counter()
    clean_mode = (target_ingest_mode or "upsert").strip().lower()
    if clean_mode not in {"append", "upsert"}:
        raise EcomIngestionValidationError("Commit/retry mode must be 'append' or 'upsert'.")

    roots = default_storage_roots()
    backend = LocalFilesystemStorageBackend(list(roots.values()))

    db = SessionLocal()
    try:
        with ecom_lock_protocol.acquire_ingestion_locks(
            db,
            bundle_sha256="",
            sync_run_id=sync_run_id,
        ) as lock_ctx:
            re_lock_plan = lock_ctx["plan"]
            re_tracking_lock_state: dict[str, Any] = {"cum_count": 0, "held_slot": None}
            re_mutated_currencies: set[str] = set()
            sr = db.query(EcomSyncRun).filter(EcomSyncRun.sync_run_id == sync_run_id).first()
            if sr is None:
                raise EcomStagingNotFoundError(f"Sync run '{sync_run_id}' not found.")
            if require_validation_only and sr.ingest_mode != "validation_only":
                raise EcomIngestionConflictError(
                    f"Sync run '{sync_run_id}' has ingest_mode='{sr.ingest_mode}' (only staged validation_only runs can be committed via /commit)."
                )
            if sr.status not in allow_statuses:
                raise EcomIngestionConflictError(
                    f"Sync run '{sync_run_id}' is in status '{sr.status}' and cannot run in '{clean_mode}' mode."
                )

            files = (
                db.query(IngestionFileHistory)
                .filter(IngestionFileHistory.sync_run_id == sync_run_id)
                .order_by(IngestionFileHistory.id.asc())
                .all()
            )
            if not files:
                raise EcomIngestionValidationError(f"No file artifacts recorded for sync run '{sync_run_id}'.")

            # Prepare verified headers & plans before mutating canonical tables
            prepared_fh: list[tuple[IngestionFileHistory, Path, dict[str, Any]]] = []
            for fh in files:
                if not fh.raw_artifact_path:
                    raise EcomIngestionValidationError(f"Raw artifact missing for '{fh.file_history_id}'.")
                try:
                    safe_raw = backend.validate_contained_path(Path(fh.raw_artifact_path), must_exist=True)
                except (StorageSecurityError, FileNotFoundError) as exc:
                    raise EcomIngestionValidationError(f"Unreadable raw artifact for '{fh.file_history_id}': {exc}") from exc

                gen = iter_csv_chunks_from_path(safe_raw, filename=fh.source_filename, chunk_size=25)
                try:
                    headers, _, _ = next(gen)
                finally:
                    gen.close()

                plan = build_column_mapping_plan(
                    headers=headers,
                    filename=fh.source_filename,
                    forced_entity_type=None if fh.entity_type == "unknown" else fh.entity_type,
                    mapping_overrides=dict(fh.column_mapping or {}),
                    hydrate_parent_entities=bool(sr.hydrate_parent_entities),
                )
                if plan["requires_confirmation"] or plan["entity_type"] not in CANONICAL_ENTITY_SPECS:
                    raise EcomIngestionConflictError(
                        f"File '{fh.source_filename}' still requires mapping confirmation before commit."
                    )
                prepared_fh.append((fh, safe_raw, plan))

            prepared_fh.sort(
                key=lambda item: (ENTITY_TIER_RANK.get(item[2]["entity_type"], 99), item[0].source_filename.lower())
            )

            # Clear stale row errors & DQ snapshots from prior failed/staged attempt of this run_id
            db.query(IngestionRowError).filter(IngestionRowError.sync_run_id == sync_run_id).delete(synchronize_session=False)
            db.query(DataQualityResult).filter(DataQualityResult.sync_run_id == sync_run_id).delete(synchronize_session=False)
            sr.ingest_mode = clean_mode
            sr.status = "running"
            sr.error_summary = None
            db.flush()

            tot_rows = tot_ins = tot_upd = tot_unch = tot_quar = 0
            combined_reasons: dict[str, int] = {}
            file_summaries: list[dict[str, Any]] = []
            re_touched: dict[str, set[date]] = {}
            re_cache: dict[str, tuple[date, str]] = {}
            re_cov_ranges: list[tuple[str, date, date]] = []

            for fh, safe_raw, plan in prepared_fh:
                fres = _execute_streaming_file_merge_in_tx(
                    db,
                    sync_run_id=sync_run_id,
                    fh_record=fh,
                    raw_path=safe_raw,
                    mapping_plan=plan,
                    ingest_mode=clean_mode,
                    hydrate_parent_entities=bool(sr.hydrate_parent_entities),
                    actor=principal.reviewer_id if principal else "scheduler",
                    uid=principal.user_id if (principal and isinstance(principal.user_id, int)) else None,
                    touched_periods=re_touched,
                    order_date_cache=re_cache,
                    coverage_ranges_out=re_cov_ranges,
                    lock_plan=re_lock_plan,
                    tracking_lock_state=re_tracking_lock_state,
                    mutated_currencies=re_mutated_currencies,
                    inject_mid_tx_error_hook=inject_mid_tx_error_hook,
                )
                tot_rows += fres["original_rows"]
                tot_ins += fres["inserted_rows"]
                tot_upd += fres["updated_rows"]
                tot_unch += fres["unchanged_duplicate_rows"]
                tot_quar += fres["quarantined_rows"]
                for rcode, rcnt in fres["quarantine_reason_counts"].items():
                    combined_reasons[rcode] = combined_reasons.get(rcode, 0) + rcnt
                file_summaries.append(fres)

            re_stale = _mark_affected_periods_stale_in_tx(
                db,
                dates_by_currency=re_touched,
                coverage_ranges=re_cov_ranges,
            )
            re_mutated_currencies.update(re_touched.keys())
            re_mutated_currencies.update(c for c, _, _ in re_cov_ranges)
            ecom_lock_protocol.bump_canonical_epochs_in_tx(
                db, currencies=re_mutated_currencies, sync_run_id=sync_run_id
            )

            sr.processed_files = len(file_summaries)
            sr.total_rows = tot_rows
            sr.inserted_rows = tot_ins
            sr.updated_rows = tot_upd
            sr.unchanged_rows = tot_unch
            sr.quarantined_rows = tot_quar
            sr.status = "completed_with_errors" if tot_quar > 0 else "completed"
            sr.completed_at = datetime.now(timezone.utc)
            sr.summary_payload = {
                "ingest_mode": clean_mode,
                "original_rows": tot_rows,
                "inserted_rows": tot_ins,
                "updated_rows": tot_upd,
                "unchanged_rows": tot_unch,
                "quarantined_rows": tot_quar,
                "quarantine_reason_counts": combined_reasons,
                "canonical_mutations_executed": True,
                "retried_or_committed_by": principal.reviewer_id if principal else "scheduler",
                "stale_summaries_marked": re_stale,
            }
            db.commit()
            return {
                "sync_run_id": sr.sync_run_id,
                "source_type": sr.source_type,
                "ingest_mode": sr.ingest_mode,
                "status": sr.status,
                "summary": dict(sr.summary_payload),
                "files": file_summaries,
                "duration_ms": round((perf_counter() - t0) * 1000.0, 2),
            }
    except (
        EcomStagingNotFoundError,
        EcomIngestionValidationError,
        ecom_lock_protocol.EcomCanonicalConflictError,
        ecom_lock_protocol.EcomCanonicalServiceUnavailableError,
        EcomStagingValidationError,
    ):
        db.rollback()
        raise
    except Exception as exc:
        db.rollback()
        err_msg = sanitize_error_summary(exc)
        _record_failed_run_outside_tx(
            sync_run_id=sync_run_id,
            source_type="multi_csv",
            ingest_mode=clean_mode,
            bundle_sha256="",
            hydrate_parent_entities=False,
            actor=principal.reviewer_id if principal else "scheduler",
            uid=principal.user_id if (principal and isinstance(principal.user_id, int)) else None,
            idempotency_key=None,
            prepared_files=[],
            error_message=err_msg,
        )
        raise RuntimeError(f"Retry/commit failed and rolled back cleanly: {err_msg}") from exc
    finally:
        db.close()


def commit_staged_sync_run(
    *,
    sync_run_id: str,
    ingest_mode: str = "upsert",
    principal: AuthenticatedPrincipal | None = None,
    inject_mid_tx_error_hook=None,
) -> dict[str, Any]:
    """Commit an already-staged and validated sync run in append or upsert mode."""
    return _reexecute_existing_sync_run_from_raw(
        sync_run_id=sync_run_id,
        target_ingest_mode=ingest_mode,
        allow_statuses={"completed", "completed_with_errors", "validated"},
        require_validation_only=True,
        principal=principal,
        inject_mid_tx_error_hook=inject_mid_tx_error_hook,
    )


def retry_ecom_sync_run(
    *,
    sync_run_id: str,
    ingest_mode: str | None = None,
    principal: AuthenticatedPrincipal | None = None,
    inject_mid_tx_error_hook=None,
) -> dict[str, Any]:
    """Safely retry a failed or interrupted sync run using its immutable raw upload artifacts."""
    db = SessionLocal()
    try:
        sr = db.query(EcomSyncRun).filter(EcomSyncRun.sync_run_id == sync_run_id).first()
        if sr is None:
            raise EcomStagingNotFoundError(f"Sync run '{sync_run_id}' not found.")
        mode = ingest_mode or (sr.ingest_mode if sr.ingest_mode in {"append", "upsert"} else "upsert")
    finally:
        db.close()

    return _reexecute_existing_sync_run_from_raw(
        sync_run_id=sync_run_id,
        target_ingest_mode=mode,
        allow_statuses={"failed", "running", "queued"},
        principal=principal,
        force_reingest=True,
        inject_mid_tx_error_hook=inject_mid_tx_error_hook,
    )


def get_canonical_entity_counts() -> dict[str, int]:
    """Return exact persisted row counts across all 10 canonical e-commerce tables."""
    db = SessionLocal()
    try:
        return {
            et: int(db.query(func.count()).select_from(MODEL_BY_ENTITY[et]).scalar() or 0)
            for et in CANONICAL_ENTITIES_ORDER
        }
    finally:
        db.close()
