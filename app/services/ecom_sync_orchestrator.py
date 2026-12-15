from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
from typing import Any
from uuid import uuid4
from zoneinfo import ZoneInfo

from sqlalchemy import Date, DateTime, Numeric, func, text
from sqlalchemy.orm import sessionmaker

from app.core.auth import AuthenticatedPrincipal
from app.database import engine
from app.models import (
    DailySalesSummary,
    EcomCanonicalEpoch,
    EcomCategory,
    EcomCustomer,
    EcomDatasetSnapshot,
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
    MonthlySalesSummary,
    ScheduledSyncFile,
    User,
    WeeklySalesSummary,
)
from app.services import (
    ecom_aggregation_service,
    ecom_ingestion_service,
    ecom_lock_protocol,
    ecom_mapping_service,
    ecom_reporting_service,
    ecom_staging_service,
)
from app.services.failure_analyzer import sanitize_error_summary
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

IST_TZ = ZoneInfo("Asia/Kolkata")
VALID_SYNC_FILE_STATUSES = {
    "DISCOVERED",
    "PROCESSING",
    "COMMITTED",
    "QUARANTINED",
    "FAILED",
    "ARCHIVED",
    "RETRYABLE",
}

_DAG_FORWARD_MODELS: tuple[tuple[str, Any], ...] = (
    ("categories", EcomCategory),
    ("customers", EcomCustomer),
    ("products", EcomProduct),
    ("orders", EcomOrder),
    ("inventory", EcomInventory),
    ("product_reviews", EcomProductReview),
    ("order_items", EcomOrderItem),
    ("payments", EcomPayment),
    ("shipments", EcomShipment),
    ("returns", EcomReturn),
)


class EcomSyncValidationError(ValueError):
    """Raised on invalid snapshot, sync file, or orchestration parameters."""


class EcomSyncNotFoundError(LookupError):
    """Raised when a snapshot or scheduled sync file cannot be found."""


class EcomSyncForbiddenError(PermissionError):
    """Raised when non-admin caller attempts full-refresh or privileged operation."""


def _require_active_admin_in_tx(db, principal: AuthenticatedPrincipal | None) -> User:
    if principal is None or (principal.role or "").strip().lower() != "admin":
        raise EcomSyncForbiddenError("Admin role is required for full_refresh operations.")
    if isinstance(principal.user_id, int):
        u = db.query(User).filter(User.id == principal.user_id).first()
    else:
        u = (
            db.query(User)
            .filter((User.username == principal.reviewer_id) | (User.email == principal.reviewer_id))
            .first()
        )
    if u is None or not bool(u.is_active) or (u.role or "").strip().lower() != "admin":
        raise EcomSyncForbiddenError("Verified active admin database account required inside lock boundary.")
    return u


def _resolve_sync_roots() -> dict[str, Any]:
    roots = default_storage_roots()
    env_dir = os.getenv("DATAPILOT_DATA_DIR", "").strip()
    data_root = Path(env_dir) if env_dir else roots["processed_data"].parent
    raw_inbox = os.getenv("ECOM_SYNC_INBOX_DIR", "").strip()
    inbox_dir = Path(raw_inbox) if raw_inbox else (data_root / "ecom_sync_inbox")
    archive_dir = data_root / "ecom_sync_archive"
    snapshot_dir = data_root / "ecom_snapshots"
    for d in (inbox_dir, archive_dir, snapshot_dir):
        d.mkdir(parents=True, exist_ok=True)
    allowed_roots = list(roots.values()) + [data_root, inbox_dir, archive_dir, snapshot_dir]
    backend = LocalFilesystemStorageBackend(allowed_roots)
    return {
        "data_root": data_root,
        "inbox_dir": inbox_dir,
        "archive_dir": archive_dir,
        "snapshot_dir": snapshot_dir,
        "backend": backend,
    }


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _serialize_sync_file(row: ScheduledSyncFile) -> dict[str, Any]:
    return {
        "sync_file_id": row.sync_file_id,
        "schedule_id": row.schedule_id,
        "source_path": row.source_path,
        "filename": row.filename,
        "file_sha256": row.file_sha256,
        "file_size_bytes": int(row.file_size_bytes or 0),
        "status": row.status,
        "sync_run_id": row.sync_run_id,
        "job_id": row.job_id,
        "attempt_count": int(row.attempt_count or 0),
        "last_error": row.last_error,
        "archived_path": row.archived_path,
        "discovered_at": row.discovered_at.isoformat() if row.discovered_at else None,
        "processed_at": row.processed_at.isoformat() if row.processed_at else None,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }


def _serialize_snapshot(row: EcomDatasetSnapshot) -> dict[str, Any]:
    return {
        "snapshot_id": row.snapshot_id,
        "sync_run_id": row.sync_run_id,
        "status": row.status,
        "is_active": bool(row.is_active),
        "currency_scope": row.currency_scope,
        "epoch_watermark": dict(row.epoch_watermark or {}),
        "active_entity_counts": dict(row.active_entity_counts or {}),
        "active_entity_counts_note": "Informational diagnostic only; epoch_watermark is the authoritative mutation guard.",
        "validation_summary": dict(row.validation_summary or {}),
        "backup_manifest": dict(row.backup_manifest or {}),
        "created_by_user_id": row.created_by_user_id,
        "activated_by_user_id": row.activated_by_user_id,
        "rolled_back_by_user_id": row.rolled_back_by_user_id,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "activated_at": row.activated_at.isoformat() if row.activated_at else None,
        "rolled_back_at": row.rolled_back_at.isoformat() if row.rolled_back_at else None,
    }


def _is_retryable_sync_error(exc: BaseException) -> bool:
    if isinstance(
        exc,
        (
            ecom_lock_protocol.EcomCanonicalConflictError,
            ecom_lock_protocol.EcomCanonicalServiceUnavailableError,
        ),
    ):
        return True
    low = str(exc).lower()
    return any(
        m in low
        for m in (
            "timeout",
            "timed out",
            "lock conflict",
            "lock not available",
            "40001",
            "could not serialize",
            "connection reset",
            "temporarily unavailable",
        )
    )


def _process_single_sync_file(
    *,
    sync_file_id: str,
    ingest_mode: str = "upsert",
    hydrate_parent_entities: bool = False,
    principal: AuthenticatedPrincipal | None = None,
) -> dict[str, Any]:
    roots = _resolve_sync_roots()
    backend: LocalFilesystemStorageBackend = roots["backend"]
    archive_dir: Path = roots["archive_dir"]

    db = SessionLocal()
    try:
        row = db.query(ScheduledSyncFile).filter(ScheduledSyncFile.sync_file_id == sync_file_id).first()
        if row is None:
            raise EcomSyncNotFoundError(f"Scheduled sync file '{sync_file_id}' not found.")
        if row.status in {"COMMITTED", "ARCHIVED"}:
            return {"skipped": True, "file": _serialize_sync_file(row)}
        src_path = Path(row.source_path)
        fname = row.filename
        row.status = "PROCESSING"
        row.attempt_count = int(row.attempt_count or 0) + 1
        row.updated_at = datetime.now(timezone.utc)
        db.commit()
    finally:
        db.close()

    try:
        safe_src = backend.validate_contained_path(src_path, must_exist=True)
        payload = safe_src.read_bytes()
    except (StorageSecurityError, FileNotFoundError) as exc:
        db_e = SessionLocal()
        try:
            row = db_e.query(ScheduledSyncFile).filter(ScheduledSyncFile.sync_file_id == sync_file_id).first()
            if row is not None:
                row.status = "FAILED"
                row.last_error = sanitize_error_summary(exc) or "Invalid or missing sync inbox file"
                row.updated_at = datetime.now(timezone.utc)
                db_e.commit()
                return {"outcome": "failed", "file": _serialize_sync_file(row)}
        finally:
            db_e.close()
        raise

    now_utc = datetime.now(timezone.utc)
    try:
        ing_res = ecom_ingestion_service.ingest_ecom_upload_bundle(
            uploaded_items=[(fname, payload)],
            ingest_mode=ingest_mode,
            hydrate_parent_entities=hydrate_parent_entities,
            principal=principal,
        )
        run_status = str(ing_res.get("status") or "")
        summary = ing_res.get("summary") or {}
        good_rows = int(summary.get("inserted_rows") or 0) + int(summary.get("updated_rows") or 0) + int(summary.get("unchanged_rows") or 0)
        quar_rows = int(summary.get("quarantined_rows") or 0)

        archived_dest_str: str | None = None
        if run_status in {"completed", "completed_with_errors", "duplicate_skipped"} and (good_rows > 0 or run_status == "duplicate_skipped"):
            dest = archive_dir / f"{sync_file_id}_{Path(fname).name}"
            backend.save_artifact(dest, payload)
            try:
                safe_src.unlink()
            except OSError:
                pass
            archived_dest_str = str(dest)
            final_status = "ARCHIVED"
        elif quar_rows > 0 and good_rows == 0:
            final_status = "QUARANTINED"
        else:
            final_status = "COMMITTED"

        db_ok = SessionLocal()
        try:
            row = db_ok.query(ScheduledSyncFile).filter(ScheduledSyncFile.sync_file_id == sync_file_id).one()
            row.status = final_status
            row.sync_run_id = ing_res.get("sync_run_id") or ing_res.get("existing_sync_run_id")
            row.archived_path = archived_dest_str
            row.last_error = None
            row.processed_at = now_utc
            row.updated_at = now_utc
            db_ok.commit()
            db_ok.refresh(row)
            return {
                "outcome": final_status.lower(),
                "ingestion": ing_res,
                "file": _serialize_sync_file(row),
            }
        finally:
            db_ok.close()
    except Exception as exc:
        retryable = _is_retryable_sync_error(exc)
        db_f = SessionLocal()
        try:
            row = db_f.query(ScheduledSyncFile).filter(ScheduledSyncFile.sync_file_id == sync_file_id).first()
            if row is not None:
                row.status = "RETRYABLE" if retryable else "FAILED"
                row.last_error = sanitize_error_summary(exc) or "Sync ingestion failed"
                row.processed_at = now_utc
                row.updated_at = now_utc
                db_f.commit()
                db_f.refresh(row)
                return {"outcome": row.status.lower(), "retryable": retryable, "file": _serialize_sync_file(row)}
        finally:
            db_f.close()
        raise


def scan_inbox_and_ingest(
    *,
    schedule_id: str | None = None,
    job_id: str | None = None,
    ingest_mode: str = "upsert",
    hydrate_parent_entities: bool = False,
    process_files: bool = True,
    principal: AuthenticatedPrincipal | None = None,
) -> dict[str, Any]:
    """Scan contained sync inbox directory, register unique files by SHA-256, and ingest pending bundles."""
    roots = _resolve_sync_roots()
    inbox_dir: Path = roots["inbox_dir"]
    backend: LocalFilesystemStorageBackend = roots["backend"]

    discovered_ids: list[str] = []
    skipped_duplicates: list[str] = []
    now_utc = datetime.now(timezone.utc)

    candidates = sorted(
        (p for p in inbox_dir.iterdir() if p.is_file() and not p.name.startswith(".") and p.suffix.lower() in {".csv", ".zip"}),
        key=lambda p: p.name.lower(),
    )

    db = SessionLocal()
    try:
        for cand in candidates:
            try:
                safe_p = backend.validate_contained_path(cand, must_exist=True)
            except (StorageSecurityError, FileNotFoundError):
                continue
            raw_bytes = safe_p.read_bytes()
            sha = _sha256_bytes(raw_bytes)
            src_str = str(safe_p)

            existing = (
                db.query(ScheduledSyncFile)
                .filter(ScheduledSyncFile.source_path == src_str, ScheduledSyncFile.file_sha256 == sha)
                .first()
            )
            if existing is not None:
                if existing.status in {"COMMITTED", "ARCHIVED"}:
                    skipped_duplicates.append(existing.sync_file_id)
                elif existing.status in {"DISCOVERED", "RETRYABLE"}:
                    if job_id and not existing.job_id:
                        existing.job_id = job_id
                    discovered_ids.append(existing.sync_file_id)
                continue

            sf = ScheduledSyncFile(
                sync_file_id=f"sfile-{uuid4().hex[:14]}",
                schedule_id=schedule_id,
                source_path=src_str,
                filename=safe_p.name,
                file_sha256=sha,
                file_size_bytes=len(raw_bytes),
                status="DISCOVERED",
                job_id=job_id,
                attempt_count=0,
                discovered_at=now_utc,
                updated_at=now_utc,
            )
            db.add(sf)
            discovered_ids.append(sf.sync_file_id)

        # Also pick up previously registered DISCOVERED/RETRYABLE records cleanly
        pending_extra = (
            db.query(ScheduledSyncFile)
            .filter(ScheduledSyncFile.status.in_(("DISCOVERED", "RETRYABLE")))
            .order_by(ScheduledSyncFile.discovered_at.asc())
            .all()
        )
        seen_ids = set(discovered_ids)
        for p_row in pending_extra:
            if p_row.sync_file_id not in seen_ids:
                discovered_ids.append(p_row.sync_file_id)
                seen_ids.add(p_row.sync_file_id)
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()

    processed_results: list[dict[str, Any]] = []
    if process_files:
        for sf_id in discovered_ids:
            processed_results.append(
                _process_single_sync_file(
                    sync_file_id=sf_id,
                    ingest_mode=ingest_mode,
                    hydrate_parent_entities=hydrate_parent_entities,
                    principal=principal,
                )
            )

    return {
        "inbox_dir": str(inbox_dir),
        "discovered_or_pending_count": len(discovered_ids),
        "skipped_duplicate_count": len(skipped_duplicates),
        "processed": processed_results,
    }


def list_scheduled_sync_files(*, status: str | None = None, limit: int = 100) -> dict[str, Any]:
    lim = max(1, min(500, int(limit)))
    db = SessionLocal()
    try:
        q = db.query(ScheduledSyncFile)
        if status and status.strip():
            norm = status.strip().upper()
            if norm not in VALID_SYNC_FILE_STATUSES:
                raise EcomSyncValidationError(f"Unsupported sync file status: {status!r}")
            q = q.filter(ScheduledSyncFile.status == norm)
        rows = q.order_by(ScheduledSyncFile.discovered_at.desc()).limit(lim).all()
        return {"total": len(rows), "items": [_serialize_sync_file(r) for r in rows]}
    finally:
        db.close()


def retry_scheduled_sync_file(
    sync_file_id: str,
    *,
    ingest_mode: str = "upsert",
    hydrate_parent_entities: bool = False,
    principal: AuthenticatedPrincipal | None = None,
) -> dict[str, Any]:
    db = SessionLocal()
    try:
        row = db.query(ScheduledSyncFile).filter(ScheduledSyncFile.sync_file_id == sync_file_id).first()
        if row is None:
            raise EcomSyncNotFoundError(f"Scheduled sync file '{sync_file_id}' not found.")
        if row.status not in {"FAILED", "RETRYABLE", "QUARANTINED", "DISCOVERED"}:
            raise ecom_lock_protocol.EcomCanonicalConflictError(
                f"Sync file '{sync_file_id}' is in status '{row.status}' and cannot be retried."
            )
    finally:
        db.close()
    return _process_single_sync_file(
        sync_file_id=sync_file_id,
        ingest_mode=ingest_mode,
        hydrate_parent_entities=hydrate_parent_entities,
        principal=principal,
    )


def run_daily_ecom_orchestration(
    *,
    currency: str = "INR",
    period_date: date | None = None,
    run_scan: bool = True,
    ingest_mode: str = "upsert",
    hydrate_parent_entities: bool = False,
    export_formats: tuple[str, ...] = ("json", "csv", "markdown", "xlsx"),
    schedule_id: str | None = None,
    job_id: str | None = None,
    principal: AuthenticatedPrincipal | None = None,
) -> dict[str, Any]:
    """Automated chain: scan inbox & ingest -> recalculate stale IST summaries -> generate reports."""
    clean_cur = ecom_aggregation_service._normalize_currency(currency) or "INR"
    scan_res: dict[str, Any] = {"skipped": True}
    if run_scan:
        scan_res = scan_inbox_and_ingest(
            schedule_id=schedule_id,
            job_id=job_id,
            ingest_mode=ingest_mode,
            hydrate_parent_entities=hydrate_parent_entities,
            process_files=True,
            principal=principal,
        )

    recalc_res = ecom_aggregation_service.recalculate_stale_periods(
        currency=clean_cur,
        granularities=("daily", "weekly", "monthly"),
    )

    target_d = period_date
    if target_d is None:
        db = SessionLocal()
        try:
            latest_row = (
                db.query(DailySalesSummary.summary_date)
                .filter(DailySalesSummary.currency == clean_cur, DailySalesSummary.is_stale.is_(False))
                .order_by(DailySalesSummary.summary_date.desc())
                .first()
            )
            target_d = latest_row[0] if latest_row else datetime.now(IST_TZ).date()
        finally:
            db.close()

    reports_generated: list[dict[str, Any]] = []
    if target_d is not None:
        try:
            rep_d = ecom_reporting_service.generate_periodic_report(
                report_type="daily",
                period_date=target_d,
                currency=clean_cur,
                generation_trigger="scheduled",
                export_formats=export_formats,
                auto_recalculate_if_stale=True,
                principal=principal,
            )
            reports_generated.append({"report_type": "daily", "report_id": rep_d["report_id"], "period_key": rep_d["period_key"]})
        except ecom_reporting_service.EcomReportingNotFoundError:
            pass

    return {
        "status": "completed",
        "currency": clean_cur,
        "timezone_name": "Asia/Kolkata",
        "target_date": target_d.isoformat() if target_d else None,
        "scan": scan_res,
        "recalculation": {
            "daily_recalculated": recalc_res["daily_recalculated"],
            "weekly_recalculated": recalc_res["weekly_recalculated"],
            "monthly_recalculated": recalc_res["monthly_recalculated"],
        },
        "reports_generated": reports_generated,
    }


def _dump_canonical_row(row, model_cls) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for col in model_cls.__table__.columns:
        v = getattr(row, col.name)
        if isinstance(v, datetime):
            out[col.name] = v.isoformat()
        elif isinstance(v, date):
            out[col.name] = v.isoformat()
        elif isinstance(v, Decimal):
            out[col.name] = str(v)
        else:
            out[col.name] = v
    return out


def _restore_canonical_row(raw: dict[str, Any], model_cls) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for col in model_cls.__table__.columns:
        v = raw.get(col.name)
        if v is None:
            out[col.name] = None
            continue
        if isinstance(col.type, DateTime):
            out[col.name] = datetime.fromisoformat(str(v))
        elif isinstance(col.type, Date):
            out[col.name] = date.fromisoformat(str(v))
        elif isinstance(col.type, Numeric):
            out[col.name] = Decimal(str(v))
        else:
            out[col.name] = v
    return out


def prepare_full_refresh_snapshot(
    *,
    uploaded_items: list[tuple[str, bytes]],
    hydrate_parent_entities: bool = False,
    file_mapping_overrides: dict[str, dict[str, Any]] | None = None,
    currency_scope: str | None = None,
    allow_quarantined_rows: bool = False,
    principal: AuthenticatedPrincipal | None = None,
) -> dict[str, Any]:
    """Non-destructive Step 1 of full_refresh: stage + validate all files, record epoch watermark & token."""
    db_chk = SessionLocal()
    try:
        admin_user = _require_active_admin_in_tx(db_chk, principal)
        admin_uid = int(admin_user.id)
    finally:
        db_chk.close()

    if not uploaded_items:
        raise EcomSyncValidationError("At least one canonical file is required to prepare a full_refresh snapshot.")

    staged_res = ecom_staging_service.stage_and_validate_upload_bundle(
        uploaded_items=uploaded_items,
        principal=principal,
        hydrate_parent_entities=hydrate_parent_entities,
        file_mapping_overrides=file_mapping_overrides,
    )
    summary = staged_res.get("preview_summary") or {}
    file_entries = staged_res.get("files") or []
    quarantine_count = max(
        int(summary.get("estimated_quarantine_rows") or 0),
        sum(int((f.get("preview") or {}).get("estimated_quarantine_rows") or 0) for f in file_entries),
    )
    if staged_res.get("requires_mapping_confirmation"):
        raise EcomSyncValidationError(
            "Full-refresh candidate bundle contains ambiguous schema mappings requiring confirmation before prepare."
        )
    if not allow_quarantined_rows and quarantine_count > 0:
        raise EcomSyncValidationError(
            f"Full-refresh validation failed close check: {quarantine_count} quarantined rows detected."
        )

    clean_scope = ecom_aggregation_service._normalize_currency(currency_scope) if currency_scope else None
    raw_token = secrets.token_urlsafe(24)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    snap_id = f"snap-{uuid4().hex[:14]}"
    now_utc = datetime.now(timezone.utc)

    db = SessionLocal()
    try:
        with ecom_lock_protocol.canonical_global_lock(db, exclusive=False, enforce_capacity=True):
            admin_user = _require_active_admin_in_tx(db, principal)
            epoch_wm = ecom_lock_protocol.read_epoch_watermarks(db)
            counts = {
                et_name: int(db.query(func.count()).select_from(mdl).scalar() or 0)
                for et_name, mdl in _DAG_FORWARD_MODELS
            }
            snap = EcomDatasetSnapshot(
                snapshot_id=snap_id,
                sync_run_id=staged_res["sync_run_id"],
                status="validated",
                is_active=False,
                currency_scope=clean_scope,
                epoch_watermark=epoch_wm,
                active_entity_counts=counts,
                validation_summary=summary,
                backup_manifest={},
                confirmation_token_hash=token_hash,
                created_by_user_id=int(admin_user.id),
                created_at=now_utc,
            )
            db.add(snap)
            db.commit()
            db.refresh(snap)
            out = _serialize_snapshot(snap)
            out["confirmation_token"] = raw_token
            out["staged_bundle"] = staged_res
            return out
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def activate_full_refresh_snapshot(
    *,
    snapshot_id: str,
    confirmation_token: str,
    principal: AuthenticatedPrincipal | None = None,
    inject_activation_error_hook=None,
) -> dict[str, Any]:
    """Non-destructive Step 2: exclusively lock canonical DB, verify epoch watermark, back up, replace atomically."""
    if not confirmation_token or not str(confirmation_token).strip():
        raise EcomSyncValidationError("Explicit confirmation_token is required to activate a full_refresh snapshot.")

    roots = _resolve_sync_roots()
    backend: LocalFilesystemStorageBackend = roots["backend"]
    snapshot_dir: Path = roots["snapshot_dir"]

    db = SessionLocal()
    backup_path_written: Path | None = None
    try:
        with ecom_lock_protocol.canonical_global_lock(db, exclusive=True, enforce_capacity=True) as ginfo:
            admin_user = _require_active_admin_in_tx(db, principal)
            snap = db.query(EcomDatasetSnapshot).filter(EcomDatasetSnapshot.snapshot_id == snapshot_id).first()
            if snap is None:
                raise EcomSyncNotFoundError(f"Full-refresh snapshot '{snapshot_id}' not found.")
            if snap.status != "validated":
                raise ecom_lock_protocol.EcomCanonicalConflictError(
                    f"Snapshot '{snapshot_id}' cannot be activated from status '{snap.status}'."
                )
            supplied_hash = hashlib.sha256(confirmation_token.strip().encode("utf-8")).hexdigest()
            if not snap.confirmation_token_hash or not hmac.compare_digest(supplied_hash, snap.confirmation_token_hash):
                raise EcomSyncForbiddenError("Invalid full_refresh confirmation token.")

            # Authoritative epoch watermark check inside EXCLUSIVE canonical write lock!
            curr_epochs = ecom_lock_protocol.read_epoch_watermarks(db)
            if curr_epochs != dict(snap.epoch_watermark or {}):
                raise ecom_lock_protocol.EcomCanonicalConflictError(
                    "Stale full_refresh epoch_watermark: canonical mutations occurred after prepare; re-prepare snapshot."
                )

            sr = db.query(EcomSyncRun).filter(EcomSyncRun.sync_run_id == snap.sync_run_id).first()
            if sr is None:
                raise EcomSyncNotFoundError(f"Staged sync run '{snap.sync_run_id}' not found.")
            files = (
                db.query(IngestionFileHistory)
                .filter(IngestionFileHistory.sync_run_id == sr.sync_run_id)
                .order_by(IngestionFileHistory.id.asc())
                .all()
            )
            prepared_fh: list[tuple[IngestionFileHistory, Path, dict[str, Any]]] = []
            for fh in files:
                safe_raw = backend.validate_contained_path(Path(fh.raw_artifact_path), must_exist=True)
                gen = ecom_staging_service.iter_csv_chunks_from_path(safe_raw, filename=fh.source_filename, chunk_size=25)
                try:
                    headers, _, _ = next(gen)
                finally:
                    gen.close()
                plan = ecom_mapping_service.build_column_mapping_plan(
                    headers=headers,
                    filename=fh.source_filename,
                    forced_entity_type=None if fh.entity_type == "unknown" else fh.entity_type,
                    mapping_overrides=dict(fh.column_mapping or {}),
                    hydrate_parent_entities=bool(sr.hydrate_parent_entities),
                )
                prepared_fh.append((fh, safe_raw, plan))
            prepared_fh.sort(
                key=lambda item: (
                    ecom_mapping_service.ENTITY_TIER_RANK.get(item[2]["entity_type"], 99),
                    item[0].source_filename.lower(),
                )
            )

            # Capture full reversible backup BEFORE clearing canonical tables
            backup_entities: dict[str, list[dict[str, Any]]] = {}
            backup_curs: set[str] = set()
            for et_name, model_cls in _DAG_FORWARD_MODELS:
                rows = db.query(model_cls).all()
                backup_entities[et_name] = [_dump_canonical_row(r, model_cls) for r in rows]
                for r in rows:
                    cval = getattr(r, "currency", None)
                    if isinstance(cval, str) and len(cval.strip()) == 3:
                        backup_curs.add(cval.strip().upper())

            backup_bytes = json.dumps({"snapshot_id": snapshot_id, "entities": backup_entities}, sort_keys=True).encode("utf-8")
            backup_path = snapshot_dir / f"{snapshot_id}_pre_backup.json"
            bmeta = backend.save_artifact(backup_path, backup_bytes)
            backup_path_written = backup_path
            snap.backup_manifest = {
                "relative_path": backup_path.name,
                "sha256": _sha256_bytes(backup_bytes),
                "size_bytes": bmeta["file_size_bytes"],
                "row_counts": {k: len(v) for k, v in backup_entities.items()},
            }

            # Atomic delete in reverse FK DAG order, then load new snapshot in forward DAG order
            for _, model_cls in reversed(_DAG_FORWARD_MODELS):
                db.query(model_cls).delete(synchronize_session=False)
            db.flush()

            touched_periods: dict[str, set[date]] = {}
            order_date_cache: dict[str, tuple[date, str]] = {}
            coverage_ranges: list[tuple[str, date, date]] = []
            mutated_curs: set[str] = set(backup_curs) | set(curr_epochs.keys())
            trk_state: dict[str, Any] = {"cum_count": 0, "held_slot": None}
            tot_ins = tot_upd = tot_unch = tot_quar = 0

            for fh, safe_raw, plan in prepared_fh:
                fres = ecom_ingestion_service._execute_streaming_file_merge_in_tx(
                    db,
                    sync_run_id=sr.sync_run_id,
                    fh_record=fh,
                    raw_path=safe_raw,
                    mapping_plan=plan,
                    ingest_mode="upsert",
                    hydrate_parent_entities=bool(sr.hydrate_parent_entities),
                    actor=admin_user.username,
                    uid=int(admin_user.id),
                    touched_periods=touched_periods,
                    order_date_cache=order_date_cache,
                    coverage_ranges_out=coverage_ranges,
                    lock_plan=ginfo["plan"],
                    tracking_lock_state=trk_state,
                    mutated_currencies=mutated_curs,
                )
                tot_ins += fres["inserted_rows"]
                tot_upd += fres["updated_rows"]
                tot_unch += fres["unchanged_duplicate_rows"]
                tot_quar += fres["quarantined_rows"]

            if inject_activation_error_hook is not None:
                inject_activation_error_hook()

            now_utc = datetime.now(timezone.utc)
            db.query(EcomDatasetSnapshot).filter(
                EcomDatasetSnapshot.is_active.is_(True),
                EcomDatasetSnapshot.snapshot_id != snapshot_id,
            ).update({"status": "superseded", "is_active": False}, synchronize_session=False)
            db.flush()

            snap.status = "active"
            snap.is_active = True
            snap.activated_by_user_id = int(admin_user.id)
            snap.activated_at = now_utc
            sr.ingest_mode = "full_refresh"
            sr.status = "completed_with_errors" if tot_quar > 0 else "completed"
            sr.inserted_rows = tot_ins
            sr.updated_rows = tot_upd
            sr.unchanged_rows = tot_unch
            sr.quarantined_rows = tot_quar
            sr.completed_at = now_utc

            # Mark all summary tables stale & increment canonical epochs cleanly
            db.query(DailySalesSummary).update({"is_stale": True}, synchronize_session=False)
            db.query(WeeklySalesSummary).update({"is_stale": True}, synchronize_session=False)
            db.query(MonthlySalesSummary).update({"is_stale": True}, synchronize_session=False)
            ecom_lock_protocol.bump_canonical_epochs_in_tx(
                db, currencies=mutated_curs or {"INR"}, sync_run_id=sr.sync_run_id
            )
            db.commit()
            db.refresh(snap)
            return _serialize_snapshot(snap)
    except Exception:
        db.rollback()
        if backup_path_written is not None:
            try:
                backend.delete_artifact(backup_path_written)
            except Exception:
                pass
        raise
    finally:
        db.close()


def rollback_full_refresh_snapshot(
    *,
    snapshot_id: str,
    principal: AuthenticatedPrincipal | None = None,
) -> dict[str, Any]:
    """Restore canonical dataset atomically from verified backup_manifest under EXCLUSIVE canonical lock."""
    roots = _resolve_sync_roots()
    backend: LocalFilesystemStorageBackend = roots["backend"]
    snapshot_dir: Path = roots["snapshot_dir"]

    db = SessionLocal()
    try:
        with ecom_lock_protocol.canonical_global_lock(db, exclusive=True, enforce_capacity=True):
            admin_user = _require_active_admin_in_tx(db, principal)
            snap = db.query(EcomDatasetSnapshot).filter(EcomDatasetSnapshot.snapshot_id == snapshot_id).first()
            if snap is None:
                raise EcomSyncNotFoundError(f"Full-refresh snapshot '{snapshot_id}' not found.")
            if snap.status != "active":
                raise ecom_lock_protocol.EcomCanonicalConflictError(
                    f"Only an active snapshot can be rolled back (status={snap.status})."
                )
            manifest = dict(snap.backup_manifest or {})
            rel_name = manifest.get("relative_path")
            expected_sha = manifest.get("sha256")
            if not rel_name or not expected_sha:
                raise EcomSyncValidationError(f"Snapshot '{snapshot_id}' lacks a valid pre-activation backup manifest.")

            safe_backup = backend.validate_contained_path(snapshot_dir / Path(str(rel_name)).name, must_exist=True)
            raw_bytes = safe_backup.read_bytes()
            if _sha256_bytes(raw_bytes) != expected_sha:
                raise EcomSyncValidationError("Snapshot backup artifact SHA-256 verification failed.")
            payload = json.loads(raw_bytes.decode("utf-8"))
            entities_data = payload.get("entities") or {}

            for _, model_cls in reversed(_DAG_FORWARD_MODELS):
                db.query(model_cls).delete(synchronize_session=False)
            db.flush()

            restored_curs: set[str] = set()
            for et_name, model_cls in _DAG_FORWARD_MODELS:
                row_dicts = [_restore_canonical_row(r, model_cls) for r in (entities_data.get(et_name) or [])]
                if row_dicts:
                    db.bulk_insert_mappings(model_cls, row_dicts)
                    db.flush()
                    for rd in row_dicts:
                        cval = rd.get("currency")
                        if isinstance(cval, str) and len(cval.strip()) == 3:
                            restored_curs.add(cval.strip().upper())

            now_utc = datetime.now(timezone.utc)
            snap.status = "rolled_back"
            snap.is_active = False
            snap.rolled_back_by_user_id = int(admin_user.id)
            snap.rolled_back_at = now_utc

            db.query(DailySalesSummary).update({"is_stale": True}, synchronize_session=False)
            db.query(WeeklySalesSummary).update({"is_stale": True}, synchronize_session=False)
            db.query(MonthlySalesSummary).update({"is_stale": True}, synchronize_session=False)
            all_curs = restored_curs | set(ecom_lock_protocol.read_epoch_watermarks(db).keys())
            ecom_lock_protocol.bump_canonical_epochs_in_tx(
                db, currencies=all_curs or {"INR"}, sync_run_id=snap.sync_run_id
            )
            db.commit()
            db.refresh(snap)
            return _serialize_snapshot(snap)
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def list_full_refresh_snapshots(*, limit: int = 50) -> dict[str, Any]:
    lim = max(1, min(200, int(limit)))
    db = SessionLocal()
    try:
        rows = db.query(EcomDatasetSnapshot).order_by(EcomDatasetSnapshot.created_at.desc()).limit(lim).all()
        return {"total": len(rows), "items": [_serialize_snapshot(r) for r in rows]}
    finally:
        db.close()


def get_concurrency_diagnostics() -> dict[str, Any]:
    """Return PostgreSQL/SQLite lock capacity plan, live pg_locks pressure, and canonical epochs."""
    db = SessionLocal()
    try:
        plan = ecom_lock_protocol.get_pg_lock_capacity_plan(db)
        try:
            pressure = ecom_lock_protocol.check_pg_locks_pressure(db, plan=plan)
        except ecom_lock_protocol.EcomCanonicalConflictError as exc:
            pressure = {"active_locks": None, "pressure_ratio": None, "status": "critical", "detail": str(exc)}
        epochs = [
            {
                "currency": r.currency,
                "mutation_epoch": int(r.mutation_epoch),
                "recalculated_epoch": int(r.recalculated_epoch),
                "stale_by_epoch": int(r.mutation_epoch) > int(r.recalculated_epoch),
                "last_mutated_at": r.last_mutated_at.isoformat() if r.last_mutated_at else None,
                "last_recalculated_at": r.last_recalculated_at.isoformat() if r.last_recalculated_at else None,
                "last_sync_run_id": r.last_sync_run_id,
            }
            for r in db.query(EcomCanonicalEpoch).order_by(EcomCanonicalEpoch.currency.asc()).all()
        ]
        return {
            "capacity_plan": {
                "dialect": plan.dialect,
                "mode": plan.mode,
                "nominal_slots": plan.nominal_slots,
                "max_locks_per_transaction": plan.max_locks_per_transaction,
                "max_connections": plan.max_connections,
                "max_prepared_transactions": plan.max_prepared_transactions,
                "safe_target": plan.safe_target,
                "raw_safe_cap": plan.raw_safe_cap,
                "effective_exact_cap": plan.effective_exact_cap,
                "max_concurrent_writers": plan.max_concurrent_writers,
            },
            "pg_locks_pressure": pressure,
            "epochs": epochs,
        }
    finally:
        db.close()
