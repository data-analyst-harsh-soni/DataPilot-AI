from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime, timezone
import hashlib
import io
import json
import math
from pathlib import Path
import re
from time import perf_counter
from typing import Any
from uuid import uuid4

import pandas as pd
from sqlalchemy import func
from sqlalchemy.orm import sessionmaker

from app.core.auth import VALID_ROLES, AuthenticatedPrincipal
from app.database import engine
from app.models import (
    CleaningLog,
    CleaningRule,
    DataOpsRun,
    Dataset,
    DatasetRecord,
    IngestionBatch,
    QualityRun,
    QuarantinedRecord,
)
from app.services import bi_cleaning_service, bi_insights_service
from app.services.data_profiler import profile_dataset
from app.services.failure_analyzer import sanitize_error_summary
from app.services.file_loader import SUPPORTED_FORMATS, load_dataset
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

MAX_INGESTION_BYTES = 25 * 1024 * 1024
_SENSITIVE_COL_RE = re.compile(
    r"(password|secret|token|ssn|tax_id|salary|annual_salary|phone|mobile|email|address|dob|bank|account_no|card)",
    re.I,
)
_DATASET_ID_SANITIZER = re.compile(r"[^a-z0-9_-]+")
_ALLOWED_DB_CONNECTOR_TABLES = {
    "quality_runs": QualityRun,
    "dataops_runs": DataOpsRun,
}


class IngestionValidationError(ValueError):
    """Raised when ingestion payload, format, size, or schema input is invalid."""


class IngestionNotFoundError(LookupError):
    """Raised when a requested dataset or batch does not exist."""


class IngestionForbiddenError(PermissionError):
    """Raised when principal role lacks dataset access or upload permission."""


class IngestionConflictError(RuntimeError):
    """Raised when an invalid batch state transition occurs."""


def _to_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _iso_utc(dt: datetime | None) -> str | None:
    utc_dt = _to_utc(dt)
    return utc_dt.isoformat() if utc_dt is not None else None


def _normalize_dataset_slug(name: str) -> str:
    stem = Path(name).stem.lower().strip()
    slug = _DATASET_ID_SANITIZER.sub("-", stem).strip("-_")
    return f"ds-{slug[:48]}" if slug else f"ds-{uuid4().hex[:12]}"


def _safe_filename(name: str | None) -> str:
    if not name or not str(name).strip():
        return "dataset.csv"
    clean = Path(str(name).replace("\\", "/")).name
    clean = re.sub(r"[^A-Za-z0-9._-]+", "_", clean).strip("._")
    return clean[:120] or "dataset.csv"


def _ensure_dataset_role(dataset: Dataset | None, principal: AuthenticatedPrincipal) -> None:
    if dataset is None:
        return
    allowed = [str(r).strip().lower() for r in (dataset.allowed_roles or VALID_ROLES)]
    if principal.role not in allowed:
        raise IngestionForbiddenError(
            f"Role '{principal.role}' is not permitted to access dataset '{dataset.dataset_id}'."
        )


def _validate_allowed_roles(roles: list[str] | None) -> list[str]:
    if not roles:
        return ["viewer", "reviewer", "data_steward", "admin"]
    normalized: list[str] = []
    for item in roles:
        val = str(item or "").strip().lower()
        if val not in VALID_ROLES:
            raise IngestionValidationError(f"Unsupported role '{item}' in allowed_roles.")
        if val not in normalized:
            normalized.append(val)
    return normalized or ["admin"]


class IngestionConnector(ABC):
    """Source-independent ingestion connector interface."""

    source_type: str
    source_name: str

    @abstractmethod
    def load(self) -> tuple[pd.DataFrame, bytes, str]:
        """Return (raw_dataframe, immutable_raw_bytes, original_filename)."""
        raise NotImplementedError


class UploadedBytesConnector(IngestionConnector):
    """Loads uploaded CSV, XLSX, or JSON byte streams strictly within bounded size."""

    def __init__(self, *, filename: str, payload_bytes: bytes, source_name: str = "manual_upload") -> None:
        self.original_filename = _safe_filename(filename)
        ext = Path(self.original_filename).suffix.lower()
        if ext not in SUPPORTED_FORMATS:
            raise IngestionValidationError(f"Unsupported format '{ext}'. Supported: CSV, XLSX, JSON.")
        if not payload_bytes:
            raise IngestionValidationError("Uploaded dataset payload is empty.")
        if len(payload_bytes) > MAX_INGESTION_BYTES:
            raise IngestionValidationError("Uploaded dataset exceeds 25 MB limit.")
        self.payload_bytes = payload_bytes
        self.extension = ext
        self.source_type = ext.lstrip(".")
        self.source_name = (source_name or "manual_upload").strip()[:120]

    def load(self) -> tuple[pd.DataFrame, bytes, str]:
        buf = io.BytesIO(self.payload_bytes)
        try:
            if self.extension == ".csv":
                df = pd.read_csv(buf, encoding="utf-8-sig")
            elif self.extension == ".xlsx":
                df = pd.read_excel(buf, engine="openpyxl")
            else:
                df = pd.read_json(buf)
        except Exception as exc:
            raise IngestionValidationError(
                f"Failed to parse {self.extension} dataset: {sanitize_error_summary(exc)}"
            ) from exc
        if df.empty or len(df.columns) == 0:
            raise IngestionValidationError("Dataset contains no records.")
        return df, self.payload_bytes, self.original_filename


class LocalFileConnector(IngestionConnector):
    """Loads CSV, XLSX, or JSON files from approved DataPilot storage directories."""

    def __init__(
        self,
        *,
        file_path: str | Path,
        source_name: str = "scheduled_directory",
        extra_roots: tuple[Path, ...] | list[Path] = (),
    ) -> None:
        roots = [*list(default_storage_roots().values()), *[Path(r) for r in extra_roots]]
        backend = LocalFilesystemStorageBackend(roots)
        try:
            resolved = backend.validate_contained_path(Path(file_path), must_exist=True)
        except (StorageSecurityError, FileNotFoundError) as exc:
            raise IngestionValidationError(str(exc)) from exc
        ext = resolved.suffix.lower()
        if ext not in SUPPORTED_FORMATS:
            raise IngestionValidationError(f"Unsupported file format '{ext}'.")
        payload_bytes = resolved.read_bytes()
        if not payload_bytes:
            raise IngestionValidationError("Source file is empty.")
        if len(payload_bytes) > MAX_INGESTION_BYTES:
            raise IngestionValidationError("Source file exceeds 25 MB limit.")
        self._resolved = resolved
        self._payload = payload_bytes
        self.source_type = ext.lstrip(".")
        self.source_name = (source_name or "scheduled_directory").strip()[:120]

    def load(self) -> tuple[pd.DataFrame, bytes, str]:
        df = load_dataset(str(self._resolved))
        return df, self._payload, self._resolved.name


class InlineRecordsConnector(IngestionConnector):
    """Ingests structured records from programmatic callers/connectors cleanly."""

    def __init__(
        self,
        *,
        records: list[dict[str, Any]],
        filename: str = "connector_batch.json",
        source_name: str = "api_connector",
    ) -> None:
        if not isinstance(records, list) or not records:
            raise IngestionValidationError("Connector records must be a non-empty list.")
        self.records = records
        self.filename = _safe_filename(filename if filename.endswith(".json") else f"{filename}.json")
        self.source_type = "connector"
        self.source_name = (source_name or "api_connector").strip()[:120]

    def load(self) -> tuple[pd.DataFrame, bytes, str]:
        df = pd.DataFrame(self.records)
        if df.empty or len(df.columns) == 0:
            raise IngestionValidationError("Connector dataset contains no records.")
        raw_bytes = json.dumps(self.records, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        return df, raw_bytes, self.filename


class DatabaseTableConnector(IngestionConnector):
    """Safely extracts rows from strictly allowlisted read-only internal ORM tables (no raw SQL)."""

    def __init__(self, *, table_name: str, limit: int = 1000) -> None:
        clean_tbl = (table_name or "").strip().lower()
        if clean_tbl not in _ALLOWED_DB_CONNECTOR_TABLES:
            raise IngestionValidationError(
                f"Table '{table_name}' is not in the allowlisted read-only connector tables: {sorted(_ALLOWED_DB_CONNECTOR_TABLES)}"
            )
        self.table_name = clean_tbl
        self.limit = max(1, min(int(limit), 5000))
        self.source_type = "connector"
        self.source_name = f"db_table:{clean_tbl}"

    def load(self) -> tuple[pd.DataFrame, bytes, str]:
        model_cls = _ALLOWED_DB_CONNECTOR_TABLES[self.table_name]
        db = SessionLocal()
        try:
            rows = db.query(model_cls).order_by(model_cls.id.desc()).limit(self.limit).all()
            if not rows:
                raise IngestionValidationError(f"Allowlisted table '{self.table_name}' currently has no records.")
            records = []
            for row in rows:
                item = {}
                for col in model_cls.__table__.columns:
                    val = getattr(row, col.name)
                    if isinstance(val, datetime):
                        val = _iso_utc(val)
                    elif isinstance(val, (dict, list)):
                        val = json.dumps(val, sort_keys=True)
                    item[col.name] = val
                records.append(item)
            df = pd.DataFrame(records)
            raw_bytes = df.to_csv(index=False).encode("utf-8")
            return df, raw_bytes, f"{self.table_name}_snapshot.csv"
        finally:
            db.close()


def _build_columns_metadata(df: pd.DataFrame) -> list[dict[str, Any]]:
    meta: list[dict[str, Any]] = []
    for col in df.columns:
        cname = str(col).strip()
        ser = df[col]
        non_null = ser.dropna()
        num_ser = pd.to_numeric(non_null, errors="coerce") if len(non_null) > 0 else pd.Series([], dtype=float)
        if len(non_null) > 0 and num_ser.notna().sum() == len(non_null):
            inferred = "numeric"
        elif re.search(r"(date|timestamp|_at$|day)", cname, re.I) and len(non_null) > 0:
            parsed = pd.to_datetime(non_null, errors="coerce")
            inferred = "datetime" if parsed.notna().sum() >= max(1, int(0.5 * len(non_null))) else "text"
        elif len(non_null) > 0 and set(non_null.astype(str).str.lower().unique()).issubset({"true", "false", "0", "1"}):
            inferred = "boolean"
        elif len(non_null) > 0 and int(non_null.astype(str).nunique()) <= 50:
            inferred = "categorical"
        else:
            inferred = "text"

        meta.append(
            {
                "name": cname,
                "inferred_type": inferred,
                "nullable": bool(ser.isna().any()),
                "missing_count": int(ser.isna().sum()),
                "unique_count": int(non_null.astype(str).nunique()) if len(non_null) > 0 else 0,
                "is_sensitive": bool(_SENSITIVE_COL_RE.search(cname)),
            }
        )
    return meta


def _extract_record_date(row_dict: dict[str, Any], date_cols: list[str], fallback_dt: datetime) -> datetime:
    for dcol in date_cols:
        raw = row_dict.get(dcol)
        if raw:
            try:
                parsed = pd.to_datetime(raw, errors="raise")
                if isinstance(parsed, pd.Timestamp):
                    dt = parsed.to_pydatetime()
                    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
            except Exception:
                continue
    return fallback_dt


def serialize_dataset(ds: Dataset, *, include_sensitive_flags: bool = True) -> dict[str, Any]:
    cols = list(ds.columns_meta or [])
    if not include_sensitive_flags:
        cols = [{k: v for k, v in c.items() if k != "is_sensitive"} if isinstance(c, dict) else c for c in cols]
    return {
        "dataset_id": ds.dataset_id,
        "name": ds.name,
        "source_type": ds.source_type,
        "source_name": ds.source_name,
        "detected_schema": ds.detected_schema,
        "row_count": int(ds.row_count),
        "column_count": int(ds.column_count),
        "columns_meta": cols,
        "latest_batch_id": ds.latest_batch_id,
        "latest_quality_score": ds.latest_quality_score,
        "owner_id": ds.owner_id,
        "allowed_roles": list(ds.allowed_roles or VALID_ROLES),
        "is_archived": bool(ds.is_archived),
        "created_at": _iso_utc(ds.created_at),
        "updated_at": _iso_utc(ds.updated_at),
    }


def serialize_batch(batch: IngestionBatch) -> dict[str, Any]:
    return {
        "batch_id": batch.batch_id,
        "dataset_id": batch.dataset_id,
        "source_type": batch.source_type,
        "source_name": batch.source_name,
        "original_filename": batch.original_filename,
        "content_sha256": batch.content_sha256,
        "idempotency_key": batch.idempotency_key,
        "status": batch.status,
        "raw_sha256": batch.raw_sha256,
        "cleaned_sha256": batch.cleaned_sha256,
        "quarantine_sha256": batch.quarantine_sha256,
        "total_rows": int(batch.total_rows),
        "clean_rows": int(batch.clean_rows),
        "quarantined_rows": int(batch.quarantined_rows),
        "duplicate_rows": int(batch.duplicate_rows),
        "missing_cell_count": int(batch.missing_cell_count),
        "quality_score": batch.quality_score,
        "schema_name": batch.schema_name,
        "schema_meta": dict(batch.schema_meta or {}),
        "quality_breakdown": dict(batch.quality_breakdown or {}),
        "cleaning_summary": dict(batch.cleaning_summary or {}),
        "summary_payload": dict(batch.summary_payload or {}),
        "dataops_run_id": batch.dataops_run_id,
        "error_summary": batch.error_summary,
        "created_by": batch.created_by,
        "created_at": _iso_utc(batch.created_at),
        "completed_at": _iso_utc(batch.completed_at),
    }


def _storage_backend() -> LocalFilesystemStorageBackend:
    return LocalFilesystemStorageBackend(list(default_storage_roots().values()))


def _write_batch_artifacts(
    *,
    batch_id: str,
    original_filename: str,
    raw_bytes: bytes,
    clean_df: pd.DataFrame,
    quarantine_df: pd.DataFrame,
    write_raw: bool = True,
    existing_raw_path: str | None = None,
    existing_raw_sha: str | None = None,
) -> dict[str, str]:
    roots = default_storage_roots()
    backend = _storage_backend()
    safe_name = _safe_filename(original_filename)

    if write_raw:
        raw_target = roots["raw_upload"] / "bi_batches" / batch_id / safe_name
        backend.save_artifact(raw_target, raw_bytes)
        raw_path_str = str(backend.validate_contained_path(raw_target, must_exist=True))
        raw_sha = hashlib.sha256(raw_bytes).hexdigest()
    else:
        raw_path_str = existing_raw_path or ""
        raw_sha = existing_raw_sha or hashlib.sha256(raw_bytes).hexdigest()

    clean_target = roots["processed_data"] / "bi_batches" / batch_id / "cleaned.csv"
    clean_bytes = clean_df.to_csv(index=False).encode("utf-8")
    backend.save_artifact(clean_target, clean_bytes)
    clean_path_str = str(backend.validate_contained_path(clean_target, must_exist=True))

    quar_target = roots["quarantine_data"] / "bi_batches" / batch_id / "quarantine.csv"
    quar_bytes = quarantine_df.to_csv(index=False).encode("utf-8")
    backend.save_artifact(quar_target, quar_bytes)
    quar_path_str = str(backend.validate_contained_path(quar_target, must_exist=True))

    return {
        "raw_path": raw_path_str,
        "raw_sha256": raw_sha,
        "cleaned_path": clean_path_str,
        "cleaned_sha256": hashlib.sha256(clean_bytes).hexdigest(),
        "quarantine_path": quar_path_str,
        "quarantine_sha256": hashlib.sha256(quar_bytes).hexdigest(),
    }


def _execute_batch_pipeline_in_tx(
    db,
    *,
    dataset: Dataset,
    batch: IngestionBatch,
    raw_df: pd.DataFrame,
    raw_bytes: bytes,
    principal: AuthenticatedPrincipal,
    write_raw: bool,
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    start_perf = perf_counter()

    # Profile raw dataset safely without touching source bytes
    profile = profile_dataset(batch.original_filename, df=raw_df)
    custom_rules = (
        db.query(CleaningRule)
        .filter(
            CleaningRule.enabled.is_(True),
            (CleaningRule.dataset_id == dataset.dataset_id) | (CleaningRule.dataset_id.is_(None)),
        )
        .order_by(CleaningRule.created_at.asc())
        .all()
    )

    previous_cols = [
        str(c.get("name"))
        for c in (dataset.columns_meta or [])
        if isinstance(c, dict) and c.get("name")
    ]
    clean_res = bi_cleaning_service.evaluate_cleaning_pipeline(
        raw_df,
        custom_rules=custom_rules,
        db=db,
        dataset_name=batch.original_filename,
        preview_only=False,
        principal=principal,
    )
    clean_df: pd.DataFrame = clean_res["clean_df"]
    quarantine_df: pd.DataFrame = clean_res["quarantine_df"]
    cols_meta = _build_columns_metadata(clean_res["working_df"])
    new_cols = [c["name"] for c in cols_meta]
    missing_cols = [c for c in previous_cols if c not in new_cols] if previous_cols and write_raw else []
    added_cols = [c for c in new_cols if c not in previous_cols] if previous_cols and write_raw else []
    schema_drift = {
        "compared_to_existing_dataset": bool(previous_cols and write_raw),
        "has_drift": bool(missing_cols or added_cols),
        "missing_columns": missing_cols,
        "added_columns": added_cols,
    }

    artifacts = _write_batch_artifacts(
        batch_id=batch.batch_id,
        original_filename=batch.original_filename,
        raw_bytes=raw_bytes,
        clean_df=clean_df,
        quarantine_df=quarantine_df,
        write_raw=write_raw,
        existing_raw_path=batch.raw_artifact_path,
        existing_raw_sha=batch.raw_sha256,
    )

    # Clear prior DB records for this batch_id when retrying/reprocessing cleanly
    db.query(DatasetRecord).filter(DatasetRecord.batch_id == batch.batch_id).delete(synchronize_session=False)
    db.query(QuarantinedRecord).filter(QuarantinedRecord.batch_id == batch.batch_id).delete(synchronize_session=False)
    db.query(CleaningLog).filter(CleaningLog.batch_id == batch.batch_id).delete(synchronize_session=False)

    date_cols = [c["name"] for c in cols_meta if c.get("inferred_type") == "datetime"]
    parsed_date_series: dict[str, pd.Series] = {}
    for dcol in date_cols:
        if dcol in clean_df.columns:
            parsed_date_series[dcol] = pd.to_datetime(clean_df[dcol], errors="coerce")

    superseded_batch_ids = [
        b_id
        for (b_id,) in (
            db.query(IngestionBatch.batch_id)
            .filter(
                IngestionBatch.dataset_id == dataset.dataset_id,
                IngestionBatch.batch_id != batch.batch_id,
                IngestionBatch.content_sha256 == batch.content_sha256,
                IngestionBatch.status.in_(("completed", "awaiting_approval")),
            )
            .all()
        )
    ]
    if superseded_batch_ids:
        db.query(DatasetRecord).filter(
            DatasetRecord.dataset_id == dataset.dataset_id,
            DatasetRecord.batch_id.in_(superseded_batch_ids),
        ).delete(synchronize_session=False)

    clean_records_objs: list[DatasetRecord] = []
    if not clean_df.empty:
        col_names = [str(c) for c in clean_df.columns]
        col_arrays = {
            c: [bi_cleaning_service._serialize_cell_json(v) for v in clean_df[c].tolist()]
            for c in col_names
        }
        row_total = len(clean_df)
        for idx in range(row_total):
            row_dict = {c: col_arrays[c][idx] for c in col_names}
            rec_dt = now
            for dcol in date_cols:
                ts_ser = parsed_date_series.get(dcol)
                if ts_ser is not None:
                    ts_val = ts_ser.iloc[idx]
                    if pd.notna(ts_val):
                        dt = ts_val.to_pydatetime()
                        rec_dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
                        break
            clean_records_objs.append(
                DatasetRecord(
                    dataset_id=dataset.dataset_id,
                    batch_id=batch.batch_id,
                    row_index=idx,
                    record_date=rec_dt,
                    row_data=row_dict,
                    created_at=now,
                )
            )
    if clean_records_objs:
        db.add_all(clean_records_objs)

    quarantine_objs = [
        QuarantinedRecord(
            dataset_id=dataset.dataset_id,
            batch_id=batch.batch_id,
            row_index=item["row_index"],
            raw_data=item["raw_data"],
            quarantine_reasons=item["quarantine_reasons"],
            severity=item["severity"],
            resolved=False,
            created_at=now,
        )
        for item in clean_res["quarantine_records"]
    ]
    if quarantine_objs:
        db.add_all(quarantine_objs)

    log_objs = [
        CleaningLog(
            log_id=f"clog-{uuid4().hex[:14]}",
            batch_id=batch.batch_id,
            dataset_id=dataset.dataset_id,
            rule_id=entry.get("rule_id"),
            rule_name=entry["rule_name"],
            rule_type=entry["rule_type"],
            action_status=entry["action_status"],
            target_column=entry.get("target_column"),
            before_count=entry["before_count"],
            after_count=entry["after_count"],
            records_changed=entry["records_changed"],
            records_retained=entry["records_retained"],
            records_quarantined=entry["records_quarantined"],
            details=entry.get("details") or {},
            created_by=principal.reviewer_id,
            created_at=now,
        )
        for entry in clean_res["log_entries"]
    ]
    if schema_drift["has_drift"]:
        log_objs.append(
            CleaningLog(
                log_id=f"clog-{uuid4().hex[:14]}",
                batch_id=batch.batch_id,
                dataset_id=dataset.dataset_id,
                rule_id=None,
                rule_name="cross_batch_schema_drift",
                rule_type="schema_mismatch",
                action_status="applied",
                target_column=None,
                before_count=int(clean_res["before_count"]),
                after_count=int(clean_res["records_retained"]),
                records_changed=0,
                records_retained=int(clean_res["records_retained"]),
                records_quarantined=0,
                details=schema_drift,
                created_by=principal.reviewer_id,
                created_at=now,
            )
        )
    if log_objs:
        db.add_all(log_objs)

    # Sync DataOpsRun & QualityRun visibility cleanly
    linked_run_id = batch.dataops_run_id or f"bi-{uuid4().hex[:20]}"
    existing_run = db.query(DataOpsRun).filter(DataOpsRun.run_id == linked_run_id).first()
    duration_ms = round((perf_counter() - start_perf) * 1000.0, 2)
    run_stages = {
        "ingestion": {"status": "completed", "batch_id": batch.batch_id},
        "cleaning": {
            "status": "awaiting_approval" if clean_res["awaiting_approval_rules"] else "completed",
            "records_changed": clean_res["records_changed"],
        },
        "quality_validation": {"status": "completed", "quality_score": clean_res["quality_score"]},
        "daily_insights": {"status": "completed"},
    }
    if existing_run is None:
        db.add(
            DataOpsRun(
                run_id=linked_run_id,
                dataset=dataset.name,
                status="completed",
                stages=run_stages,
                result={
                    "batch_id": batch.batch_id,
                    "dataset_id": dataset.dataset_id,
                    "quality": {"report": {"schema": clean_res["schema_info"]["schema"], "quality_score": clean_res["quality_score"]}},
                },
                started_at=now,
                completed_at=now,
                duration_ms=duration_ms,
            )
        )
    else:
        existing_run.status = "completed"
        existing_run.stages = run_stages
        existing_run.completed_at = now
        existing_run.duration_ms = duration_ms

    issue_counts = dict(clean_res.get("issue_counts") or {})
    db.add(
        QualityRun(
            dataset=dataset.name,
            total_records=int(clean_res["before_count"]),
            valid_records=int(clean_res["records_retained"]),
            invalid_records=int(clean_res["records_quarantined"]),
            quality_score=float(clean_res["quality_score"]),
            issues=issue_counts,
            created_at=now,
        )
    )

    batch.raw_artifact_path = artifacts["raw_path"]
    batch.cleaned_artifact_path = artifacts["cleaned_path"]
    batch.quarantine_artifact_path = artifacts["quarantine_path"]
    batch.raw_sha256 = artifacts["raw_sha256"]
    batch.cleaned_sha256 = artifacts["cleaned_sha256"]
    batch.quarantine_sha256 = artifacts["quarantine_sha256"]
    batch.total_rows = int(clean_res["before_count"])
    batch.clean_rows = int(clean_res["records_retained"])
    batch.quarantined_rows = int(clean_res["records_quarantined"])
    batch.duplicate_rows = int(clean_res["duplicate_rows"])
    batch.missing_cell_count = int(clean_res["quality_breakdown"].get("missing_cell_count", 0))
    batch.quality_score = float(clean_res["quality_score"])
    batch.schema_name = clean_res["schema_info"]["schema"]
    batch.schema_meta = {
        "schema_detection": clean_res["schema_info"],
        "schema_drift": schema_drift,
        "profile_summary": {
            "total_rows": profile.get("total_rows"),
            "total_columns": profile.get("total_columns"),
        },
        "columns_meta": cols_meta,
    }
    batch.quality_breakdown = clean_res["quality_breakdown"]
    batch.cleaning_summary = {
        "before_count": clean_res["before_count"],
        "after_count": clean_res["after_count"],
        "records_changed": clean_res["records_changed"],
        "records_retained": clean_res["records_retained"],
        "records_quarantined": clean_res["records_quarantined"],
        "awaiting_approval_rule_count": len(clean_res["awaiting_approval_rules"]),
        "sample_changes": clean_res["sample_changes"][:15],
        "issue_counts": issue_counts,
        "superseded_batch_ids": superseded_batch_ids,
    }
    batch.dataops_run_id = linked_run_id
    batch.status = "awaiting_approval" if clean_res["awaiting_approval_rules"] else "completed"
    batch.error_summary = None
    batch.completed_at = now
    db.flush()

    total_clean_ds = int(
        db.query(func.count(DatasetRecord.id))
        .filter(DatasetRecord.dataset_id == dataset.dataset_id)
        .scalar()
        or 0
    )
    dataset.detected_schema = clean_res["schema_info"]["schema"]
    dataset.row_count = total_clean_ds
    dataset.column_count = len(cols_meta)
    dataset.columns_meta = cols_meta
    dataset.latest_batch_id = batch.batch_id
    dataset.latest_quality_score = float(clean_res["quality_score"])
    dataset.updated_at = now

    prev_batch = (
        db.query(IngestionBatch)
        .filter(
            IngestionBatch.dataset_id == dataset.dataset_id,
            IngestionBatch.batch_id != batch.batch_id,
            IngestionBatch.status == "completed",
            IngestionBatch.created_at <= batch.created_at,
        )
        .order_by(IngestionBatch.created_at.desc(), IngestionBatch.id.desc())
        .first()
    )
    insights_res = bi_insights_service.persist_daily_insights_for_batch(
        db,
        clean_df=clean_df,
        batch=batch,
        previous_batch=prev_batch,
    )
    return {
        "batch": serialize_batch(batch),
        "dataset": serialize_dataset(dataset),
        "cleaning_summary": batch.cleaning_summary,
        "daily_insights": insights_res["insights"],
        "kpis": insights_res["kpis"],
    }


def ingest_from_connector(
    connector: IngestionConnector,
    *,
    dataset_name: str | None = None,
    dataset_id: str | None = None,
    idempotency_key: str | None = None,
    force_reingest: bool = False,
    allowed_roles: list[str] | None = None,
    principal: AuthenticatedPrincipal,
) -> dict[str, Any]:
    """Run idempotent, raw-preserving autonomous ingestion -> clean -> quality -> insights."""
    raw_df, raw_bytes, original_filename = connector.load()
    content_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    eff_name = (dataset_name or Path(original_filename).stem).strip() or "company_dataset"
    eff_ds_id = (dataset_id or _normalize_dataset_slug(eff_name)).strip()
    eff_roles = _validate_allowed_roles(allowed_roles) if allowed_roles is not None else None
    clean_idem = idempotency_key.strip()[:160] if isinstance(idempotency_key, str) and idempotency_key.strip() else None

    now = datetime.now(timezone.utc)
    db = SessionLocal()
    try:
        # 1. Explicit idempotency key replay guard
        if clean_idem:
            existing_idem = db.query(IngestionBatch).filter(IngestionBatch.idempotency_key == clean_idem).first()
            if existing_idem is not None:
                ds_obj = db.query(Dataset).filter(Dataset.dataset_id == existing_idem.dataset_id).first()
                _ensure_dataset_role(ds_obj, principal)
                return {
                    "idempotent_replay": True,
                    "duplicate_batch_detected": existing_idem.content_sha256 == content_sha256,
                    "duplicate_skipped": True,
                    "batch": serialize_batch(existing_idem),
                    "dataset": serialize_dataset(ds_obj) if ds_obj else None,
                    "daily_insights": [],
                }

        ds_obj = db.query(Dataset).filter(Dataset.dataset_id == eff_ds_id).first()
        if ds_obj is not None:
            _ensure_dataset_role(ds_obj, principal)
            existing_cols_norm = {
                str(c.get("name", "")).strip().lower()
                for c in (ds_obj.columns_meta or [])
                if isinstance(c, dict) and c.get("name")
            }
            incoming_cols_norm = {
                str(c).strip().lower()
                for c in raw_df.columns
                if str(c).strip()
            }
            if existing_cols_norm and incoming_cols_norm and existing_cols_norm != incoming_cols_norm:
                overlap = existing_cols_norm & incoming_cols_norm
                union_count = max(1, len(existing_cols_norm | incoming_cols_norm))
                jaccard = len(overlap) / union_count
                retained_ratio = len(overlap) / max(1, len(existing_cols_norm))
                incoming_schema = bi_cleaning_service.detect_schema(raw_df)["schema"]
                existing_schema = str(ds_obj.detected_schema or "generic")
                both_known_distinct = (
                    existing_schema != "generic"
                    and incoming_schema != "generic"
                    and not existing_schema.startswith("partial_")
                    and not incoming_schema.startswith("partial_")
                    and existing_schema != incoming_schema
                    and not (
                        {existing_schema, incoming_schema}.issubset({"retail_sales_basic", "retail_sales_complete"})
                    )
                )
                if both_known_distinct or (jaccard < 0.50 and retained_ratio < 0.60):
                    raise IngestionConflictError(
                        f"Incoming file columns are incompatible with existing dataset '{ds_obj.name}' "
                        f"({ds_obj.dataset_id}, schema '{existing_schema}'). "
                        f"Specify a distinct Dataset Name or Dataset ID to avoid mixing schemas."
                    )
            if eff_roles is not None:
                ds_obj.allowed_roles = eff_roles
        else:
            ds_obj = Dataset(
                dataset_id=eff_ds_id,
                name=eff_name[:255],
                source_type=connector.source_type,
                source_name=connector.source_name,
                detected_schema="generic",
                row_count=0,
                column_count=len(raw_df.columns),
                columns_meta=[],
                owner_id=principal.reviewer_id,
                allowed_roles=eff_roles or ["viewer", "reviewer", "data_steward", "admin"],
                is_archived=False,
                created_at=now,
                updated_at=now,
            )
            db.add(ds_obj)
            db.flush()

        # 2. Content SHA-256 duplicate batch detection per dataset
        if not force_reingest:
            dup_batch = (
                db.query(IngestionBatch)
                .filter(
                    IngestionBatch.dataset_id == ds_obj.dataset_id,
                    IngestionBatch.content_sha256 == content_sha256,
                    IngestionBatch.status.in_(("completed", "awaiting_approval")),
                )
                .order_by(IngestionBatch.created_at.desc())
                .first()
            )
            if dup_batch is not None:
                return {
                    "idempotent_replay": False,
                    "duplicate_batch_detected": True,
                    "duplicate_skipped": True,
                    "existing_batch_id": dup_batch.batch_id,
                    "batch": serialize_batch(dup_batch),
                    "dataset": serialize_dataset(ds_obj),
                    "daily_insights": [],
                }

        batch_id = f"batch-{uuid4().hex[:14]}"
        batch = IngestionBatch(
            batch_id=batch_id,
            dataset_id=ds_obj.dataset_id,
            source_type=connector.source_type,
            source_name=connector.source_name,
            original_filename=original_filename,
            content_sha256=content_sha256,
            idempotency_key=clean_idem,
            status="running",
            created_by=principal.reviewer_id,
            created_at=now,
        )
        db.add(batch)
        db.flush()

        out = _execute_batch_pipeline_in_tx(
            db,
            dataset=ds_obj,
            batch=batch,
            raw_df=raw_df,
            raw_bytes=raw_bytes,
            principal=principal,
            write_raw=True,
        )
        db.commit()
        out["idempotent_replay"] = False
        out["duplicate_batch_detected"] = False
        out["duplicate_skipped"] = False
        return out
    except bi_cleaning_service.CleaningForbiddenError as exc:
        db.rollback()
        raise IngestionForbiddenError(str(exc)) from exc
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def reprocess_batch_from_raw(
    *,
    batch_id: str,
    principal: AuthenticatedPrincipal,
) -> dict[str, Any]:
    """Reprocess an existing batch safely from its verified immutable raw artifact."""
    db = SessionLocal()
    try:
        batch = db.query(IngestionBatch).filter(IngestionBatch.batch_id == batch_id).first()
        if batch is None:
            raise IngestionNotFoundError(f"Ingestion batch not found: {batch_id}")
        ds = db.query(Dataset).filter(Dataset.dataset_id == batch.dataset_id).first()
        if ds is None:
            raise IngestionNotFoundError(f"Dataset not found: {batch.dataset_id}")
        _ensure_dataset_role(ds, principal)

        raw_df = bi_cleaning_service._load_batch_raw_df(batch)
        raw_bytes = Path(batch.raw_artifact_path).read_bytes()
        out = _execute_batch_pipeline_in_tx(
            db,
            dataset=ds,
            batch=batch,
            raw_df=raw_df,
            raw_bytes=raw_bytes,
            principal=principal,
            write_raw=False,
        )
        db.commit()
        out["reprocessed"] = True
        return out
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def retry_ingestion_batch(batch_id: str, *, principal: AuthenticatedPrincipal) -> dict[str, Any]:
    db = SessionLocal()
    try:
        batch = db.query(IngestionBatch).filter(IngestionBatch.batch_id == batch_id).first()
        if batch is None:
            raise IngestionNotFoundError(f"Ingestion batch not found: {batch_id}")
        ds = db.query(Dataset).filter(Dataset.dataset_id == batch.dataset_id).first()
        _ensure_dataset_role(ds, principal)
        if batch.status == "completed":
            return {
                "retried": False,
                "already_completed": True,
                "batch": serialize_batch(batch),
                "dataset": serialize_dataset(ds) if ds else None,
            }
    finally:
        db.close()

    res = reprocess_batch_from_raw(batch_id=batch_id, principal=principal)
    res["retried"] = True
    res["already_completed"] = False
    return res


def list_ingestion_batches(
    *,
    principal: AuthenticatedPrincipal,
    dataset_id: str | None = None,
    status: str | None = None,
    page: int = 1,
    page_size: int = 30,
) -> dict[str, Any]:
    db = SessionLocal()
    try:
        if dataset_id:
            ds = db.query(Dataset).filter(Dataset.dataset_id == dataset_id).first()
            if ds is None:
                raise IngestionNotFoundError(f"Dataset not found: {dataset_id}")
            _ensure_dataset_role(ds, principal)

        allowed_ds_ids = [
            d.dataset_id
            for d in db.query(Dataset).all()
            if principal.role in [str(r).strip().lower() for r in (d.allowed_roles or VALID_ROLES)]
        ]
        if not allowed_ds_ids:
            return {"total": 0, "page": 1, "page_size": page_size, "items": []}

        q = db.query(IngestionBatch).filter(IngestionBatch.dataset_id.in_(allowed_ds_ids))
        if dataset_id:
            q = q.filter(IngestionBatch.dataset_id == dataset_id)
        if status and status.strip():
            q = q.filter(IngestionBatch.status == status.strip().lower())

        eff_page = max(1, int(page))
        eff_size = max(1, min(int(page_size), 100))
        total = q.count()
        rows = (
            q.order_by(IngestionBatch.created_at.desc(), IngestionBatch.id.desc())
            .offset((eff_page - 1) * eff_size)
            .limit(eff_size)
            .all()
        )
        return {
            "total": total,
            "page": eff_page,
            "page_size": eff_size,
            "items": [serialize_batch(b) for b in rows],
        }
    finally:
        db.close()


def get_ingestion_batch_detail(batch_id: str, *, principal: AuthenticatedPrincipal) -> dict[str, Any]:
    db = SessionLocal()
    try:
        batch = db.query(IngestionBatch).filter(IngestionBatch.batch_id == batch_id).first()
        if batch is None:
            raise IngestionNotFoundError(f"Ingestion batch not found: {batch_id}")
        ds = db.query(Dataset).filter(Dataset.dataset_id == batch.dataset_id).first()
        _ensure_dataset_role(ds, principal)
        return {
            "batch": serialize_batch(batch),
            "dataset": serialize_dataset(ds) if ds else None,
        }
    finally:
        db.close()


def trigger_daily_bi_pipeline(
    *,
    principal: AuthenticatedPrincipal,
    filename: str | None = None,
    payload_bytes: bytes | None = None,
    records: list[dict[str, Any]] | None = None,
    connector_table: str | None = None,
    dataset_name: str | None = None,
    dataset_id: str | None = None,
    idempotency_key: str | None = None,
    force_reingest: bool = False,
    allowed_roles: list[str] | None = None,
    enqueue_as_job: bool = False,
) -> dict[str, Any]:
    """Reusable daily pipeline entry point: run immediately or queue onto background workers."""
    if enqueue_as_job:
        from app.services import background_job_service

        if payload_bytes is None:
            if records is not None:
                eff_fn = _safe_filename(filename or f"{dataset_id or dataset_name or 'daily'}.json")
                if not eff_fn.lower().endswith(".json"):
                    eff_fn = f"{Path(eff_fn).stem}.json"
                raw_payload = json.dumps(records, default=str).encode("utf-8")
            else:
                raise IngestionValidationError("Queued daily BI pipeline jobs require payload_bytes or records.")
        else:
            eff_fn = _safe_filename(filename or "daily_upload.csv")
            raw_payload = payload_bytes

        job = background_job_service.submit_background_job(
            original_filename=eff_fn,
            payload_bytes=raw_payload,
            created_by=principal.reviewer_id,
            created_role=principal.role,
            job_type="daily_bi_pipeline",
            idempotency_key=idempotency_key,
        )
        return {
            "mode": "queued",
            "job": job,
        }

    connector: IngestionConnector
    if connector_table:
        connector = DatabaseTableConnector(table_name=connector_table)
    elif records is not None:
        connector = InlineRecordsConnector(
            records=records,
            filename=filename or f"{dataset_id or dataset_name or 'daily_records'}.json",
            source_name="daily_connector",
        )
    elif payload_bytes is not None:
        connector = UploadedBytesConnector(
            filename=filename or "daily_upload.csv",
            payload_bytes=payload_bytes,
            source_name="daily_pipeline",
        )
    else:
        raise IngestionValidationError("Provide payload_bytes, records, or connector_table.")

    result = ingest_from_connector(
        connector,
        dataset_name=dataset_name,
        dataset_id=dataset_id,
        idempotency_key=idempotency_key,
        force_reingest=force_reingest,
        allowed_roles=allowed_roles,
        principal=principal,
    )
    return {
        "mode": "immediate",
        **result,
    }


def get_daily_automation_status(*, principal: AuthenticatedPrincipal) -> dict[str, Any]:
    """Return schedules, daily BI jobs, workers health, and recent ingestion batch statuses."""
    from app.models import BackgroundJob, ScheduledJob
    from app.services import job_worker

    db = SessionLocal()
    try:
        schedules = (
            db.query(ScheduledJob)
            .order_by(ScheduledJob.updated_at.desc(), ScheduledJob.id.desc())
            .limit(30)
            .all()
        )
        jobs = (
            db.query(BackgroundJob)
            .filter(BackgroundJob.job_type.in_(("daily_bi_pipeline", "dataops_pipeline", "auth_cleanup")))
            .order_by(BackgroundJob.created_at.desc(), BackgroundJob.id.desc())
            .limit(30)
            .all()
        )
        batches = (
            db.query(IngestionBatch)
            .order_by(IngestionBatch.created_at.desc(), IngestionBatch.id.desc())
            .limit(20)
            .all()
        )
        visible_batches = []
        for b in batches:
            ds = db.query(Dataset).filter(Dataset.dataset_id == b.dataset_id).first()
            roles = ds.allowed_roles if ds and isinstance(ds.allowed_roles, list) else ["viewer", "reviewer", "data_steward", "admin"]
            if principal.role == "admin" or principal.role in roles:
                visible_batches.append(serialize_batch(b))

        return {
            "schedules": [
                {
                    "schedule_id": s.schedule_id,
                    "schedule_name": s.schedule_name,
                    "job_type": s.job_type,
                    "schedule_type": s.schedule_type,
                    "schedule_expression": s.schedule_expression,
                    "timezone_name": s.timezone_name,
                    "enabled": bool(s.enabled),
                    "schedule_status": s.schedule_status,
                    "next_run_at": _iso_utc(s.next_run_at),
                    "last_run_at": _iso_utc(s.last_run_at),
                    "last_job_id": s.last_job_id,
                }
                for s in schedules
            ],
            "recent_jobs": [
                {
                    "job_id": j.job_id,
                    "job_type": j.job_type,
                    "job_status": j.job_status,
                    "dataset_name": j.dataset_name,
                    "attempt_count": int(j.attempt_count or 0),
                    "max_attempts": int(j.max_attempts or 1),
                    "last_error_category": j.last_error_category,
                    "safe_error_summary": j.safe_error_summary,
                    "created_at": _iso_utc(j.created_at),
                    "completed_at": _iso_utc(j.completed_at),
                }
                for j in jobs
            ],
            "recent_batches": visible_batches,
            "workers_health": job_worker.get_workers_health(),
        }
    finally:
        db.close()
