from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
from typing import Any
from uuid import uuid4
import zipfile
import zlib

from sqlalchemy.orm import sessionmaker

from app.core.auth import ROLE_PERMISSIONS, AuthenticatedPrincipal
from app.database import engine
from app.models import (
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
    SchemaMappingProfile,
)
from app.services import ecom_mapping_service
from app.services.ecom_mapping_service import (
    CANONICAL_ENTITY_SPECS,
    ENTITY_TIER_RANK,
    EcomMappingValidationError,
    build_column_mapping_plan,
    compute_header_signature_hash,
)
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

MAX_ECOM_FILE_BYTES = 25 * 1024 * 1024
MAX_ZIP_MEMBERS = 50
MAX_TOTAL_EXTRACTED_BYTES = 60 * 1024 * 1024
MAX_CSV_ROWS = 200_000
_QUERY_CHUNK_SIZE = 500
_SYMLINK_MODE = 0o120000
_TYPE_MASK = 0o170000

_EMPTY_SENTINELS = {"", "na", "n/a", "null", "none", "nan", "nil", "--"}
_SENSITIVE_COL_RE = re.compile(
    r"(password|secret|token|ssn|tax_id|salary|phone|mobile|email|address|dob|bank|account_no|card)",
    re.I,
)
_CURRENCY_CLEAN_RE = re.compile(r"[\s,\$\u20b9\u20ac\u00a3]")
_CURRENCY_CODE_RE = re.compile(r"^[A-Z]{3}$")
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_DRIVE_LETTER_RE = re.compile(r"^[A-Za-z]:")
_WHITESPACE_COLLAPSE_RE = re.compile(r"\s+")
_PURE_NUMERIC_RE = re.compile(r"^-?\d+(?:\.\d+)?$")
_CATEGORICAL_DOMAIN_FIELDS = {
    "sales_channel",
    "order_status",
    "payment_method",
    "payment_status",
    "shipment_status",
    "return_status",
    "gender",
}
_CATEGORICAL_ALLOWED_VALUES: dict[str, frozenset[str]] = {
    "gender": frozenset({"male", "female", "non_binary", "nonbinary", "other", "prefer_not_to_say", "unknown", "m", "f"}),
    "order_status": frozenset({
        "placed", "pending", "confirmed", "processing", "packed", "shipped",
        "in_transit", "out_for_delivery", "delivered", "completed",
        "cancelled", "canceled", "returned", "refunded", "failed", "on_hold",
    }),
    "payment_status": frozenset({
        "pending", "authorized", "captured", "completed", "paid", "settled",
        "failed", "declined", "cancelled", "canceled", "refunded",
        "partially_refunded", "chargeback",
    }),
    "shipment_status": frozenset({
        "pending", "label_created", "picked_up", "packed", "shipped",
        "in_transit", "out_for_delivery", "delivered", "delayed", "exception",
        "returned", "cancelled", "canceled", "lost",
    }),
    "return_status": frozenset({
        "requested", "initiated", "pending", "approved", "picked_up",
        "received", "inspected", "refunded", "completed", "rejected",
        "denied", "cancelled", "canceled",
    }),
}

MODEL_BY_ENTITY: dict[str, type] = {
    "categories": EcomCategory,
    "customers": EcomCustomer,
    "products": EcomProduct,
    "orders": EcomOrder,
    "inventory": EcomInventory,
    "product_reviews": EcomProductReview,
    "order_items": EcomOrderItem,
    "payments": EcomPayment,
    "shipments": EcomShipment,
    "returns": EcomReturn,
}


class EcomStagingValidationError(ValueError):
    """Raised when uploaded CSV/ZIP payloads, headers, or mapping inputs are invalid or unsafe."""


class EcomStagingSizeLimitError(EcomStagingValidationError):
    """Raised when an uploaded CSV, ZIP archive, or extracted payload exceeds safety size bounds."""


class EcomStagingNotFoundError(LookupError):
    """Raised when a requested sync run or file history record cannot be found."""


@dataclass
class StagedCsvInput:
    source_filename: str
    archive_member_path: str | None
    raw_bytes: bytes
    file_sha256: str
    file_size_bytes: int


def _iso_utc(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc).isoformat()
    return dt.astimezone(timezone.utc).isoformat()


def _safe_filename(name: str | None, *, default_name: str = "upload.csv") -> str:
    raw = str(name or "").replace("\\", "/")
    if "\x00" in raw:
        raise EcomStagingValidationError("Filename contains illegal null bytes.")
    parts = [p for p in raw.split("/") if p]
    if ".." in parts:
        raise EcomStagingValidationError("Path traversal segments ('..') are not permitted in filename.")
    leaf = Path(raw).name
    clean = _SAFE_NAME_RE.sub("_", leaf).strip("._")
    return clean[:120] or default_name


def _validate_zip_member_path(member_name: str, external_attr: int) -> str:
    if not member_name or "\x00" in member_name:
        raise EcomStagingValidationError("ZIP member path is empty or contains null bytes.")
    if member_name.startswith(("/", "\\")) or _DRIVE_LETTER_RE.match(member_name):
        raise EcomStagingValidationError(f"Absolute path not permitted inside ZIP archive: '{member_name}'.")
    if ((external_attr >> 16) & _TYPE_MASK) == _SYMLINK_MODE:
        raise EcomStagingValidationError(f"Symbolic link not permitted inside ZIP archive: '{member_name}'.")
    normalized = member_name.replace("\\", "/")
    parts = [p for p in PurePosixPath(normalized).parts if p not in ("", ".")]
    if any(p == ".." for p in parts) or ".." in normalized.split("/"):
        raise EcomStagingValidationError(f"ZIP path traversal attempt rejected: '{member_name}'.")
    return "/".join(parts)


def safe_extract_zip_csv_members(zip_bytes: bytes, *, zip_filename: str = "bundle.zip") -> list[StagedCsvInput]:
    """Safely extract CSV files from a ZIP archive with traversal, symlink, member-count, and zip-bomb limits."""
    if not zip_bytes:
        raise EcomStagingValidationError(f"ZIP archive '{zip_filename}' is empty.")
    if len(zip_bytes) > MAX_ECOM_FILE_BYTES:
        raise EcomStagingSizeLimitError(f"ZIP archive '{zip_filename}' exceeds {MAX_ECOM_FILE_BYTES // (1024 * 1024)} MB limit.")

    extracted: list[StagedCsvInput] = []
    seen_names: set[str] = set()
    total_uncompressed = 0

    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes), "r")
    except (zipfile.BadZipFile, EOFError, zlib.error) as exc:
        raise EcomStagingValidationError(f"Invalid or corrupted ZIP archive '{zip_filename}': {exc}") from exc

    with zf:
        for info in zf.infolist():
            clean_member = _validate_zip_member_path(info.filename, info.external_attr)
            if info.is_dir() or not clean_member:
                continue
            if clean_member.startswith("__MACOSX/") or PurePosixPath(clean_member).name.startswith("._"):
                continue

            ext = PurePosixPath(clean_member).suffix.lower()
            if ext != ".csv":
                raise EcomStagingValidationError(
                    f"Unsupported file '{clean_member}' inside ZIP archive '{zip_filename}'. Only .csv files are allowed."
                )

            if len(extracted) >= MAX_ZIP_MEMBERS:
                raise EcomStagingSizeLimitError(
                    f"ZIP archive '{zip_filename}' exceeds maximum {MAX_ZIP_MEMBERS} CSV files."
                )
            if info.file_size > MAX_ECOM_FILE_BYTES:
                raise EcomStagingSizeLimitError(
                    f"ZIP member '{clean_member}' exceeds maximum single file size ({MAX_ECOM_FILE_BYTES // (1024 * 1024)} MB)."
                )

            buf = bytearray()
            try:
                with zf.open(info, "r") as member_stream:
                    while True:
                        chunk = member_stream.read(65536)
                        if not chunk:
                            break
                        buf.extend(chunk)
                        total_uncompressed += len(chunk)
                        if len(buf) > MAX_ECOM_FILE_BYTES:
                            raise EcomStagingSizeLimitError(
                                f"ZIP member '{clean_member}' exceeds uncompressed {MAX_ECOM_FILE_BYTES // (1024 * 1024)} MB limit."
                            )
                        if total_uncompressed > MAX_TOTAL_EXTRACTED_BYTES:
                            raise EcomStagingSizeLimitError(
                                f"ZIP archive '{zip_filename}' exceeds total uncompressed {MAX_TOTAL_EXTRACTED_BYTES // (1024 * 1024)} MB limit."
                            )
            except (zipfile.BadZipFile, RuntimeError, EOFError, zlib.error) as exc:
                raise EcomStagingValidationError(f"Failed to read ZIP member '{clean_member}': {exc}") from exc

            if not buf:
                raise EcomStagingValidationError(f"ZIP member '{clean_member}' is empty.")

            leaf_name = _safe_filename(PurePosixPath(clean_member).name)
            unique_label = leaf_name
            if unique_label.lower() in seen_names:
                stem, suf = Path(leaf_name).stem, Path(leaf_name).suffix
                unique_label = f"{stem}_{len(extracted) + 1}{suf}"
            seen_names.add(unique_label.lower())

            raw = bytes(buf)
            extracted.append(
                StagedCsvInput(
                    source_filename=unique_label,
                    archive_member_path=clean_member,
                    raw_bytes=raw,
                    file_sha256=hashlib.sha256(raw).hexdigest(),
                    file_size_bytes=len(raw),
                )
            )

    if not extracted:
        raise EcomStagingValidationError(f"ZIP archive '{zip_filename}' contains no CSV files.")
    return extracted


def collect_staged_csv_inputs(uploaded_items: list[tuple[str, bytes]]) -> tuple[list[StagedCsvInput], str, str]:
    """Expand uploaded CSV and ZIP payloads safely into bounded StagedCsvInput entries and compute bundle SHA-256."""
    if not uploaded_items:
        raise EcomStagingValidationError("At least one CSV or ZIP file is required.")

    staged: list[StagedCsvInput] = []
    bundle_hasher = hashlib.sha256()
    seen_csv_names: set[str] = set()
    zip_count = 0

    for orig_name, raw_bytes in uploaded_items:
        safe_leaf = _safe_filename(orig_name)
        ext = Path(safe_leaf).suffix.lower()
        if not raw_bytes:
            raise EcomStagingValidationError(f"Uploaded file '{safe_leaf}' is empty.")
        if len(raw_bytes) > MAX_ECOM_FILE_BYTES:
            raise EcomStagingSizeLimitError(
                f"Uploaded file '{safe_leaf}' exceeds {MAX_ECOM_FILE_BYTES // (1024 * 1024)} MB limit."
            )

        bundle_hasher.update(safe_leaf.encode("utf-8"))
        bundle_hasher.update(hashlib.sha256(raw_bytes).digest())

        if ext == ".zip":
            zip_count += 1
            for member in safe_extract_zip_csv_members(raw_bytes, zip_filename=safe_leaf):
                lbl = member.source_filename
                if lbl.lower() in seen_csv_names:
                    lbl = f"{Path(lbl).stem}_{len(staged) + 1}.csv"
                seen_csv_names.add(lbl.lower())
                member.source_filename = lbl
                staged.append(member)
        elif ext == ".csv":
            lbl = safe_leaf
            if lbl.lower() in seen_csv_names:
                lbl = f"{Path(lbl).stem}_{len(staged) + 1}.csv"
            seen_csv_names.add(lbl.lower())
            staged.append(
                StagedCsvInput(
                    source_filename=lbl,
                    archive_member_path=None,
                    raw_bytes=raw_bytes,
                    file_sha256=hashlib.sha256(raw_bytes).hexdigest(),
                    file_size_bytes=len(raw_bytes),
                )
            )
        else:
            raise EcomStagingValidationError(
                f"Unsupported file format '{ext}' for '{safe_leaf}'. Supported Stage formats: .csv, .zip."
            )

    if len(staged) > MAX_ZIP_MEMBERS:
        raise EcomStagingSizeLimitError(f"Batch exceeds maximum {MAX_ZIP_MEMBERS} staged CSV files.")

    source_type = "zip_bundle" if zip_count > 0 else ("multi_csv" if len(staged) > 1 else "single_csv")
    return staged, bundle_hasher.hexdigest() if staged else "", source_type


def _decode_csv_text(raw_bytes: bytes, *, filename: str) -> str:
    if b"\x00" in raw_bytes[:4096] or b"\x00" in raw_bytes:
        raise EcomStagingValidationError(f"File '{filename}' appears to be binary or contains null bytes.")
    try:
        return raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        try:
            text = raw_bytes.decode("latin-1")
            return text.lstrip("\ufeff")
        except UnicodeDecodeError as exc:
            raise EcomStagingValidationError(f"Failed to decode CSV text for '{filename}': {exc}") from exc


def _has_unterminated_csv_quote(text_body: str) -> bool:
    in_quotes = False
    pos = text_body.find('"')
    n = len(text_body)
    while pos != -1:
        if in_quotes and pos + 1 < n and text_body[pos + 1] == '"':
            pos = text_body.find('"', pos + 2)
            continue
        in_quotes = not in_quotes
        pos = text_body.find('"', pos + 1)
    return in_quotes


def parse_csv_bytes_strict(raw_bytes: bytes, *, filename: str) -> tuple[list[str], list[dict[str, str]], list[dict[str, Any]]]:
    """Parse CSV text preserving raw strings, validating headers, and isolating ragged-width rows."""
    text_body = _decode_csv_text(raw_bytes, filename=filename)
    if not text_body.strip():
        raise EcomStagingValidationError(f"CSV file '{filename}' is empty.")
    if _has_unterminated_csv_quote(text_body):
        raise EcomStagingValidationError(f"Malformed CSV in '{filename}': unterminated quoted string.")

    reader = csv.reader(io.StringIO(text_body, newline=""))
    try:
        raw_headers = next(reader, None)
    except csv.Error as exc:
        raise EcomStagingValidationError(f"Malformed CSV header in '{filename}': {exc}") from exc

    if not raw_headers or all(not str(h).strip() for h in raw_headers):
        raise EcomStagingValidationError(f"CSV file '{filename}' has no valid column headers.")

    headers = [str(h).lstrip("\ufeff").strip() for h in raw_headers]
    if any(not h for h in headers):
        raise EcomStagingValidationError(f"CSV file '{filename}' contains blank column header name(s).")

    # Disambiguate identical raw header strings for safe dict keying while mapping detects conflicts
    unique_headers: list[str] = []
    counts: dict[str, int] = {}
    for h in headers:
        c = counts.get(h, 0)
        counts[h] = c + 1
        unique_headers.append(h if c == 0 else f"{h}__dup{c + 1}")

    valid_width_rows: list[dict[str, str]] = []
    malformed_rows: list[dict[str, Any]] = []
    expected_len = len(unique_headers)
    data_idx = 0

    try:
        for row_vals in reader:
            data_idx += 1
            if data_idx > MAX_CSV_ROWS:
                raise EcomStagingSizeLimitError(f"CSV '{filename}' exceeds maximum {MAX_CSV_ROWS:,} rows.")
            if not row_vals or all(not str(v).strip() for v in row_vals):
                continue
            if len(row_vals) != expected_len:
                malformed_rows.append(
                    {
                        "row_number": data_idx,
                        "error_stage": "schema",
                        "error_code": "MALFORMED_ROW_WIDTH",
                        "error_message": f"Expected {expected_len} columns, found {len(row_vals)}.",
                        "raw_row": {"_raw_cells": row_vals[:50]},
                    }
                )
                continue
            valid_width_rows.append(dict(zip(unique_headers, row_vals)))
    except csv.Error as exc:
        raise EcomStagingValidationError(f"Malformed CSV record around row {data_idx + 1} in '{filename}': {exc}") from exc

    if not valid_width_rows and not malformed_rows:
        raise EcomStagingValidationError(f"CSV file '{filename}' contains headers but zero data rows.")

    return unique_headers, valid_width_rows, malformed_rows


def iter_csv_chunks_from_path(
    raw_path: Path,
    *,
    filename: str,
    chunk_size: int = 2000,
    allow_empty_data: bool = False,
):
    """Stream CSV header and bounded chunks (up to chunk_size rows) directly from disk with low memory usage."""
    if chunk_size < 1:
        chunk_size = 2000

    # First pass validates encoding, absence of null bytes, and EOF unterminated quotes cleanly by streaming
    has_non_ws = False
    in_quotes = False
    with raw_path.open("rb") as bf:
        sample = bf.read(4096)
        if b"\x00" in sample:
            raise EcomStagingValidationError(f"File '{filename}' appears to be binary or contains null bytes.")

    # Stream character scan in 256 KB blocks so huge files stay flat in RAM
    enc = "utf-8-sig"
    try:
        with raw_path.open("r", encoding="utf-8-sig", newline="") as tf:
            while blk := tf.read(262144):
                if "\x00" in blk:
                    raise EcomStagingValidationError(f"File '{filename}' appears to be binary or contains null bytes.")
                if not has_non_ws and blk.strip():
                    has_non_ws = True
                pos = blk.find('"')
                n = len(blk)
                while pos != -1:
                    if in_quotes and pos + 1 < n and blk[pos + 1] == '"':
                        pos = blk.find('"', pos + 2)
                        continue
                    in_quotes = not in_quotes
                    pos = blk.find('"', pos + 1)
    except UnicodeDecodeError:
        enc = "latin-1"
        has_non_ws = False
        in_quotes = False
        with raw_path.open("r", encoding="latin-1", newline="") as tf:
            while blk := tf.read(262144):
                if "\x00" in blk:
                    raise EcomStagingValidationError(f"File '{filename}' appears to be binary or contains null bytes.")
                if not has_non_ws and blk.strip():
                    has_non_ws = True
                pos = blk.find('"')
                n = len(blk)
                while pos != -1:
                    if in_quotes and pos + 1 < n and blk[pos + 1] == '"':
                        pos = blk.find('"', pos + 2)
                        continue
                    in_quotes = not in_quotes
                    pos = blk.find('"', pos + 1)

    if not has_non_ws:
        raise EcomStagingValidationError(f"CSV file '{filename}' is empty.")
    if in_quotes:
        raise EcomStagingValidationError(f"Malformed CSV in '{filename}': unterminated quoted string.")

    with raw_path.open("r", encoding=enc, newline="") as tf:
        reader = csv.reader(tf)
        try:
            raw_headers = next(reader, None)
        except csv.Error as exc:
            raise EcomStagingValidationError(f"Malformed CSV header in '{filename}': {exc}") from exc

        if not raw_headers or all(not str(h).strip() for h in raw_headers):
            raise EcomStagingValidationError(f"CSV file '{filename}' has no valid column headers.")

        headers = [str(h).lstrip("\ufeff").strip() for h in raw_headers]
        if any(not h for h in headers):
            raise EcomStagingValidationError(f"CSV file '{filename}' contains blank column header name(s).")

        unique_headers: list[str] = []
        counts: dict[str, int] = {}
        for h in headers:
            c = counts.get(h, 0)
            counts[h] = c + 1
            unique_headers.append(h if c == 0 else f"{h}__dup{c + 1}")

        expected_len = len(unique_headers)
        chunk_rows: list[tuple[int, dict[str, str]]] = []
        chunk_malformed: list[dict[str, Any]] = []
        data_idx = 0
        yielded_any = False

        try:
            for row_vals in reader:
                data_idx += 1
                if data_idx > MAX_CSV_ROWS:
                    raise EcomStagingSizeLimitError(f"CSV '{filename}' exceeds maximum {MAX_CSV_ROWS:,} rows.")
                if not row_vals or all(not str(v).strip() for v in row_vals):
                    continue
                if len(row_vals) != expected_len:
                    chunk_malformed.append(
                        {
                            "row_number": data_idx,
                            "error_stage": "schema",
                            "error_code": "MALFORMED_ROW_WIDTH",
                            "error_message": f"Expected {expected_len} columns, found {len(row_vals)}.",
                            "raw_row": {"_raw_cells": row_vals[:50]},
                        }
                    )
                else:
                    chunk_rows.append((data_idx, dict(zip(unique_headers, row_vals))))

                if len(chunk_rows) + len(chunk_malformed) >= chunk_size:
                    yielded_any = True
                    yield unique_headers, chunk_rows, chunk_malformed
                    chunk_rows = []
                    chunk_malformed = []
        except csv.Error as exc:
            raise EcomStagingValidationError(f"Malformed CSV record around row {data_idx + 1} in '{filename}': {exc}") from exc

        if chunk_rows or chunk_malformed:
            yielded_any = True
            yield unique_headers, chunk_rows, chunk_malformed

        if not yielded_any:
            if allow_empty_data:
                yield unique_headers, [], []
                return
            raise EcomStagingValidationError(f"CSV file '{filename}' contains headers but zero data rows.")


def _infer_sample_column_types(headers: list[str], rows: list[dict[str, str]]) -> dict[str, dict[str, Any]]:
    sample = rows[:500]
    info: dict[str, dict[str, Any]] = {}
    for h in headers:
        non_empty = [str(r.get(h, "")).strip() for r in sample if str(r.get(h, "")).strip().lower() not in _EMPTY_SENTINELS]
        missing = len(sample) - len(non_empty)
        inferred = "string"
        if non_empty:
            if all(_try_parse_int(v) is not None for v in non_empty):
                inferred = "integer"
            elif all(_try_parse_decimal(v) is not None for v in non_empty):
                inferred = "decimal"
            elif all(_try_parse_bool(v) is not None for v in non_empty):
                inferred = "boolean"
            elif all(_try_parse_date(v) is not None for v in non_empty):
                inferred = "date"
            elif all(_try_parse_datetime(v) is not None for v in non_empty):
                inferred = "datetime"
        info[h] = {
            "inferred_type": inferred,
            "sample_non_empty": len(non_empty),
            "sample_missing": missing,
            "sample_unique": len(set(non_empty)),
        }
    return info


def _is_empty_val(raw: Any) -> bool:
    if raw is None:
        return True
    return str(raw).strip().lower() in _EMPTY_SENTINELS


def _try_parse_int(raw: str) -> int | None:
    clean = _CURRENCY_CLEAN_RE.sub("", raw.strip())
    if not clean:
        return None
    if re.fullmatch(r"-?\d+", clean):
        return int(clean)
    if re.fullmatch(r"-?\d+\.0+", clean):
        return int(Decimal(clean))
    return None


def _try_parse_decimal(raw: str) -> Decimal | None:
    clean = _CURRENCY_CLEAN_RE.sub("", raw.strip())
    if not clean or clean.lower() in {"nan", "inf", "-inf", "+inf", "infinity", "-infinity"}:
        return None
    try:
        dec = Decimal(clean)
    except (InvalidOperation, ValueError):
        return None
    if not dec.is_finite():
        return None
    return dec


def _try_parse_bool(raw: str) -> bool | None:
    low = raw.strip().lower()
    if low in {"true", "1", "yes", "y"}:
        return True
    if low in {"false", "0", "no", "n"}:
        return False
    return None


def _try_parse_date(raw: str) -> date | None:
    s = raw.strip()
    if not s:
        return None
    for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%d-%m-%Y", "%d/%m/%Y"):
        try:
            return datetime.strptime(s, fmt).date()
        except ValueError:
            continue
    # Try ISO date portion only if strict ISO datetime
    if "T" in s or " " in s:
        dt = _try_parse_datetime(s)
        return dt.date() if dt else None
    return None


def _try_parse_datetime(raw: str) -> datetime | None:
    s = raw.strip()
    if not s:
        return None
    try:
        norm = s[:-1] + "+00:00" if s.endswith("Z") else s
        dt = datetime.fromisoformat(norm)
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%d-%m-%Y %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _normalize_typed_value(field_name: str, field_type: str, raw: str, *, source_header: str = "") -> tuple[Any, str | None]:
    clean = _WHITESPACE_COLLAPSE_RE.sub(" ", raw.strip())
    if field_type == "string":
        if field_name in _CATEGORICAL_DOMAIN_FIELDS:
            if _PURE_NUMERIC_RE.match(clean):
                return None, f"Categorical field '{field_name}' cannot be purely numeric ('{clean}')."
            allowed_cats = _CATEGORICAL_ALLOWED_VALUES.get(field_name)
            if allowed_cats is not None:
                norm_cat = re.sub(r"[\s-]+", "_", clean.lower())
                if norm_cat not in allowed_cats:
                    return None, f"Categorical field '{field_name}' has unrecognized value '{clean}'."
        return clean, None
    if field_type in {"integer", "integer_pos", "integer_nonneg"}:
        val = _try_parse_int(clean)
        if val is None:
            return None, f"Invalid integer value '{clean}' for '{field_name}'."
        if field_type == "integer_pos" and val <= 0:
            return None, f"Field '{field_name}' must be > 0 (got {val})."
        if field_type == "integer_nonneg" and val < 0:
            return None, f"Field '{field_name}' must be >= 0 (got {val})."
        if field_name == "customer_age" and not (0 <= val <= 130):
            return None, f"Field 'customer_age' must be within 0..130 (got {val})."
        return val, None
    if field_type in {"decimal", "decimal_nonneg"}:
        dec = _try_parse_decimal(clean)
        if dec is None:
            return None, f"Invalid decimal amount '{clean}' for '{field_name}'."
        if field_type == "decimal_nonneg" and dec < Decimal("0"):
            return None, f"Field '{field_name}' cannot be negative (got {dec})."
        return str(dec.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)), None
    if field_type == "percent_fraction":
        had_pct = clean.endswith("%")
        num_str = clean[:-1].strip() if had_pct else clean
        dec = _try_parse_decimal(num_str)
        if dec is None:
            return None, f"Invalid percentage '{clean}' for '{field_name}'."
        if dec < Decimal("0") or dec > Decimal("100"):
            return None, f"Percentage '{field_name}' out of 0..100 bounds (got {dec})."
        if had_pct or dec > Decimal("1"):
            dec = dec / Decimal("100")
        return str(dec.quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)), None
    if field_type == "rating_1_5":
        dec = _try_parse_decimal(clean)
        if dec is None or dec < Decimal("1.0") or dec > Decimal("5.0"):
            return None, f"Rating '{clean}' must be a number between 1.0 and 5.0."
        return str(dec.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)), None
    if field_type == "date":
        d = _try_parse_date(clean)
        if d is None:
            return None, f"Invalid calendar date '{clean}' for '{field_name}'."
        return d.isoformat(), None
    if field_type == "datetime":
        dt = _try_parse_datetime(clean)
        if dt is None:
            return None, f"Invalid timestamp '{clean}' for '{field_name}'."
        return dt.isoformat(), None
    if field_type == "boolean":
        b = _try_parse_bool(clean)
        if b is None:
            return None, f"Invalid boolean '{clean}' for '{field_name}'."
        return b, None
    if field_type == "currency":
        cur = clean.upper()
        if not _CURRENCY_CODE_RE.match(cur):
            return None, f"Invalid ISO currency '{clean}'; expected 3 uppercase letters (e.g. INR, USD)."
        return cur, None
    return clean, None


def _infer_currency_from_headers(column_mapping: dict[str, str]) -> str:
    for src_col in column_mapping:
        low = src_col.lower()
        if low.endswith("_usd") or "(usd)" in low:
            return "USD"
        if low.endswith("_eur") or "(eur)" in low:
            return "EUR"
        if low.endswith("_gbp") or "(gbp)" in low:
            return "GBP"
    return "INR"


def _deterministic_composite_key(*parts: str, prefix: str = "k", max_len: int = 180) -> str:
    joined = "::".join(p.strip() for p in parts)
    if len(joined) <= max_len:
        return joined
    digest = hashlib.sha256(joined.encode("utf-8")).hexdigest()
    return f"{prefix}-{digest}"


def _compute_row_hash(payload: dict[str, Any], extra_attributes: dict[str, Any]) -> str:
    canonical = json.dumps({"fields": payload, "extra": extra_attributes}, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


_ORDER_PROVENANCE_FIELDS = (
    "subtotal_amount",
    "discount_amount",
    "net_revenue",
    "tax_amount",
    "shipping_amount",
    "total_amount",
    "cost_amount",
    "profit_amount",
)
_ORDER_ITEM_PROVENANCE_FIELDS = (
    "unit_price",
    "discount_pct",
    "discount_amount",
    "line_gross_amount",
    "line_sales_amount",
    "line_cost_amount",
    "line_profit_amount",
)


def reconcile_entity_financials(
    entity_type: str,
    normalized: dict[str, Any],
) -> tuple[dict[str, str], tuple[str, str, str] | None]:
    """Reconcile derived accounting fields cleanly without silent zeroing or MAX(0) clamping."""
    if entity_type == "orders":
        prov: dict[str, str] = {
            f: ("source" if normalized.get(f) is not None else "missing")
            for f in _ORDER_PROVENANCE_FIELDS
        }

        sub = Decimal(str(normalized["subtotal_amount"])) if normalized.get("subtotal_amount") is not None else None
        disc = Decimal(str(normalized["discount_amount"])) if normalized.get("discount_amount") is not None else None
        net = Decimal(str(normalized["net_revenue"])) if normalized.get("net_revenue") is not None else None
        tax = Decimal(str(normalized["tax_amount"])) if normalized.get("tax_amount") is not None else None
        ship = Decimal(str(normalized["shipping_amount"])) if normalized.get("shipping_amount") is not None else None
        tot = Decimal(str(normalized["total_amount"])) if normalized.get("total_amount") is not None else None

        if sub is not None and disc is not None:
            if disc > sub:
                return prov, (
                    "business_rule",
                    "DISCOUNT_EXCEEDS_SUBTOTAL",
                    f"Order discount_amount ({disc}) exceeds subtotal_amount ({sub}).",
                )
            if net is None:
                net = (sub - disc).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
                normalized["net_revenue"] = str(net)
                prov["net_revenue"] = "derived"
        elif sub is not None and net is not None and disc is None:
            if sub >= net:
                disc = (sub - net).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
                normalized["discount_amount"] = str(disc)
                prov["discount_amount"] = "derived"
        elif net is not None and disc is not None and sub is None:
            sub = (net + disc).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            normalized["subtotal_amount"] = str(sub)
            prov["subtotal_amount"] = "derived"
        elif net is None and tot is not None and tax is not None and ship is not None:
            derived_net = (tot - tax - ship).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            if derived_net < Decimal("0.00"):
                return prov, (
                    "business_rule",
                    "TOTAL_LESS_THAN_TAX_PLUS_SHIPPING",
                    f"Order total_amount ({tot}) is less than tax_amount + shipping_amount ({tax + ship}).",
                )
            net = derived_net
            normalized["net_revenue"] = str(net)
            prov["net_revenue"] = "derived"

        if tot is None and net is not None and tax is not None and ship is not None:
            tot = (net + tax + ship).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            normalized["total_amount"] = str(tot)
            prov["total_amount"] = "derived"

        if normalized.get("profit_amount") is None and net is not None and normalized.get("cost_amount") is not None:
            prof = (net - Decimal(str(normalized["cost_amount"]))).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            normalized["profit_amount"] = str(prof)
            prov["profit_amount"] = "derived"

        return prov, None

    if entity_type == "order_items":
        prov = {
            f: ("source" if normalized.get(f) is not None else "missing")
            for f in _ORDER_ITEM_PROVENANCE_FIELDS
        }
        qty = int(normalized["quantity"])
        up = Decimal(str(normalized["unit_price"]))

        if normalized.get("line_gross_amount") is None:
            gross_dec = (up * qty).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            normalized["line_gross_amount"] = str(gross_dec)
            prov["line_gross_amount"] = "derived"
        else:
            gross_dec = Decimal(str(normalized["line_gross_amount"]))

        disc_amt_raw = normalized.get("discount_amount")
        disc_pct_raw = normalized.get("discount_pct")
        sales_raw = normalized.get("line_sales_amount")

        if disc_amt_raw is not None:
            disc_dec = Decimal(str(disc_amt_raw))
            if disc_dec > gross_dec:
                return prov, (
                    "business_rule",
                    "DISCOUNT_EXCEEDS_GROSS",
                    f"Order item discount_amount ({disc_dec}) exceeds line_gross_amount ({gross_dec}).",
                )
            if disc_pct_raw is None and gross_dec > Decimal("0.00"):
                normalized["discount_pct"] = str((disc_dec / gross_dec).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP))
                prov["discount_pct"] = "derived"
        elif disc_pct_raw is not None:
            dpct = Decimal(str(disc_pct_raw))
            disc_dec = (gross_dec * dpct).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            normalized["discount_amount"] = str(disc_dec)
            prov["discount_amount"] = "derived"
        elif sales_raw is not None:
            sales_dec = Decimal(str(sales_raw))
            if sales_dec <= gross_dec:
                disc_dec = (gross_dec - sales_dec).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
                normalized["discount_amount"] = str(disc_dec)
                prov["discount_amount"] = "derived"
                if gross_dec > Decimal("0.00"):
                    normalized["discount_pct"] = str((disc_dec / gross_dec).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP))
                    prov["discount_pct"] = "derived"

        if normalized.get("line_sales_amount") is None and normalized.get("discount_amount") is not None:
            disc_dec = Decimal(str(normalized["discount_amount"]))
            if disc_dec > gross_dec:
                return prov, (
                    "business_rule",
                    "DISCOUNT_EXCEEDS_GROSS",
                    f"Order item discount_amount ({disc_dec}) exceeds line_gross_amount ({gross_dec}).",
                )
            sales_dec = (gross_dec - disc_dec).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            normalized["line_sales_amount"] = str(sales_dec)
            prov["line_sales_amount"] = "derived"

        if normalized.get("line_profit_amount") is None and normalized.get("line_sales_amount") is not None and normalized.get("line_cost_amount") is not None:
            prof = (Decimal(str(normalized["line_sales_amount"])) - Decimal(str(normalized["line_cost_amount"]))).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            normalized["line_profit_amount"] = str(prof)
            prov["line_profit_amount"] = "derived"

        return prov, None

    return {}, None


def clean_and_normalize_canonical_row(
    *,
    entity_type: str,
    spec,
    field_spec_map: dict[str, Any],
    headers: list[str],
    reverse_map: dict[str, str],
    unknown_columns: list[str],
    inferred_currency: str,
    raw_row: dict[str, str],
    row_idx: int,
    filename: str,
    hydrate_parent_entities: bool,
    seen_keys: set[str],
    seen_order_item_tuples: set[tuple[str, str, int]],
    line_seq_counter: dict[tuple[str, str], int],
) -> dict[str, Any]:
    """Validate, clean, normalize, reconcile financials, detect duplicates, and hash a single CSV row."""
    row_missing_cells = 0
    for h in headers:
        if _is_empty_val(raw_row.get(h)):
            row_missing_cells += 1

    normalized: dict[str, Any] = {}
    row_missing_req: list[str] = []
    row_type_errs: list[tuple[str, str, str]] = []

    for fspec in spec.fields:
        src_col = reverse_map.get(fspec.name)
        raw_val = raw_row.get(src_col) if src_col else None
        if _is_empty_val(raw_val):
            if entity_type == "orders" and fspec.name == "customer_id" and hydrate_parent_entities:
                cust_name = ""
                for cand_h in headers:
                    if cand_h.lower().strip() in {"customer_name", "buyer_name", "full_name"} and not _is_empty_val(raw_row.get(cand_h)):
                        cust_name = str(raw_row[cand_h]).strip()
                        break
                if cust_name:
                    normalized["customer_id"] = _deterministic_composite_key(
                        "cust",
                        hashlib.sha256(cust_name.lower().encode()).hexdigest()[:16],
                        prefix="cust",
                    )
                    continue
            if fspec.required:
                row_missing_req.append(fspec.name)
            continue

        val, err_msg = _normalize_typed_value(fspec.name, fspec.field_type, str(raw_val), source_header=src_col or "")
        if err_msg:
            stage = "cleaning" if "Categorical" in err_msg else "type_cast"
            code = "INVALID_CATEGORICAL_VALUE" if stage == "cleaning" else f"INVALID_{fspec.name.upper()}"
            row_type_errs.append((stage, code, err_msg))
        else:
            normalized[fspec.name] = val

    if "currency" in field_spec_map and "currency" not in normalized:
        normalized["currency"] = inferred_currency

    if entity_type == "order_items" and not row_missing_req and not row_type_errs:
        if "line_number" not in normalized:
            pair = (str(normalized["order_id"]), str(normalized["product_id"]))
            line_seq_counter[pair] = line_seq_counter.get(pair, 0) + 1
            normalized["line_number"] = line_seq_counter[pair]
        if not normalized.get("order_item_id"):
            normalized["order_item_id"] = _deterministic_composite_key(
                str(normalized["order_id"]),
                str(normalized["product_id"]),
                str(normalized["line_number"]),
                prefix="oi",
            )
    elif entity_type == "inventory" and not row_missing_req and not row_type_errs:
        normalized.setdefault("warehouse_code", "DEFAULT")
        if not normalized.get("inventory_id"):
            normalized["inventory_id"] = _deterministic_composite_key(
                str(normalized["product_id"]),
                str(normalized["warehouse_code"]),
                prefix="inv",
            )

    if entity_type == "payments" and normalized.get("transaction_reference") and normalized.get("payment_method"):
        if str(normalized["transaction_reference"]).strip().lower() == str(normalized["payment_method"]).strip().lower():
            row_type_errs.append(
                (
                    "business_rule",
                    "PAYMENT_TXN_EQUALS_METHOD",
                    "transaction_reference must not be inferred from payment_method.",
                )
            )

    pk_val = normalized.get(spec.primary_key)
    bkey = str(pk_val) if pk_val is not None else None

    if row_missing_req:
        return {
            "ok": False,
            "missing_cells": row_missing_cells,
            "is_missing_req": True,
            "is_type_err": False,
            "is_dup": False,
            "error": {
                "row_number": row_idx,
                "business_key": bkey,
                "error_stage": "cleaning",
                "error_code": "MISSING_REQUIRED_FIELD",
                "error_message": f"Missing required field(s): {', '.join(row_missing_req)}.",
                "raw_row": dict(raw_row),
            },
        }

    if row_type_errs:
        stage, code, msg = row_type_errs[0]
        return {
            "ok": False,
            "missing_cells": row_missing_cells,
            "is_missing_req": False,
            "is_type_err": True,
            "is_dup": False,
            "error": {
                "row_number": row_idx,
                "business_key": bkey,
                "error_stage": stage,
                "error_code": code,
                "error_message": msg,
                "raw_row": dict(raw_row),
            },
        }

    fin_provenance, fin_err = reconcile_entity_financials(entity_type, normalized)
    if fin_err is not None:
        stage, code, msg = fin_err
        return {
            "ok": False,
            "missing_cells": row_missing_cells,
            "is_missing_req": False,
            "is_type_err": True,
            "is_dup": False,
            "error": {
                "row_number": row_idx,
                "business_key": bkey,
                "error_stage": stage,
                "error_code": code,
                "error_message": msg,
                "raw_row": dict(raw_row),
            },
        }

    extra_attrs = {
        ucol: (None if _is_empty_val(raw_row.get(ucol)) else str(raw_row.get(ucol)).strip())
        for ucol in unknown_columns
    }

    assert bkey is not None
    if bkey in seen_keys:
        return {
            "ok": False,
            "missing_cells": row_missing_cells,
            "is_missing_req": False,
            "is_type_err": False,
            "is_dup": True,
            "error": {
                "row_number": row_idx,
                "business_key": bkey,
                "error_stage": "duplicate",
                "error_code": "DUPLICATE_BUSINESS_KEY_IN_FILE",
                "error_message": f"Duplicate key '{bkey}' encountered within '{filename}'.",
                "raw_row": dict(raw_row),
            },
        }
    seen_keys.add(bkey)

    if entity_type == "order_items":
        oi_tuple = (str(normalized["order_id"]), str(normalized["product_id"]), int(normalized["line_number"]))
        if oi_tuple in seen_order_item_tuples:
            return {
                "ok": False,
                "missing_cells": row_missing_cells,
                "is_missing_req": False,
                "is_type_err": False,
                "is_dup": True,
                "error": {
                    "row_number": row_idx,
                    "business_key": bkey,
                    "error_stage": "duplicate",
                    "error_code": "DUPLICATE_ORDER_ITEM_TUPLE",
                    "error_message": f"Duplicate (order_id, product_id, line_number) {oi_tuple} within '{filename}'.",
                    "raw_row": dict(raw_row),
                },
            }
        seen_order_item_tuples.add(oi_tuple)

    rhash = _compute_row_hash(normalized, extra_attrs)
    return {
        "ok": True,
        "missing_cells": row_missing_cells,
        "bkey": bkey,
        "row_hash": rhash,
        "normalized": normalized,
        "extra_attributes": extra_attrs,
        "financial_provenance": fin_provenance,
    }


def _can_view_sensitive(principal: AuthenticatedPrincipal | None) -> bool:
    if principal is None:
        return False
    return "view_sensitive_columns" in ROLE_PERMISSIONS.get(principal.role, set())


def _sanitize_raw_row_for_response(raw_row: dict[str, Any], *, allow_sensitive: bool) -> dict[str, Any]:
    if allow_sensitive or not isinstance(raw_row, dict):
        return raw_row
    out: dict[str, Any] = {}
    for k, v in raw_row.items():
        if _SENSITIVE_COL_RE.search(str(k)) and v not in (None, ""):
            out[k] = "[MASKED]"
        else:
            out[k] = v
    return out


def _validate_single_file_validation_only(
    db,
    *,
    staged_file: StagedCsvInput,
    headers: list[str],
    raw_rows: list[dict[str, str]],
    malformed_rows: list[dict[str, Any]],
    mapping_plan: dict[str, Any],
    hydrate_parent_entities: bool,
    projected_parent_keys: dict[str, set[str]],
    storage_backend: LocalFilesystemStorageBackend,
    raw_dir: Path,
) -> dict[str, Any]:
    entity_type = mapping_plan["entity_type"]
    column_mapping: dict[str, str] = mapping_plan["column_mapping"]
    unknown_columns: list[str] = mapping_plan["unknown_columns"]
    inferred_currency = _infer_currency_from_headers(column_mapping)
    col_types = _infer_sample_column_types(headers, raw_rows)

    # Save immutable raw artifact cleanly inside validated raw_upload root
    raw_target = raw_dir / staged_file.source_filename
    storage_backend.save_artifact(raw_target, staged_file.raw_bytes)
    raw_path_str = str(storage_backend.validate_contained_path(raw_target, must_exist=True))

    sample_preview = raw_rows[:10]
    original_row_count = len(raw_rows) + len(malformed_rows)

    # Check previous committed or validated runs with exact same file SHA-256 + entity
    prev_committed = (
        db.query(IngestionFileHistory)
        .filter(
            IngestionFileHistory.file_sha256 == staged_file.file_sha256,
            IngestionFileHistory.entity_type == entity_type,
            IngestionFileHistory.status == "completed",
        )
        .first()
    )
    prev_validated = (
        db.query(IngestionFileHistory)
        .filter(
            IngestionFileHistory.file_sha256 == staged_file.file_sha256,
            IngestionFileHistory.entity_type == entity_type,
            IngestionFileHistory.status == "validated",
        )
        .count()
    )

    if entity_type not in CANONICAL_ENTITY_SPECS or mapping_plan["requires_confirmation"]:
        return {
            "staged_file": staged_file,
            "raw_artifact_path": raw_path_str,
            "entity_type": entity_type,
            "status": "mapping_required",
            "mapping_plan": mapping_plan,
            "sample_column_types": col_types,
            "preview_rows": sample_preview,
            "original_row_count": original_row_count,
            "expected_inserts": 0,
            "expected_updates": 0,
            "unchanged_duplicates": 0,
            "missing_required_fields_count": len(mapping_plan.get("missing_required_fields") or []),
            "type_validation_errors": len(malformed_rows),
            "fk_validation_warnings": 0,
            "estimated_quarantine_rows": len(malformed_rows),
            "missing_cell_count": 0,
            "total_cell_count": original_row_count * max(1, len(headers)),
            "duplicate_row_count": 0,
            "row_errors": malformed_rows,
            "duplicate_file_detected": prev_committed is not None or prev_validated > 0,
            "previously_committed_file_id": prev_committed.file_history_id if prev_committed else None,
            "previously_validated_count": int(prev_validated),
            "quality_scores": {
                "completeness_score": 100.0,
                "validity_score": 0.0 if entity_type == "unknown" else 100.0,
                "uniqueness_score": 100.0,
                "referential_integrity_score": 100.0,
                "overall_quality_score": 0.0 if entity_type == "unknown" else 50.0,
            },
        }

    spec = CANONICAL_ENTITY_SPECS[entity_type]
    field_spec_map = {f.name: f for f in spec.fields}
    reverse_map = {tgt: src for src, tgt in column_mapping.items()}

    row_errors: list[dict[str, Any]] = list(malformed_rows)
    seen_keys: set[str] = set()
    seen_order_item_tuples: set[tuple[str, str, int]] = set()
    line_seq_counter: dict[tuple[str, str], int] = {}
    valid_records: list[tuple[str, str, dict[str, Any]]] = []  # (pk_val, row_hash, normalized)

    missing_cell_count = 0
    total_cell_count = len(raw_rows) * max(1, len(headers))
    missing_req_row_count = 0
    type_err_row_count = len(malformed_rows)
    fk_warn_row_count = 0
    dup_row_count = 0

    for row_idx, raw_row in enumerate(raw_rows, start=1):
        res = clean_and_normalize_canonical_row(
            entity_type=entity_type,
            spec=spec,
            field_spec_map=field_spec_map,
            headers=headers,
            reverse_map=reverse_map,
            unknown_columns=unknown_columns,
            inferred_currency=inferred_currency,
            raw_row=raw_row,
            row_idx=row_idx,
            filename=staged_file.source_filename,
            hydrate_parent_entities=hydrate_parent_entities,
            seen_keys=seen_keys,
            seen_order_item_tuples=seen_order_item_tuples,
            line_seq_counter=line_seq_counter,
        )
        missing_cell_count += res["missing_cells"]
        if not res["ok"]:
            if res["is_missing_req"]:
                missing_req_row_count += 1
            elif res["is_type_err"]:
                type_err_row_count += 1
            elif res["is_dup"]:
                dup_row_count += 1
            row_errors.append(res["error"])
            continue
        valid_records.append((res["bkey"], res["row_hash"], res["normalized"]))

    # Foreign-key validation (checks against DB + earlier tier keys in this multi-file batch!)
    fk_checked_records: list[tuple[str, str]] = []
    if spec.foreign_keys and valid_records:
        existing_parents_cache: dict[str, set[str]] = {}
        for fk in spec.foreign_keys:
            if entity_type == "orders" and fk.parent_entity == "customers" and hydrate_parent_entities:
                continue
            needed_vals = {
                str(norm[fk.local_field])
                for _, _, norm in valid_records
                if norm.get(fk.local_field) not in (None, "")
            }
            if not needed_vals:
                continue
            in_batch = projected_parent_keys.get(fk.parent_entity, set())
            missing_in_batch = needed_vals - in_batch
            found_in_db: set[str] = set()
            if missing_in_batch:
                parent_model = MODEL_BY_ENTITY[fk.parent_entity]
                parent_col = getattr(parent_model, fk.parent_field)
                missing_list = sorted(missing_in_batch)
                for idx in range(0, len(missing_list), _QUERY_CHUNK_SIZE):
                    chunk = missing_list[idx : idx + _QUERY_CHUNK_SIZE]
                    found_in_db.update(str(r[0]) for r in db.query(parent_col).filter(parent_col.in_(chunk)).all())
            existing_parents_cache[fk.local_field] = in_batch | found_in_db

        for row_ordinal, (bkey, rhash, norm) in enumerate(valid_records, start=1):
            fk_failed = None
            for fk in spec.foreign_keys:
                if entity_type == "orders" and fk.parent_entity == "customers" and hydrate_parent_entities:
                    continue
                val = norm.get(fk.local_field)
                if val in (None, ""):
                    continue
                if str(val) not in existing_parents_cache.get(fk.local_field, set()):
                    fk_failed = (fk, str(val))
                    break
            if fk_failed:
                fk_warn_row_count += 1
                fk_spec, missing_fk_val = fk_failed
                row_errors.append(
                    {
                        "row_number": row_ordinal,
                        "business_key": bkey,
                        "error_stage": "fk_referential",
                        "error_code": f"MISSING_PARENT_{fk_spec.parent_entity.upper()}",
                        "error_message": (
                            f"Foreign key '{fk_spec.local_field}={missing_fk_val}' does not exist in "
                            f"'{fk_spec.parent_entity}' table or staged parent files."
                        ),
                        "raw_row": {fk_spec.local_field: missing_fk_val, spec.primary_key: bkey},
                    }
                )
            else:
                fk_checked_records.append((bkey, rhash))
    else:
        fk_checked_records = [(bkey, rhash) for bkey, rhash, _ in valid_records]

    # Record projected parent keys cleanly for downstream tier files in the same bundle
    projected_parent_keys.setdefault(entity_type, set()).update(bkey for bkey, _ in fk_checked_records)

    # Read-only DB comparison (expected_inserts, expected_updates, unchanged_duplicates)
    expected_inserts = 0
    expected_updates = 0
    unchanged_duplicates = 0
    if fk_checked_records:
        target_model = MODEL_BY_ENTITY[entity_type]
        pk_attr = getattr(target_model, spec.primary_key)
        hash_attr = getattr(target_model, "row_hash")
        existing_hashes: dict[str, str] = {}
        keys_only = [bkey for bkey, _ in fk_checked_records]
        for idx in range(0, len(keys_only), _QUERY_CHUNK_SIZE):
            chunk = keys_only[idx : idx + _QUERY_CHUNK_SIZE]
            for pk_val, old_hash in db.query(pk_attr, hash_attr).filter(pk_attr.in_(chunk)).all():
                existing_hashes[str(pk_val)] = str(old_hash)
        for bkey, new_hash in fk_checked_records:
            old_hash = existing_hashes.get(bkey)
            if old_hash is None:
                expected_inserts += 1
            elif old_hash != new_hash:
                expected_updates += 1
            else:
                unchanged_duplicates += 1

    # Compute quality breakdown cleanly
    completeness = round(max(0.0, (1.0 - (missing_cell_count / max(1, total_cell_count))) * 100.0), 2)
    validity = round(max(0.0, (1.0 - ((missing_req_row_count + type_err_row_count) / max(1, original_row_count))) * 100.0), 2)
    uniqueness = round(max(0.0, (1.0 - (dup_row_count / max(1, original_row_count))) * 100.0), 2)
    ri_score = round(max(0.0, (1.0 - (fk_warn_row_count / max(1, original_row_count))) * 100.0), 2)
    overall = round(0.25 * completeness + 0.35 * validity + 0.20 * uniqueness + 0.20 * ri_score, 2)

    estimated_quarantine_rows = missing_req_row_count + type_err_row_count + dup_row_count + fk_warn_row_count

    return {
        "staged_file": staged_file,
        "raw_artifact_path": raw_path_str,
        "entity_type": entity_type,
        "status": "validated",
        "mapping_plan": mapping_plan,
        "sample_column_types": col_types,
        "preview_rows": sample_preview,
        "original_row_count": original_row_count,
        "expected_inserts": expected_inserts,
        "expected_updates": expected_updates,
        "unchanged_duplicates": unchanged_duplicates,
        "missing_required_fields_count": missing_req_row_count,
        "type_validation_errors": type_err_row_count,
        "fk_validation_warnings": fk_warn_row_count,
        "estimated_quarantine_rows": estimated_quarantine_rows,
        "missing_cell_count": missing_cell_count,
        "total_cell_count": total_cell_count,
        "duplicate_row_count": dup_row_count,
        "row_errors": row_errors,
        "duplicate_file_detected": prev_committed is not None or prev_validated > 0,
        "previously_committed_file_id": prev_committed.file_history_id if prev_committed else None,
        "previously_validated_count": int(prev_validated),
        "quality_scores": {
            "completeness_score": completeness,
            "validity_score": validity,
            "uniqueness_score": uniqueness,
            "referential_integrity_score": ri_score,
            "overall_quality_score": overall,
        },
    }


def stage_and_validate_upload_bundle(
    *,
    uploaded_items: list[tuple[str, bytes]],
    principal: AuthenticatedPrincipal | None = None,
    source_type_override: str | None = None,
    hydrate_parent_entities: bool = False,
    file_mapping_overrides: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Stage multiple CSV/ZIP files and execute strict validation_only preview with ZERO canonical table mutations."""
    staged_inputs, bundle_sha256, inferred_source_type = collect_staged_csv_inputs(uploaded_items)
    source_type = (source_type_override or inferred_source_type).strip().lower()
    if source_type not in {"single_csv", "multi_csv", "zip_bundle", "scheduled"}:
        raise EcomStagingValidationError(f"Unsupported source_type '{source_type}'.")

    sync_run_id = f"sync-{uuid4().hex[:14]}"
    uid = principal.user_id if (principal and isinstance(principal.user_id, int)) else None
    actor = principal.reviewer_id if principal else "scheduler"
    allow_sensitive = _can_view_sensitive(principal)

    roots = default_storage_roots()
    backend = LocalFilesystemStorageBackend(list(roots.values()))
    raw_dir = roots["raw_upload"] / "ecom_sync" / sync_run_id
    overrides_by_file = dict(file_mapping_overrides or {})

    db = SessionLocal()
    try:
        # Step 1: Parse headers and detect entity & mapping per file so files can be ordered Topologically!
        prepared: list[tuple[StagedCsvInput, list[str], list[dict[str, str]], list[dict[str, Any]], dict[str, Any]]] = []
        for sf in staged_inputs:
            headers, raw_rows, malformed = parse_csv_bytes_strict(sf.raw_bytes, filename=sf.source_filename)
            f_override = overrides_by_file.get(sf.source_filename, {})
            forced_et = f_override.get("entity_type")
            col_overrides = f_override.get("column_mapping")
            profile_id = f_override.get("profile_id")
            f_hydrate = bool(f_override.get("hydrate_parent_entities", hydrate_parent_entities))

            profile_dict = None
            sig_hash = compute_header_signature_hash(headers)
            if profile_id:
                prof = db.query(SchemaMappingProfile).filter(
                    SchemaMappingProfile.profile_id == profile_id,
                    SchemaMappingProfile.is_active.is_(True),
                ).first()
                if prof is None:
                    raise EcomStagingValidationError(f"Mapping profile '{profile_id}' not found or inactive.")
                profile_dict = {
                    "profile_id": prof.profile_id,
                    "entity_type": prof.entity_type,
                    "column_mappings": dict(prof.column_mappings or {}),
                    "hydrate_parent_entities": bool(prof.hydrate_parent_entities),
                }
            else:
                # Auto-match active saved profile by exact header signature hash when unambiguous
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
                    if "hydrate_parent_entities" not in f_override:
                        f_hydrate = bool(auto_prof.hydrate_parent_entities or f_hydrate)

            plan = build_column_mapping_plan(
                headers=headers,
                filename=sf.source_filename,
                forced_entity_type=forced_et,
                mapping_overrides=col_overrides,
                profile_mapping=profile_dict,
                hydrate_parent_entities=f_hydrate,
            )
            plan["matched_profile_id"] = profile_dict["profile_id"] if profile_dict else None
            plan["hydrate_parent_entities"] = f_hydrate
            prepared.append((sf, headers, raw_rows, malformed, plan))

        # Sort files by canonical parent-before-child tier order
        prepared.sort(key=lambda item: (ENTITY_TIER_RANK.get(item[4]["entity_type"], 99), item[0].source_filename.lower()))

        now = datetime.now(timezone.utc)
        sync_run = EcomSyncRun(
            sync_run_id=sync_run_id,
            source_type=source_type,
            ingest_mode="validation_only",
            status="validating",
            triggered_by_user_id=uid,
            triggered_by_actor=actor,
            upload_filename=staged_inputs[0].source_filename if len(staged_inputs) == 1 else f"{len(staged_inputs)}_files",
            bundle_sha256=bundle_sha256,
            hydrate_parent_entities=bool(hydrate_parent_entities),
            total_files=len(prepared),
            processed_files=0,
            started_at=now,
            created_at=now,
        )
        db.add(sync_run)
        db.flush()

        projected_parent_keys: dict[str, set[str]] = {}
        file_results: list[dict[str, Any]] = []

        for sf, headers, raw_rows, malformed, plan in prepared:
            f_hydrate = bool(plan.get("hydrate_parent_entities", hydrate_parent_entities))
            res = _validate_single_file_validation_only(
                db,
                staged_file=sf,
                headers=headers,
                raw_rows=raw_rows,
                malformed_rows=malformed,
                mapping_plan=plan,
                hydrate_parent_entities=f_hydrate,
                projected_parent_keys=projected_parent_keys,
                storage_backend=backend,
                raw_dir=raw_dir,
            )
            file_results.append(res)

        return _persist_validation_results_and_serialize(
            db,
            sync_run=sync_run,
            file_results=file_results,
            allow_sensitive=allow_sensitive,
        )
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def confirm_sync_run_mapping(
    *,
    sync_run_id: str,
    file_decisions: list[dict[str, Any]],
    hydrate_parent_entities: bool | None = None,
    principal: AuthenticatedPrincipal | None = None,
) -> dict[str, Any]:
    """Apply confirmed entity types / column mappings on an already-staged run and re-validate in validation_only mode."""
    allow_sensitive = _can_view_sensitive(principal)
    decision_map: dict[str, dict[str, Any]] = {
        str(d.get("file_history_id") or "").strip(): dict(d)
        for d in (file_decisions or [])
        if str(d.get("file_history_id") or "").strip()
    }
    if not decision_map:
        raise EcomStagingValidationError("At least one file mapping decision is required.")

    roots = default_storage_roots()
    backend = LocalFilesystemStorageBackend(list(roots.values()))

    db = SessionLocal()
    try:
        sync_run = db.query(EcomSyncRun).filter(EcomSyncRun.sync_run_id == sync_run_id).first()
        if sync_run is None:
            raise EcomStagingNotFoundError(f"Sync run '{sync_run_id}' not found.")
        if sync_run.ingest_mode != "validation_only":
            raise EcomStagingValidationError("Only validation_only staged runs can be re-mapped here.")

        existing_files = (
            db.query(IngestionFileHistory)
            .filter(IngestionFileHistory.sync_run_id == sync_run_id)
            .all()
        )
        if not existing_files:
            raise EcomStagingValidationError(f"No staged files associated with sync run '{sync_run_id}'.")

        raw_dir = roots["raw_upload"] / "ecom_sync" / sync_run_id
        global_hydrate = sync_run.hydrate_parent_entities if hydrate_parent_entities is None else bool(hydrate_parent_entities)
        sync_run.hydrate_parent_entities = global_hydrate

        # Clear prior validation errors & DQ rows for clean re-evaluation
        db.query(IngestionRowError).filter(IngestionRowError.sync_run_id == sync_run_id).delete()
        db.query(DataQualityResult).filter(DataQualityResult.sync_run_id == sync_run_id).delete()
        db.flush()

        prepared: list[tuple[IngestionFileHistory, StagedCsvInput, list[str], list[dict[str, str]], list[dict[str, Any]], dict[str, Any]]] = []
        for fh in existing_files:
            if not fh.raw_artifact_path:
                raise EcomStagingValidationError(f"Staged artifact path missing for file '{fh.file_history_id}'.")
            try:
                safe_path = backend.validate_contained_path(Path(fh.raw_artifact_path), must_exist=True)
            except (StorageSecurityError, FileNotFoundError) as exc:
                raise EcomStagingValidationError(f"Staged file unreadable for '{fh.file_history_id}': {exc}") from exc

            raw_bytes = safe_path.read_bytes()
            sf = StagedCsvInput(
                source_filename=fh.source_filename,
                archive_member_path=None,
                raw_bytes=raw_bytes,
                file_sha256=fh.file_sha256,
                file_size_bytes=len(raw_bytes),
            )
            headers, raw_rows, malformed = parse_csv_bytes_strict(raw_bytes, filename=sf.source_filename)

            dec = decision_map.get(fh.file_history_id, {})
            forced_et = str(dec.get("entity_type") or (fh.entity_type if fh.entity_type != "unknown" else "")).strip().lower() or None
            col_overrides = dec.get("column_mapping") if isinstance(dec.get("column_mapping"), dict) else dict(fh.column_mapping or {})
            f_hydrate = bool(dec.get("hydrate_parent_entities", global_hydrate))

            plan = build_column_mapping_plan(
                headers=headers,
                filename=sf.source_filename,
                forced_entity_type=forced_et,
                mapping_overrides=col_overrides,
                hydrate_parent_entities=f_hydrate,
            )
            plan["hydrate_parent_entities"] = f_hydrate
            plan["matched_profile_id"] = fh.mapping_profile_id

            # Optional reusable profile save inside the explicit confirmation workflow
            save_prof_name = str(dec.get("save_profile_name") or "").strip()
            if save_prof_name and plan["entity_type"] in CANONICAL_ENTITY_SPECS:
                saved = ecom_mapping_service.create_or_update_mapping_profile(
                    profile_name=save_prof_name,
                    entity_type=plan["entity_type"],
                    column_mappings=plan["column_mapping"],
                    headers=headers,
                    hydrate_parent_entities=f_hydrate,
                    principal=principal,
                    db=db,
                )
                plan["matched_profile_id"] = saved["profile_id"]

            prepared.append((fh, sf, headers, raw_rows, malformed, plan))

        prepared.sort(key=lambda item: (ENTITY_TIER_RANK.get(item[5]["entity_type"], 99), item[1].source_filename.lower()))

        projected_parent_keys: dict[str, set[str]] = {}
        file_results: list[dict[str, Any]] = []
        for fh, sf, headers, raw_rows, malformed, plan in prepared:
            f_hydrate = bool(plan.get("hydrate_parent_entities", global_hydrate))
            res = _validate_single_file_validation_only(
                db,
                staged_file=sf,
                headers=headers,
                raw_rows=raw_rows,
                malformed_rows=malformed,
                mapping_plan=plan,
                hydrate_parent_entities=f_hydrate,
                projected_parent_keys=projected_parent_keys,
                storage_backend=backend,
                raw_dir=raw_dir,
            )
            res["existing_fh"] = fh
            file_results.append(res)

        return _persist_validation_results_and_serialize(
            db,
            sync_run=sync_run,
            file_results=file_results,
            allow_sensitive=allow_sensitive,
        )
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def _persist_validation_results_and_serialize(
    db,
    *,
    sync_run: EcomSyncRun,
    file_results: list[dict[str, Any]],
    allow_sensitive: bool,
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    any_mapping_req = any(r["status"] == "mapping_required" for r in file_results)

    tot_rows = sum(r["original_row_count"] for r in file_results)
    tot_ins = sum(r["expected_inserts"] for r in file_results)
    tot_upd = sum(r["expected_updates"] for r in file_results)
    tot_unch = sum(r["unchanged_duplicates"] for r in file_results)
    tot_quar = sum(r["estimated_quarantine_rows"] for r in file_results)
    tot_missing_req = sum(r["missing_required_fields_count"] for r in file_results)
    tot_type_err = sum(r["type_validation_errors"] for r in file_results)
    tot_fk_warn = sum(r["fk_validation_warnings"] for r in file_results)

    serialized_files: list[dict[str, Any]] = []
    for idx, res in enumerate(file_results, start=1):
        sf: StagedCsvInput = res["staged_file"]
        plan: dict[str, Any] = res["mapping_plan"]
        existing_fh: IngestionFileHistory | None = res.get("existing_fh")
        fh_id = existing_fh.file_history_id if existing_fh is not None else f"fh-{uuid4().hex[:14]}"

        if existing_fh is None:
            fh = IngestionFileHistory(
                file_history_id=fh_id,
                sync_run_id=sync_run.sync_run_id,
                entity_type=res["entity_type"],
                source_filename=sf.source_filename,
                file_sha256=sf.file_sha256,
                file_size_bytes=sf.file_size_bytes,
                detection_confidence=float(plan["detection_confidence"]),
                mapping_profile_id=plan.get("matched_profile_id"),
                column_mapping=plan["column_mapping"],
                unknown_columns=plan["unknown_columns"],
                original_row_count=res["original_row_count"],
                inserted_rows=res["expected_inserts"],
                updated_rows=res["expected_updates"],
                unchanged_duplicate_rows=res["unchanged_duplicates"],
                quarantined_rows=res["estimated_quarantine_rows"],
                status=res["status"],
                raw_artifact_path=res["raw_artifact_path"],
                created_at=now,
                completed_at=now if res["status"] == "validated" else None,
            )
            db.add(fh)
        else:
            existing_fh.entity_type = res["entity_type"]
            existing_fh.detection_confidence = float(plan["detection_confidence"])
            existing_fh.mapping_profile_id = plan.get("matched_profile_id")
            existing_fh.column_mapping = plan["column_mapping"]
            existing_fh.unknown_columns = plan["unknown_columns"]
            existing_fh.original_row_count = res["original_row_count"]
            existing_fh.inserted_rows = res["expected_inserts"]
            existing_fh.updated_rows = res["expected_updates"]
            existing_fh.unchanged_duplicate_rows = res["unchanged_duplicates"]
            existing_fh.quarantined_rows = res["estimated_quarantine_rows"]
            existing_fh.status = res["status"]
            existing_fh.completed_at = now if res["status"] == "validated" else None
        db.flush()

        # Persist row errors cleanly in chunks (supports full row-level inspection UI/API)
        err_models = [
            IngestionRowError(
                row_error_id=f"rerr-{uuid4().hex[:14]}",
                file_history_id=fh_id,
                sync_run_id=sync_run.sync_run_id,
                entity_type=res["entity_type"],
                row_number=int(err["row_number"]),
                business_key=err.get("business_key"),
                error_stage=err["error_stage"],
                error_code=err["error_code"],
                error_message=err["error_message"],
                raw_row=dict(err.get("raw_row") or {}),
                resolved=False,
                created_at=now,
            )
            for err in res["row_errors"]
        ]
        if err_models:
            db.bulk_save_objects(err_models)

        qs = res["quality_scores"]
        db.add(
            DataQualityResult(
                dq_result_id=f"dq-{uuid4().hex[:14]}",
                sync_run_id=sync_run.sync_run_id,
                file_history_id=fh_id,
                entity_type=res["entity_type"],
                completeness_score=qs["completeness_score"],
                validity_score=qs["validity_score"],
                uniqueness_score=qs["uniqueness_score"],
                referential_integrity_score=qs["referential_integrity_score"],
                overall_quality_score=qs["overall_quality_score"],
                missing_cell_count=res["missing_cell_count"],
                total_cell_count=res["total_cell_count"],
                duplicate_row_count=res["duplicate_row_count"],
                fk_violation_count=res["fk_validation_warnings"],
                details={
                    "tier_order": idx,
                    "missing_required_fields_count": res["missing_required_fields_count"],
                    "type_validation_errors": res["type_validation_errors"],
                    "estimated_quarantine_rows": res["estimated_quarantine_rows"],
                    "unknown_columns": plan["unknown_columns"],
                    "companion_hydrated_columns": plan.get("companion_hydrated_columns", []),
                    "denormalized_orders_detected": plan.get("denormalized_orders_detected", False),
                    "header_signature_hash": plan.get("header_signature_hash"),
                },
                computed_at=now,
            )
        )

        serialized_files.append(
            {
                "file_history_id": fh_id,
                "tier": ENTITY_TIER_RANK.get(res["entity_type"], 99),
                "source_filename": sf.source_filename,
                "archive_member_path": sf.archive_member_path,
                "file_sha256": sf.file_sha256,
                "file_size_bytes": sf.file_size_bytes,
                "status": res["status"],
                "entity_type": res["entity_type"],
                "detection_confidence": float(plan["detection_confidence"]),
                "matched_profile_id": plan.get("matched_profile_id"),
                "hydrate_parent_entities": bool(plan.get("hydrate_parent_entities", False)),
                "denormalized_orders_detected": bool(plan.get("denormalized_orders_detected", False)),
                "requires_confirmation": bool(plan["requires_confirmation"]),
                "ambiguity_reasons": list(plan["ambiguity_reasons"]),
                "candidates": plan["candidates"],
                "headers": plan["headers"],
                "column_mapping": plan["column_mapping"],
                "unknown_columns": plan["unknown_columns"],
                "companion_hydrated_columns": plan.get("companion_hydrated_columns", []),
                "missing_required_fields": plan["missing_required_fields"],
                "collisions": plan["collisions"],
                "sample_column_types": res["sample_column_types"],
                "preview_rows": [
                    _sanitize_raw_row_for_response(r, allow_sensitive=allow_sensitive)
                    for r in res["preview_rows"]
                ],
                "duplicate_file_detected": res["duplicate_file_detected"],
                "previously_committed_file_id": res["previously_committed_file_id"],
                "previously_validated_count": res["previously_validated_count"],
                "preview": {
                    "original_rows": res["original_row_count"],
                    "expected_inserts": res["expected_inserts"],
                    "expected_updates": res["expected_updates"],
                    "unchanged_duplicates": res["unchanged_duplicates"],
                    "missing_required_fields_count": res["missing_required_fields_count"],
                    "type_validation_errors": res["type_validation_errors"],
                    "fk_validation_warnings": res["fk_validation_warnings"],
                    "unknown_columns_count": len(plan["unknown_columns"]),
                    "unknown_columns": plan["unknown_columns"],
                    "estimated_quarantine_rows": res["estimated_quarantine_rows"],
                },
                "quality": qs,
                "errors_sample": [
                    {
                        "row_number": e["row_number"],
                        "business_key": e.get("business_key"),
                        "error_stage": e["error_stage"],
                        "error_code": e["error_code"],
                        "error_message": e["error_message"],
                        "raw_row": _sanitize_raw_row_for_response(dict(e.get("raw_row") or {}), allow_sensitive=allow_sensitive),
                    }
                    for e in res["row_errors"][:25]
                ],
                "total_row_errors": len(res["row_errors"]),
            }
        )

    sync_run.status = (
        "mapping_required"
        if any_mapping_req
        else ("completed_with_errors" if tot_quar > 0 else "completed")
    )
    sync_run.processed_files = len(serialized_files)
    sync_run.total_rows = tot_rows
    sync_run.inserted_rows = tot_ins
    sync_run.updated_rows = tot_upd
    sync_run.unchanged_rows = tot_unch
    sync_run.quarantined_rows = tot_quar
    sync_run.completed_at = now
    sync_run.summary_payload = {
        "validation_only": True,
        "canonical_mutations_executed": False,
        "requires_confirmation": any_mapping_req,
        "original_rows": tot_rows,
        "expected_inserts": tot_ins,
        "expected_updates": tot_upd,
        "unchanged_duplicates": tot_unch,
        "missing_required_fields_count": tot_missing_req,
        "type_validation_errors": tot_type_err,
        "fk_validation_warnings": tot_fk_warn,
        "unknown_columns_count": sum(len(f["unknown_columns"]) for f in serialized_files),
        "estimated_quarantine_rows": tot_quar,
    }
    db.commit()
    db.refresh(sync_run)

    return {
        "sync_run_id": sync_run.sync_run_id,
        "source_type": sync_run.source_type,
        "ingest_mode": sync_run.ingest_mode,
        "status": sync_run.status,
        "validation_only": True,
        "canonical_mutations_executed": False,
        "requires_confirmation": any_mapping_req,
        "hydrate_parent_entities": bool(sync_run.hydrate_parent_entities),
        "bundle_sha256": sync_run.bundle_sha256,
        "total_files": int(sync_run.total_files),
        "processed_files": int(sync_run.processed_files),
        "preview_summary": dict(sync_run.summary_payload),
        "files": serialized_files,
        "created_at": _iso_utc(sync_run.created_at),
        "completed_at": _iso_utc(sync_run.completed_at),
    }


def list_ecom_sync_runs(*, page: int = 1, page_size: int = 20, status: str | None = None) -> dict[str, Any]:
    db = SessionLocal()
    try:
        q = db.query(EcomSyncRun)
        if status:
            q = q.filter(EcomSyncRun.status == status.strip().lower())
        total = q.count()
        rows = (
            q.order_by(EcomSyncRun.created_at.desc(), EcomSyncRun.id.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
            .all()
        )
        return {
            "total": int(total),
            "page": page,
            "page_size": page_size,
            "items": [
                {
                    "sync_run_id": r.sync_run_id,
                    "source_type": r.source_type,
                    "ingest_mode": r.ingest_mode,
                    "status": r.status,
                    "triggered_by_actor": r.triggered_by_actor,
                    "upload_filename": r.upload_filename,
                    "bundle_sha256": r.bundle_sha256,
                    "hydrate_parent_entities": bool(r.hydrate_parent_entities),
                    "total_files": int(r.total_files),
                    "processed_files": int(r.processed_files),
                    "total_rows": int(r.total_rows),
                    "inserted_rows": int(r.inserted_rows),
                    "updated_rows": int(r.updated_rows),
                    "unchanged_rows": int(r.unchanged_rows),
                    "quarantined_rows": int(r.quarantined_rows),
                    "summary_payload": dict(r.summary_payload or {}),
                    "created_at": _iso_utc(r.created_at),
                    "completed_at": _iso_utc(r.completed_at),
                }
                for r in rows
            ],
        }
    finally:
        db.close()


def get_ecom_sync_run_detail(sync_run_id: str, *, principal: AuthenticatedPrincipal | None = None) -> dict[str, Any]:
    allow_sensitive = _can_view_sensitive(principal)
    db = SessionLocal()
    try:
        sr = db.query(EcomSyncRun).filter(EcomSyncRun.sync_run_id == sync_run_id).first()
        if sr is None:
            raise EcomStagingNotFoundError(f"Sync run '{sync_run_id}' not found.")
        frows = (
            db.query(IngestionFileHistory)
            .filter(IngestionFileHistory.sync_run_id == sync_run_id)
            .order_by(IngestionFileHistory.id.asc())
            .all()
        )
        dq_by_fh = {
            d.file_history_id: d
            for d in db.query(DataQualityResult).filter(DataQualityResult.sync_run_id == sync_run_id).all()
            if d.file_history_id
        }
        files = []
        for fh in frows:
            dq = dq_by_fh.get(fh.file_history_id)
            dq_details = dict(dq.details or {}) if dq else {}
            err_rows = (
                db.query(IngestionRowError)
                .filter(IngestionRowError.file_history_id == fh.file_history_id)
                .order_by(IngestionRowError.row_number.asc())
                .limit(25)
                .all()
            )
            err_total = (
                db.query(IngestionRowError)
                .filter(IngestionRowError.file_history_id == fh.file_history_id)
                .count()
            )
            files.append(
                {
                    "file_history_id": fh.file_history_id,
                    "source_filename": fh.source_filename,
                    "file_sha256": fh.file_sha256,
                    "file_size_bytes": int(fh.file_size_bytes),
                    "status": fh.status,
                    "entity_type": fh.entity_type,
                    "detection_confidence": float(fh.detection_confidence),
                    "mapping_profile_id": fh.mapping_profile_id,
                    "column_mapping": dict(fh.column_mapping or {}),
                    "unknown_columns": list(fh.unknown_columns or []),
                    "preview": {
                        "original_rows": int(fh.original_row_count),
                        "expected_inserts": int(fh.inserted_rows),
                        "expected_updates": int(fh.updated_rows),
                        "unchanged_duplicates": int(fh.unchanged_duplicate_rows),
                        "missing_required_fields_count": int(dq_details.get("missing_required_fields_count", 0)),
                        "type_validation_errors": int(dq_details.get("type_validation_errors", 0)),
                        "fk_validation_warnings": int(dq.fk_violation_count) if dq else 0,
                        "unknown_columns_count": len(fh.unknown_columns or []),
                        "unknown_columns": list(fh.unknown_columns or []),
                        "estimated_quarantine_rows": int(fh.quarantined_rows),
                    },
                    "quality": {
                        "completeness_score": dq.completeness_score if dq else 100.0,
                        "validity_score": dq.validity_score if dq else 100.0,
                        "uniqueness_score": dq.uniqueness_score if dq else 100.0,
                        "referential_integrity_score": dq.referential_integrity_score if dq else 100.0,
                        "overall_quality_score": dq.overall_quality_score if dq else 100.0,
                    },
                    "total_row_errors": int(err_total),
                    "errors_sample": [
                        {
                            "row_number": int(er.row_number),
                            "business_key": er.business_key,
                            "error_stage": er.error_stage,
                            "error_code": er.error_code,
                            "error_message": er.error_message,
                            "raw_row": _sanitize_raw_row_for_response(dict(er.raw_row or {}), allow_sensitive=allow_sensitive),
                        }
                        for er in err_rows
                    ],
                }
            )
        return {
            "sync_run_id": sr.sync_run_id,
            "source_type": sr.source_type,
            "ingest_mode": sr.ingest_mode,
            "status": sr.status,
            "validation_only": sr.ingest_mode == "validation_only",
            "canonical_mutations_executed": False if sr.ingest_mode == "validation_only" else True,
            "hydrate_parent_entities": bool(sr.hydrate_parent_entities),
            "bundle_sha256": sr.bundle_sha256,
            "preview_summary": dict(sr.summary_payload or {}),
            "files": files,
            "created_at": _iso_utc(sr.created_at),
            "completed_at": _iso_utc(sr.completed_at),
        }
    finally:
        db.close()


def list_ecom_sync_run_errors(
    sync_run_id: str,
    *,
    file_history_id: str | None = None,
    error_stage: str | None = None,
    page: int = 1,
    page_size: int = 50,
    principal: AuthenticatedPrincipal | None = None,
) -> dict[str, Any]:
    allow_sensitive = _can_view_sensitive(principal)
    db = SessionLocal()
    try:
        sr = db.query(EcomSyncRun).filter(EcomSyncRun.sync_run_id == sync_run_id).first()
        if sr is None:
            raise EcomStagingNotFoundError(f"Sync run '{sync_run_id}' not found.")
        q = db.query(IngestionRowError).filter(IngestionRowError.sync_run_id == sync_run_id)
        if file_history_id:
            q = q.filter(IngestionRowError.file_history_id == file_history_id)
        if error_stage:
            q = q.filter(IngestionRowError.error_stage == error_stage.strip().lower())
        total = q.count()
        rows = (
            q.order_by(IngestionRowError.file_history_id.asc(), IngestionRowError.row_number.asc(), IngestionRowError.id.asc())
            .offset((page - 1) * page_size)
            .limit(page_size)
            .all()
        )
        return {
            "sync_run_id": sync_run_id,
            "total": int(total),
            "page": page,
            "page_size": page_size,
            "items": [
                {
                    "row_error_id": r.row_error_id,
                    "file_history_id": r.file_history_id,
                    "entity_type": r.entity_type,
                    "row_number": int(r.row_number),
                    "business_key": r.business_key,
                    "error_stage": r.error_stage,
                    "error_code": r.error_code,
                    "error_message": r.error_message,
                    "raw_row": _sanitize_raw_row_for_response(dict(r.raw_row or {}), allow_sensitive=allow_sensitive),
                    "created_at": _iso_utc(r.created_at),
                }
                for r in rows
            ],
        }
    finally:
        db.close()
