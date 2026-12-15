from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import math
from pathlib import Path
import re
from typing import Any
from uuid import uuid4

import pandas as pd
from sqlalchemy.orm import sessionmaker

from app.core.auth import VALID_ROLES, AuthenticatedPrincipal
from app.database import engine
from app.models import (
    CleaningLog,
    CleaningRule,
    Dataset,
    DatasetRecord,
    IngestionBatch,
    QuarantinedRecord,
)
from app.services.data_quality import detect_schema, evaluate_dataframe_quality
from app.services.file_loader import load_dataset
from app.services.storage_backend import LocalFilesystemStorageBackend, default_storage_roots


SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)

VALID_RULE_TYPES = {
    "missing_value",
    "duplicate",
    "type_cast",
    "date_normalize",
    "numeric_normalize",
    "whitespace_text",
    "invalid_category",
    "outlier",
    "schema_mismatch",
    "format_check",
    "referential_integrity",
}
VALID_RULE_MODES = {"deterministic", "approval_required"}
DESTRUCTIVE_RULE_TYPES = {"outlier", "invalid_category", "schema_mismatch"}
DESTRUCTIVE_MISSING_STRATEGIES = {"drop_row", "fill_median", "fill_mode"}

_EMPTY_SENTINELS = {"", "na", "n/a", "null", "none", "nan", "nil", "--"}
_CURRENCY_NUMERIC_RE = re.compile(r"^[\$\u20b9\u20ac\u00a3]?\s*-?\d[\d,]*(?:\.\d+)?$")
_PERCENT_VALUE_RE = re.compile(r"^-?\d[\d,]*(?:\.\d+)?\s*%$")
_CURRENCY_HINT_RE = re.compile(r"(price|revenue|sales|amount|salary|cost|total|fee|margin|discount|balance|budget)", re.I)
_PERCENT_HINT_RE = re.compile(r"(?:^|_)(percent|percentage|pct)(?:$|_)", re.I)
_FRACTION_HINT_RE = re.compile(r"(?:^|_)(pct|ratio|fraction)(?:$|_)", re.I)
_STRICT_NUMERIC_TAIL_RE = re.compile(
    r"(?:^|_)(price|revenue|sales|amount|amt|salary|cost|total|subtotal|fee|margin|discount|balance|budget|profit|inr|usd|eur|gbp|qty|quantity|age|count|percent|percentage|pct)$",
    re.I,
)
_NON_NUMERIC_COL_HINT_RE = re.compile(
    r"(?:^|_)(channel|method|status|mode|category|segment|tier|grade|code|name|owner|manager|rep|center|dept|department|region|state|city|country|currency|label|type|kind|description|desc|reason|note|notes|flag|id)(?:$|_)",
    re.I,
)
_DATE_HINT_RE = re.compile(r"(date|timestamp|_at$|created|updated|time)", re.I)


class CleaningValidationError(ValueError):
    """Raised when cleaning rule configuration or inputs are invalid."""


class CleaningNotFoundError(LookupError):
    """Raised when a cleaning rule or ingestion batch cannot be found."""


class CleaningForbiddenError(PermissionError):
    """Raised when a user lacks permission to access a dataset for cleaning."""


def _to_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _iso_utc(dt: datetime | None) -> str | None:
    utc_dt = _to_utc(dt)
    return utc_dt.isoformat() if utc_dt is not None else None


def _ensure_dataset_role(dataset: Dataset | None, principal: AuthenticatedPrincipal) -> None:
    if dataset is None:
        return
    allowed = [str(r).strip().lower() for r in (dataset.allowed_roles or VALID_ROLES)]
    if principal.role not in allowed:
        raise CleaningForbiddenError(
            f"Role '{principal.role}' is not permitted to access dataset '{dataset.dataset_id}'."
        )


def serialize_cleaning_rule(rule: CleaningRule) -> dict[str, Any]:
    return {
        "rule_id": rule.rule_id,
        "dataset_id": rule.dataset_id,
        "name": rule.name,
        "rule_type": rule.rule_type,
        "target_column": rule.target_column,
        "config": dict(rule.config or {}),
        "mode": rule.mode,
        "enabled": bool(rule.enabled),
        "approved": bool(rule.approved),
        "approved_by": rule.approved_by,
        "approved_at": _iso_utc(rule.approved_at),
        "created_by": rule.created_by,
        "created_at": _iso_utc(rule.created_at),
        "updated_at": _iso_utc(rule.updated_at),
    }


def serialize_cleaning_log(log: CleaningLog) -> dict[str, Any]:
    return {
        "log_id": log.log_id,
        "batch_id": log.batch_id,
        "dataset_id": log.dataset_id,
        "rule_id": log.rule_id,
        "rule_name": log.rule_name,
        "rule_type": log.rule_type,
        "action_status": log.action_status,
        "target_column": log.target_column,
        "before_count": int(log.before_count),
        "after_count": int(log.after_count),
        "records_changed": int(log.records_changed),
        "records_retained": int(log.records_retained),
        "records_quarantined": int(log.records_quarantined),
        "details": dict(log.details or {}),
        "created_by": log.created_by,
        "created_at": _iso_utc(log.created_at),
    }


def create_cleaning_rule(
    *,
    name: str,
    rule_type: str,
    target_column: str | None = None,
    dataset_id: str | None = None,
    config: dict[str, Any] | None = None,
    mode: str | None = None,
    enabled: bool = True,
    principal: AuthenticatedPrincipal,
) -> dict[str, Any]:
    clean_name = (name or "").strip()
    if not clean_name or len(clean_name) > 120:
        raise CleaningValidationError("Rule name must be 1..120 characters.")
    norm_type = (rule_type or "").strip().lower()
    if norm_type not in VALID_RULE_TYPES:
        raise CleaningValidationError(f"Unsupported rule_type '{rule_type}'.")

    cfg = dict(config or {})
    if norm_type == "format_check":
        pattern = cfg.get("pattern")
        if not isinstance(pattern, str) or not pattern or len(pattern) > 256:
            raise CleaningValidationError("format_check rule requires a bounded regex 'pattern' string.")
        try:
            re.compile(pattern)
        except re.error as exc:
            raise CleaningValidationError(f"Invalid regex pattern: {exc}") from exc
    if norm_type == "referential_integrity":
        ref_ds_cfg = str(cfg.get("reference_dataset_id") or "").strip()
        ref_col_cfg = str(cfg.get("reference_column") or "").strip()
        if not ref_ds_cfg or not ref_col_cfg:
            raise CleaningValidationError(
                "referential_integrity rule requires 'reference_dataset_id' and 'reference_column' in config."
            )

    inferred_mode = (mode or "").strip().lower()
    if not inferred_mode:
        if norm_type in DESTRUCTIVE_RULE_TYPES or (
            norm_type == "missing_value" and str(cfg.get("strategy", "")).lower() in DESTRUCTIVE_MISSING_STRATEGIES
        ):
            inferred_mode = "approval_required"
        else:
            inferred_mode = "deterministic"
    if inferred_mode not in VALID_RULE_MODES:
        raise CleaningValidationError(f"Unsupported mode '{mode}'.")

    is_approved = inferred_mode == "deterministic"
    now = datetime.now(timezone.utc)
    db = SessionLocal()
    try:
        if dataset_id:
            ds = db.query(Dataset).filter(Dataset.dataset_id == dataset_id).first()
            if ds is None:
                raise CleaningNotFoundError(f"Dataset not found: {dataset_id}")
            _ensure_dataset_role(ds, principal)
        if norm_type == "referential_integrity":
            ref_ds_id = str(cfg.get("reference_dataset_id") or "").strip()
            ref_ds = db.query(Dataset).filter(Dataset.dataset_id == ref_ds_id).first()
            if ref_ds is None:
                raise CleaningNotFoundError(f"Referenced dataset not found: {ref_ds_id}")
            _ensure_dataset_role(ref_ds, principal)

        rule = CleaningRule(
            rule_id=f"crule-{uuid4().hex[:14]}",
            dataset_id=dataset_id,
            name=clean_name,
            rule_type=norm_type,
            target_column=target_column.strip() if isinstance(target_column, str) and target_column.strip() else None,
            config=cfg,
            mode=inferred_mode,
            enabled=bool(enabled),
            approved=is_approved,
            approved_by=principal.reviewer_id if is_approved else None,
            approved_at=now if is_approved else None,
            created_by=principal.reviewer_id,
            created_at=now,
            updated_at=now,
        )
        db.add(rule)
        db.commit()
        db.refresh(rule)
        return serialize_cleaning_rule(rule)
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def list_cleaning_rules(
    *,
    dataset_id: str | None = None,
    principal: AuthenticatedPrincipal,
) -> dict[str, Any]:
    db = SessionLocal()
    try:
        if dataset_id:
            ds = db.query(Dataset).filter(Dataset.dataset_id == dataset_id).first()
            if ds is None:
                raise CleaningNotFoundError(f"Dataset not found: {dataset_id}")
            _ensure_dataset_role(ds, principal)

        query = db.query(CleaningRule)
        if dataset_id:
            query = query.filter(
                (CleaningRule.dataset_id == dataset_id) | (CleaningRule.dataset_id.is_(None))
            )
        rows = query.order_by(CleaningRule.created_at.desc()).all()
        authorized_ds = {
            d.dataset_id: d for d in db.query(Dataset).all()
        }
        items = []
        for row in rows:
            if row.dataset_id and row.dataset_id in authorized_ds:
                ds_roles = [str(r).strip().lower() for r in (authorized_ds[row.dataset_id].allowed_roles or VALID_ROLES)]
                if principal.role not in ds_roles:
                    continue
            items.append(serialize_cleaning_rule(row))
        return {
            "total": len(items),
            "supported_rule_types": sorted(VALID_RULE_TYPES),
            "rules": items,
        }
    finally:
        db.close()


def approve_cleaning_rule(
    rule_id: str,
    *,
    approved: bool,
    principal: AuthenticatedPrincipal,
) -> dict[str, Any]:
    db = SessionLocal()
    try:
        rule = db.query(CleaningRule).filter(CleaningRule.rule_id == rule_id).first()
        if rule is None:
            raise CleaningNotFoundError(f"Cleaning rule not found: {rule_id}")
        if rule.dataset_id:
            ds = db.query(Dataset).filter(Dataset.dataset_id == rule.dataset_id).first()
            _ensure_dataset_role(ds, principal)

        now = datetime.now(timezone.utc)
        rule.approved = bool(approved)
        rule.approved_by = principal.reviewer_id
        rule.approved_at = now
        rule.updated_at = now
        db.commit()
        db.refresh(rule)
        return serialize_cleaning_rule(rule)
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def _clean_currency_value(val: Any) -> tuple[float | None, bool]:
    if val is None or (isinstance(val, float) and math.isnan(val)):
        return None, False
    if isinstance(val, bool):
        return None, False
    if isinstance(val, (int, float)):
        return (float(val), False) if math.isfinite(float(val)) else (None, False)
    text = str(val).strip()
    if text.lower() in _EMPTY_SENTINELS:
        return None, False
    stripped = re.sub(r"^(?:INR|USD|EUR|GBP)\s+", "", text, flags=re.I).strip()
    stripped = re.sub(r"^[\$\u20b9\u20ac\u00a3]\s*", "", stripped).replace(",", "")
    try:
        num = float(stripped)
        if not math.isfinite(num):
            return None, False
        changed = stripped != text
        return num, changed
    except ValueError:
        return None, False


def _clean_percentage_value(val: Any) -> tuple[float | None, bool, bool]:
    """Parse percentage strings ('15%') and numeric values without treating booleans as numbers."""
    if val is None or (isinstance(val, float) and math.isnan(val)):
        return None, False, False
    if isinstance(val, bool):
        return None, False, False
    if isinstance(val, (int, float)):
        fval = float(val)
        return (fval, False, False) if math.isfinite(fval) else (None, False, False)
    text = str(val).strip()
    if text.lower() in _EMPTY_SENTINELS:
        return None, False, False
    had_pct = text.endswith("%")
    stripped = text[:-1].strip() if had_pct else text
    stripped = stripped.replace(",", "")
    try:
        num = float(stripped)
        if not math.isfinite(num):
            return None, False, False
        return num, had_pct, (had_pct or stripped != text)
    except ValueError:
        return None, False, False


def _detect_percent_scale(
    parsed_rows: list[tuple[float | None, bool, bool]],
    col_name: str,
    explicit_scale: str | None = None,
) -> str:
    """Determine explicit 0_to_1 or 0_to_100 percentage representation for a column."""
    if isinstance(explicit_scale, str):
        norm = explicit_scale.strip().lower()
        if norm in {"0_to_1", "0-1", "fraction", "proportion"}:
            return "0_to_1"
        if norm in {"0_to_100", "0-100", "percent", "percentage"}:
            return "0_to_100"

    plain_nums = [num for num, had_pct, _ in parsed_rows if num is not None and not had_pct]
    gt1_nums = [n for n in plain_nums if abs(n) > 1.0]
    frac_nums = [n for n in plain_nums if 0.0 < abs(n) < 1.0]

    if _FRACTION_HINT_RE.search(col_name):
        # Fractional columns (e.g. *_pct, *_ratio) keep 0_to_1 when fractional numbers exist
        # and isolated outliers > 1 (like 1.5) do not form a majority 0-100 scale.
        if frac_nums and len(gt1_nums) <= len(frac_nums) and not any(abs(n) >= 5.0 for n in gt1_nums):
            return "0_to_1"
        if plain_nums and (len(gt1_nums) / len(plain_nums)) >= 0.5 and any(abs(n) >= 2.0 for n in gt1_nums):
            return "0_to_100"
        if frac_nums:
            return "0_to_1"
        if gt1_nums:
            return "0_to_100"
        return "0_to_1"

    if gt1_nums:
        return "0_to_100"
    if frac_nums:
        return "0_to_1"
    return "0_to_100"


def _sample_non_empty_strings(series: pd.Series, limit: int = 50) -> list[str]:
    out: list[str] = []
    for raw in series.tolist():
        if raw is None or (isinstance(raw, float) and math.isnan(raw)):
            continue
        s = str(raw).strip()
        if s.lower() in _EMPTY_SENTINELS:
            continue
        out.append(s)
        if len(out) >= limit:
            break
    return out


def _is_auto_numeric_candidate(df: pd.DataFrame, col: str) -> tuple[bool, bool]:
    """Return (is_candidate, is_percent_col) while excluding categorical columns like Sales_Channel."""
    non_empty = _sample_non_empty_strings(df[col], limit=50)
    non_numeric_name = bool(_NON_NUMERIC_COL_HINT_RE.search(col))
    pct_name = bool(_PERCENT_HINT_RE.search(col))
    curr_name = bool(_CURRENCY_HINT_RE.search(col))

    pct_sample_hits = sum(1 for s in non_empty if _PERCENT_VALUE_RE.match(s)) if non_empty else 0
    num_sample_hits = (
        sum(1 for s in non_empty if _CURRENCY_NUMERIC_RE.match(s) or _clean_currency_value(s)[0] is not None)
        if non_empty
        else 0
    )

    if non_numeric_name:
        if non_empty and ((num_sample_hits + pct_sample_hits) / len(non_empty)) >= 0.8:
            return True, pct_sample_hits > 0
        return False, False

    is_pct = pct_name or (non_empty and (pct_sample_hits / len(non_empty)) >= 0.5)
    if curr_name or is_pct:
        return True, bool(is_pct)

    if non_empty and num_sample_hits > 0:
        return True, False
    return False, False


def _serialize_cell_json(val: Any) -> Any:
    if val is None:
        return None
    try:
        if pd.isna(val):
            return None
    except Exception:
        pass
    if isinstance(val, (pd.Timestamp, datetime)):
        return val.isoformat()
    if hasattr(val, "item") and callable(val.item):
        try:
            val = val.item()
        except Exception:
            pass
    if isinstance(val, float) and not math.isfinite(val):
        return None
    return val


def _row_to_json_dict(row: pd.Series) -> dict[str, Any]:
    return {str(col): _serialize_cell_json(val) for col, val in row.items()}


def _build_default_rules_snapshot(df: pd.DataFrame) -> list[dict[str, Any]]:
    """Construct built-in deterministic safe cleaning passes for any incoming dataset."""
    return [
        {
            "rule_id": None,
            "name": "builtin_whitespace_text_normalization",
            "rule_type": "whitespace_text",
            "target_column": None,
            "config": {},
            "mode": "deterministic",
            "enabled": True,
            "approved": True,
        },
        {
            "rule_id": None,
            "name": "builtin_currency_numeric_normalization",
            "rule_type": "numeric_normalize",
            "target_column": None,
            "config": {},
            "mode": "deterministic",
            "enabled": True,
            "approved": True,
        },
        {
            "rule_id": None,
            "name": "builtin_date_timestamp_normalization",
            "rule_type": "date_normalize",
            "target_column": None,
            "config": {},
            "mode": "deterministic",
            "enabled": True,
            "approved": True,
        },
        {
            "rule_id": None,
            "name": "builtin_exact_duplicate_isolation",
            "rule_type": "duplicate",
            "target_column": None,
            "config": {},
            "mode": "deterministic",
            "enabled": True,
            "approved": True,
        },
    ]


def _compute_explainable_quality(
    *,
    working_df: pd.DataFrame,
    clean_count: int,
    quarantine_count: int,
    duplicate_count: int,
    schema_issue_count: int,
    format_issue_count: int,
) -> tuple[float, dict[str, Any]]:
    total_rows = int(len(working_df))
    total_cols = int(len(working_df.columns))
    if total_rows == 0 or total_cols == 0:
        return 100.0, {
            "completeness_score": 100.0,
            "validity_score": 100.0,
            "uniqueness_score": 100.0,
            "consistency_score": 100.0,
            "weights": {"completeness": 0.25, "validity": 0.35, "uniqueness": 0.20, "consistency": 0.20},
            "missing_cell_count": 0,
            "missing_value_pct": 0.0,
        }

    total_cells = total_rows * total_cols
    missing_cells = int(working_df.isna().sum().sum())
    missing_pct = round((missing_cells / total_cells) * 100.0, 2)
    completeness = round(max(0.0, 100.0 - missing_pct), 2)
    validity = round((clean_count / total_rows) * 100.0, 2)
    uniqueness = round(max(0.0, (1.0 - (duplicate_count / total_rows)) * 100.0), 2)
    consistency_penalties = min(total_rows, schema_issue_count + format_issue_count)
    consistency = round(max(0.0, (1.0 - (consistency_penalties / total_rows)) * 100.0), 2)

    overall = round(
        0.25 * completeness + 0.35 * validity + 0.20 * uniqueness + 0.20 * consistency,
        2,
    )
    return overall, {
        "completeness_score": completeness,
        "validity_score": validity,
        "uniqueness_score": uniqueness,
        "consistency_score": consistency,
        "weights": {"completeness": 0.25, "validity": 0.35, "uniqueness": 0.20, "consistency": 0.20},
        "missing_cell_count": missing_cells,
        "missing_value_pct": missing_pct,
        "total_cells": total_cells,
        "clean_rows": clean_count,
        "quarantined_rows": quarantine_count,
        "duplicate_rows": duplicate_count,
    }


def evaluate_cleaning_pipeline(
    raw_df: pd.DataFrame,
    *,
    custom_rules: list[CleaningRule] | None = None,
    db=None,
    dataset_name: str = "dataset",
    preview_only: bool = False,
    principal: AuthenticatedPrincipal | None = None,
) -> dict[str, Any]:
    """Execute deterministic & approved cleaning rules safely without mutating raw_df."""
    working = raw_df.copy(deep=True)
    # Normalize column headers consistently while keeping raw_df pristine
    working.columns = [str(c).strip() for c in working.columns]
    total_rows = int(len(working))

    row_reasons: dict[int, list[str]] = {idx: [] for idx in range(total_rows)}
    row_changed_flags: list[bool] = [False] * total_rows
    explicit_drop_flags: list[bool] = [False] * total_rows
    log_entries: list[dict[str, Any]] = []
    awaiting_approval_rules: list[dict[str, Any]] = []
    sample_changes: list[dict[str, Any]] = []
    duplicate_count = 0
    schema_issue_count = 0
    format_issue_count = 0

    def _add_reason(pos: int, reason: str) -> None:
        if reason not in row_reasons[pos]:
            row_reasons[pos].append(reason)

    rules_to_run: list[dict[str, Any]] = _build_default_rules_snapshot(working)
    for r in custom_rules or []:
        if not bool(r.enabled):
            continue
        rules_to_run.append(serialize_cleaning_rule(r))

    for rule in rules_to_run:
        rtype = rule["rule_type"]
        rname = rule["name"]
        tcol = rule.get("target_column")
        cfg = rule.get("config") or {}
        mode = rule.get("mode", "deterministic")
        is_approved = bool(rule.get("approved", False))

        if mode == "approval_required" and not is_approved and not preview_only:
            awaiting_approval_rules.append(rule)
            log_entries.append(
                {
                    "rule_id": rule.get("rule_id"),
                    "rule_name": rname,
                    "rule_type": rtype,
                    "action_status": "awaiting_approval",
                    "target_column": tcol,
                    "before_count": total_rows,
                    "after_count": total_rows,
                    "records_changed": 0,
                    "records_retained": total_rows,
                    "records_quarantined": 0,
                    "details": {"reason": "Ambiguous or destructive transformation requires explicit approval."},
                }
            )
            continue

        changed_in_rule = 0
        quarantined_in_rule = 0
        dropped_in_rule = 0

        if rtype == "whitespace_text":
            cols = [tcol] if tcol and tcol in working.columns else list(working.columns)
            for col in cols:
                s = working[col]
                if not (pd.api.types.is_object_dtype(s) or pd.api.types.is_string_dtype(s)):
                    continue
                new_vals = []
                for pos, raw_val in enumerate(s.tolist()):
                    if raw_val is None or (isinstance(raw_val, float) and math.isnan(raw_val)):
                        new_vals.append(None)
                        continue
                    if isinstance(raw_val, str):
                        trimmed = re.sub(r"\s+", " ", raw_val.strip())
                        norm = None if trimmed.lower() in _EMPTY_SENTINELS else trimmed
                        if norm != raw_val:
                            changed_in_rule += 1
                            row_changed_flags[pos] = True
                            if len(sample_changes) < 25:
                                sample_changes.append({"row_index": pos, "column": col, "before": raw_val, "after": norm, "rule": rname})
                        new_vals.append(norm)
                    else:
                        new_vals.append(raw_val)
                working[col] = pd.Series(new_vals, index=working.index, dtype=object)

        elif rtype == "numeric_normalize":
            percent_scales_applied: dict[str, str] = {}
            if tcol and tcol in working.columns:
                cand_pairs = [
                    (
                        tcol,
                        bool(cfg.get("percent_scale") or cfg.get("is_percentage") or _PERCENT_HINT_RE.search(tcol)),
                    )
                ]
            else:
                cand_pairs = []
                for col in working.columns:
                    is_cand, is_pct = _is_auto_numeric_candidate(working, col)
                    if is_cand:
                        cand_pairs.append((col, is_pct))

            for col, is_pct_col in cand_pairs:
                if col not in working.columns:
                    continue
                vals = working[col].tolist()
                if is_pct_col:
                    raw_pct_entries: list[tuple[int, float | None, bool, bool]] = []
                    bad_positions: list[int] = []
                    non_empty_count = 0
                    valid_count = 0
                    for pos, v in enumerate(vals):
                        if (
                            v is None
                            or (isinstance(v, float) and math.isnan(v))
                            or (isinstance(v, str) and v.strip().lower() in _EMPTY_SENTINELS)
                        ):
                            raw_pct_entries.append((pos, None, False, False))
                            continue
                        non_empty_count += 1
                        num, had_pct, chg = _clean_percentage_value(v)
                        if num is None:
                            raw_pct_entries.append((pos, None, False, False))
                            bad_positions.append(pos)
                        else:
                            valid_count += 1
                            raw_pct_entries.append((pos, num, had_pct, chg))

                    if tcol is None and non_empty_count >= 5 and valid_count == 0 and not _STRICT_NUMERIC_TAIL_RE.search(col):
                        continue

                    pct_scale = _detect_percent_scale(
                        [(n, hp, c) for _, n, hp, c in raw_pct_entries],
                        col,
                        explicit_scale=cfg.get("percent_scale"),
                    )
                    percent_scales_applied[col] = pct_scale
                    max_bound = 1.0 if pct_scale == "0_to_1" else 100.0
                    is_discount_col = "discount" in col.lower()

                    parsed_vals: list[Any] = []
                    out_of_range_positions: list[int] = []
                    for pos, num, had_pct, chg in raw_pct_entries:
                        orig_v = vals[pos]
                        if pos in bad_positions:
                            parsed_vals.append(orig_v)
                            continue
                        if num is None:
                            parsed_vals.append(None)
                            continue
                        norm_val = round(num / 100.0, 6) if (had_pct and pct_scale == "0_to_1") else round(num, 6)
                        if float(int(norm_val)) == norm_val:
                            norm_val = float(norm_val)
                        if (had_pct or chg or isinstance(orig_v, str)) and str(orig_v).strip() != str(norm_val):
                            changed_in_rule += 1
                            row_changed_flags[pos] = True
                            if len(sample_changes) < 25:
                                sample_changes.append(
                                    {"row_index": pos, "column": col, "before": str(orig_v), "after": norm_val, "rule": rname}
                                )
                        if is_discount_col and (norm_val < 0.0 or norm_val > max_bound):
                            out_of_range_positions.append(pos)
                        parsed_vals.append(norm_val)

                    if len(bad_positions) == 0 or tcol == col or _PERCENT_HINT_RE.search(col) or _CURRENCY_HINT_RE.search(col):
                        working[col] = pd.Series(parsed_vals, index=working.index, dtype=object)
                        for pos in bad_positions:
                            _add_reason(pos, f"invalid_numeric:{col}")
                            quarantined_in_rule += 1
                            format_issue_count += 1
                        for pos in out_of_range_positions:
                            _add_reason(pos, f"invalid_percentage:{col}")
                            quarantined_in_rule += 1
                            format_issue_count += 1
                    continue

                vals_curr = vals
                parsed_vals = []
                bad_positions = []
                non_empty_count = 0
                valid_count = 0
                for pos, v in enumerate(vals_curr):
                    if v is None or (isinstance(v, float) and math.isnan(v)) or (isinstance(v, str) and v.strip().lower() in _EMPTY_SENTINELS):
                        parsed_vals.append(None)
                        continue
                    non_empty_count += 1
                    num, changed = _clean_currency_value(v)
                    if num is None:
                        parsed_vals.append(v)
                        bad_positions.append(pos)
                    else:
                        valid_count += 1
                        if changed:
                            changed_in_rule += 1
                            row_changed_flags[pos] = True
                            if len(sample_changes) < 25:
                                sample_changes.append({"row_index": pos, "column": col, "before": str(v), "after": num, "rule": rname})
                        parsed_vals.append(num)
                if (
                    tcol is None
                    and non_empty_count >= 5
                    and valid_count == 0
                    and not _STRICT_NUMERIC_TAIL_RE.search(col)
                ):
                    continue
                is_strict_curr_hint = bool(_CURRENCY_HINT_RE.search(col) and not _NON_NUMERIC_COL_HINT_RE.search(col))
                if len(bad_positions) == 0 or tcol == col or is_strict_curr_hint:
                    working[col] = pd.Series(parsed_vals, index=working.index, dtype=object)
                    for pos in bad_positions:
                        _add_reason(pos, f"invalid_numeric:{col}")
                        quarantined_in_rule += 1
                        format_issue_count += 1

        elif rtype == "date_normalize":
            candidate_cols = (
                [tcol]
                if tcol and tcol in working.columns
                else [col for col in working.columns if _DATE_HINT_RE.search(col)]
            )
            for col in candidate_cols:
                if col not in working.columns:
                    continue
                vals = working[col].tolist()
                norm_vals = []
                for pos, v in enumerate(vals):
                    if v is None or (isinstance(v, float) and math.isnan(v)) or (isinstance(v, str) and v.strip().lower() in _EMPTY_SENTINELS):
                        norm_vals.append(None)
                        continue
                    try:
                        parsed_ts = pd.to_datetime(v, errors="raise")
                        if hasattr(parsed_ts, "hour"):
                            has_time = bool(
                                parsed_ts.hour
                                or parsed_ts.minute
                                or parsed_ts.second
                                or getattr(parsed_ts, "microsecond", 0)
                            )
                            if has_time:
                                ts_val = (
                                    parsed_ts.tz_convert("UTC")
                                    if getattr(parsed_ts, "tzinfo", None) is not None
                                    else parsed_ts
                                )
                                if getattr(ts_val, "microsecond", 0):
                                    iso = ts_val.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                                else:
                                    iso = ts_val.strftime("%Y-%m-%dT%H:%M:%SZ")
                            else:
                                iso = parsed_ts.date().isoformat()
                        else:
                            iso = str(parsed_ts)
                        if str(v) != iso:
                            changed_in_rule += 1
                            row_changed_flags[pos] = True
                            if len(sample_changes) < 25:
                                sample_changes.append({"row_index": pos, "column": col, "before": str(v), "after": iso, "rule": rname})
                        norm_vals.append(iso)
                    except Exception:
                        norm_vals.append(v)
                        _add_reason(pos, f"invalid_date:{col}")
                        quarantined_in_rule += 1
                        format_issue_count += 1
                working[col] = pd.Series(norm_vals, index=working.index, dtype=object)

        elif rtype == "type_cast" and tcol and tcol in working.columns:
            target_type = str(cfg.get("target_type", "float")).lower()
            vals = working[tcol].tolist()
            casted = []
            for pos, v in enumerate(vals):
                if v is None or (isinstance(v, float) and math.isnan(v)):
                    casted.append(None)
                    continue
                try:
                    if target_type == "int":
                        nv = int(float(str(v).replace(",", "")))
                    elif target_type == "float":
                        nv = float(str(v).replace(",", ""))
                    elif target_type == "bool":
                        sv = str(v).strip().lower()
                        if sv in {"true", "1", "yes"}:
                            nv = True
                        elif sv in {"false", "0", "no"}:
                            nv = False
                        else:
                            raise ValueError("Invalid boolean")
                    else:
                        nv = str(v)
                    if nv != v:
                        changed_in_rule += 1
                        row_changed_flags[pos] = True
                    casted.append(nv)
                except Exception:
                    casted.append(v)
                    _add_reason(pos, f"invalid_type:{tcol}:{target_type}")
                    quarantined_in_rule += 1
                    format_issue_count += 1
            working[tcol] = pd.Series(casted, index=working.index, dtype=object)

        elif rtype == "duplicate":
            subset = cfg.get("subset")
            if isinstance(subset, list) and all(c in working.columns for c in subset) and subset:
                dup_mask = working.duplicated(subset=subset, keep="first")
            else:
                dup_mask = working.duplicated(keep="first")
            for pos, is_dup in enumerate(dup_mask.tolist()):
                if is_dup:
                    _add_reason(pos, "duplicate_record")
                    quarantined_in_rule += 1
                    duplicate_count += 1

        elif rtype == "missing_value":
            strategy = str(cfg.get("strategy", "quarantine_row")).lower()
            cols = [tcol] if tcol and tcol in working.columns else list(working.columns)
            for col in cols:
                series = working[col]
                na_mask = series.isna()
                if strategy == "fill_constant":
                    fill_val = cfg.get("fill_value", "unknown")
                    for pos, is_na in enumerate(na_mask.tolist()):
                        if is_na:
                            changed_in_rule += 1
                            row_changed_flags[pos] = True
                            working.iat[pos, working.columns.get_loc(col)] = fill_val
                elif strategy == "fill_median":
                    num_ser = pd.to_numeric(series, errors="coerce")
                    med = float(num_ser.median()) if num_ser.notna().any() else None
                    if med is not None:
                        for pos, is_na in enumerate(na_mask.tolist()):
                            if is_na:
                                changed_in_rule += 1
                                row_changed_flags[pos] = True
                                working.iat[pos, working.columns.get_loc(col)] = round(med, 4)
                elif strategy == "fill_mode":
                    non_na = series.dropna()
                    mode_val = non_na.mode().iloc[0] if not non_na.empty else None
                    if mode_val is not None:
                        for pos, is_na in enumerate(na_mask.tolist()):
                            if is_na:
                                changed_in_rule += 1
                                row_changed_flags[pos] = True
                                working.iat[pos, working.columns.get_loc(col)] = mode_val
                elif strategy == "drop_row":
                    for pos, is_na in enumerate(na_mask.tolist()):
                        if is_na:
                            explicit_drop_flags[pos] = True
                            _add_reason(pos, f"missing_value:{col}")
                            dropped_in_rule += 1
                else:
                    for pos, is_na in enumerate(na_mask.tolist()):
                        if is_na:
                            _add_reason(pos, f"missing_value:{col}")
                            quarantined_in_rule += 1

        elif rtype == "invalid_category" and tcol and tcol in working.columns:
            allowed = cfg.get("allowed_values") or []
            case_norm = bool(cfg.get("case_insensitive", True))
            allowed_map = {str(v).strip().lower(): v for v in allowed} if case_norm else {str(v): v for v in allowed}
            for pos, raw_val in enumerate(working[tcol].tolist()):
                if raw_val is None or (isinstance(raw_val, float) and math.isnan(raw_val)):
                    continue
                key = str(raw_val).strip().lower() if case_norm else str(raw_val)
                if allowed and key not in allowed_map:
                    _add_reason(pos, f"invalid_category:{tcol}")
                    quarantined_in_rule += 1
                    format_issue_count += 1
                elif allowed and allowed_map[key] != raw_val:
                    working.iat[pos, working.columns.get_loc(tcol)] = allowed_map[key]
                    changed_in_rule += 1
                    row_changed_flags[pos] = True

        elif rtype == "outlier" and tcol and tcol in working.columns:
            num_ser = pd.to_numeric(working[tcol], errors="coerce")
            valid_nums = num_ser.dropna()
            if len(valid_nums) >= 4:
                method = str(cfg.get("method", "iqr")).lower()
                action = str(cfg.get("action", "quarantine")).lower()
                if method == "zscore":
                    std = float(valid_nums.std(ddof=0)) or 0.0
                    mean = float(valid_nums.mean())
                    thr = float(cfg.get("threshold", 3.0))
                    low, high = mean - thr * std, mean + thr * std
                else:
                    q1 = float(valid_nums.quantile(0.25))
                    q3 = float(valid_nums.quantile(0.75))
                    iqr = q3 - q1
                    k = float(cfg.get("threshold", 1.5))
                    low, high = q1 - k * iqr, q3 + k * iqr
                for pos, num_val in enumerate(num_ser.tolist()):
                    if pd.isna(num_val):
                        continue
                    if num_val < low or num_val > high:
                        if action == "cap_winsorize":
                            capped = low if num_val < low else high
                            working.iat[pos, working.columns.get_loc(tcol)] = round(float(capped), 4)
                            changed_in_rule += 1
                            row_changed_flags[pos] = True
                        elif action == "quarantine":
                            _add_reason(pos, f"outlier:{tcol}")
                            quarantined_in_rule += 1

        elif rtype == "format_check" and tcol and tcol in working.columns:
            pattern = re.compile(str(cfg["pattern"]))
            for pos, raw_val in enumerate(working[tcol].tolist()):
                if raw_val is None or (isinstance(raw_val, float) and math.isnan(raw_val)):
                    continue
                if not pattern.fullmatch(str(raw_val).strip()):
                    _add_reason(pos, f"format_mismatch:{tcol}")
                    quarantined_in_rule += 1
                    format_issue_count += 1

        elif rtype == "schema_mismatch":
            req_cols = [str(c).strip() for c in (cfg.get("required_columns") or []) if str(c).strip()]
            missing_req = [c for c in req_cols if c not in working.columns]
            if missing_req:
                schema_issue_count += total_rows
                for pos in range(total_rows):
                    _add_reason(pos, f"schema_missing_columns:{','.join(missing_req)}")
                    quarantined_in_rule += 1

        elif rtype == "referential_integrity" and tcol and tcol in working.columns and db is not None:
            ref_ds = str(cfg.get("reference_dataset_id", "")).strip()
            ref_col = str(cfg.get("reference_column", "")).strip()
            if ref_ds and ref_col:
                ref_dataset = db.query(Dataset).filter(Dataset.dataset_id == ref_ds).first()
                if ref_dataset is not None and principal is not None:
                    _ensure_dataset_role(ref_dataset, principal)
                if ref_dataset is not None:
                    ref_rows = (
                        db.query(DatasetRecord.row_data)
                        .filter(DatasetRecord.dataset_id == ref_ds)
                        .limit(10000)
                        .all()
                    )
                    valid_refs = {
                        str((r[0] or {}).get(ref_col)).strip()
                        for r in ref_rows
                        if isinstance(r[0], dict) and r[0].get(ref_col) is not None
                    }
                    for pos, raw_val in enumerate(working[tcol].tolist()):
                        if raw_val is None or (isinstance(raw_val, float) and math.isnan(raw_val)):
                            continue
                        if str(raw_val).strip() not in valid_refs:
                            _add_reason(pos, f"referential_integrity:{tcol}->{ref_ds}.{ref_col}")
                            quarantined_in_rule += 1

        status_label = "previewed" if preview_only else "applied"
        q_cnt_now = sum(1 for reasons in row_reasons.values() if reasons)
        log_entries.append(
            {
                "rule_id": rule.get("rule_id"),
                "rule_name": rname,
                "rule_type": rtype,
                "action_status": status_label,
                "target_column": tcol,
                "before_count": total_rows,
                "after_count": max(0, total_rows - q_cnt_now),
                "records_changed": int(changed_in_rule),
                "records_retained": max(0, total_rows - q_cnt_now),
                "records_quarantined": int(quarantined_in_rule + dropped_in_rule),
                "details": {
                    "mode": mode,
                    "approved": is_approved,
                    "sample_changes": sample_changes[:10],
                    **({"percent_scales": percent_scales_applied} if rtype == "numeric_normalize" and percent_scales_applied else {}),
                },
            }
        )

    # Also apply schema-aware domain validation cleanly via existing data_quality module
    domain_eval = evaluate_dataframe_quality(working, dataset_name=dataset_name)
    for issue_name, positions in domain_eval.get("issue_row_indices", {}).items():
        if issue_name in {"duplicate_rows", "rows_with_missing_values"} and domain_eval["report"]["schema"].startswith(("generic", "partial_")):
            # Missing optional text on generic datasets is flagged as warning unless missing_value rule configured
            continue
        for pos in positions:
            if 0 <= pos < total_rows:
                _add_reason(pos, f"domain:{issue_name}")
                if issue_name.startswith("duplicate") and duplicate_count == 0:
                    duplicate_count += 1

    # Missing cell / required-row check fallback on any schema so zero bad rows leak silently
    schema_info = detect_schema(working)
    clean_indices = [pos for pos in range(total_rows) if not row_reasons[pos] and not explicit_drop_flags[pos]]
    quarantine_indices = [pos for pos in range(total_rows) if row_reasons[pos] or explicit_drop_flags[pos]]

    clean_df = working.iloc[clean_indices].copy() if clean_indices else working.iloc[0:0].copy()
    quarantine_df = raw_df.iloc[quarantine_indices].copy() if quarantine_indices else raw_df.iloc[0:0].copy()
    if quarantine_indices:
        quarantine_df["quarantine_reasons"] = ["; ".join(row_reasons[i]) for i in quarantine_indices]

    quarantine_payload = [
        {
            "row_index": int(pos),
            "raw_data": _row_to_json_dict(raw_df.iloc[pos]),
            "quarantine_reasons": list(row_reasons[pos]),
            "severity": "high" if len(row_reasons[pos]) > 1 or any("invalid_" in r for r in row_reasons[pos]) else "medium",
        }
        for pos in quarantine_indices
    ]

    changed_total = sum(1 for flag in row_changed_flags if flag)
    issue_counts: dict[str, int] = {}
    for reasons in row_reasons.values():
        for reason in reasons:
            issue_counts[reason] = issue_counts.get(reason, 0) + 1
    quality_score, quality_breakdown = _compute_explainable_quality(
        working_df=working,
        clean_count=len(clean_indices),
        quarantine_count=len(quarantine_indices),
        duplicate_count=duplicate_count,
        schema_issue_count=schema_issue_count,
        format_issue_count=format_issue_count,
    )

    return {
        "schema_info": schema_info,
        "working_df": working,
        "clean_df": clean_df,
        "quarantine_df": quarantine_df,
        "quarantine_records": quarantine_payload,
        "issue_counts": issue_counts,
        "log_entries": log_entries,
        "awaiting_approval_rules": awaiting_approval_rules,
        "sample_changes": sample_changes,
        "before_count": total_rows,
        "after_count": len(clean_indices),
        "records_changed": changed_total,
        "records_retained": len(clean_indices),
        "records_quarantined": len(quarantine_indices),
        "duplicate_rows": duplicate_count,
        "quality_score": quality_score,
        "quality_breakdown": quality_breakdown,
    }


def _load_batch_raw_df(batch: IngestionBatch) -> pd.DataFrame:
    if not batch.raw_artifact_path:
        raise CleaningValidationError(f"Batch '{batch.batch_id}' has no preserved raw artifact.")
    backend = LocalFilesystemStorageBackend(list(default_storage_roots().values()))
    resolved = backend.validate_contained_path(Path(batch.raw_artifact_path), must_exist=True)
    actual_sha = hashlib.sha256(resolved.read_bytes()).hexdigest()
    if batch.raw_sha256 and actual_sha != batch.raw_sha256:
        raise CleaningValidationError("Raw batch artifact checksum verification failed.")
    return load_dataset(str(resolved))


def preview_batch_cleaning(batch_id: str, *, principal: AuthenticatedPrincipal) -> dict[str, Any]:
    """Dry-run cleaning transformations on an immutable raw batch without modifying clean/raw data."""
    db = SessionLocal()
    try:
        batch = db.query(IngestionBatch).filter(IngestionBatch.batch_id == batch_id).first()
        if batch is None:
            raise CleaningNotFoundError(f"Ingestion batch not found: {batch_id}")
        ds = db.query(Dataset).filter(Dataset.dataset_id == batch.dataset_id).first()
        _ensure_dataset_role(ds, principal)

        raw_df = _load_batch_raw_df(batch)
        rules = (
            db.query(CleaningRule)
            .filter(
                CleaningRule.enabled.is_(True),
                (CleaningRule.dataset_id == batch.dataset_id) | (CleaningRule.dataset_id.is_(None)),
            )
            .order_by(CleaningRule.created_at.asc())
            .all()
        )
        res = evaluate_cleaning_pipeline(
            raw_df,
            custom_rules=rules,
            db=db,
            dataset_name=batch.original_filename,
            preview_only=True,
            principal=principal,
        )

        now = datetime.now(timezone.utc)
        for entry in res["log_entries"]:
            db.add(
                CleaningLog(
                    log_id=f"clog-{uuid4().hex[:14]}",
                    batch_id=batch.batch_id,
                    dataset_id=batch.dataset_id,
                    rule_id=entry.get("rule_id"),
                    rule_name=entry["rule_name"],
                    rule_type=entry["rule_type"],
                    action_status="previewed",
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
            )
        db.commit()

        return {
            "batch_id": batch.batch_id,
            "dataset_id": batch.dataset_id,
            "preview_only": True,
            "before_count": res["before_count"],
            "after_count": res["after_count"],
            "records_changed": res["records_changed"],
            "records_retained": res["records_retained"],
            "records_quarantined": res["records_quarantined"],
            "quality_score": res["quality_score"],
            "quality_breakdown": res["quality_breakdown"],
            "sample_changes": res["sample_changes"][:20],
            "unapproved_rules": [
                serialize_cleaning_rule(r)
                for r in rules
                if r.mode == "approval_required" and not r.approved
            ],
            "rule_steps": res["log_entries"],
        }
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def apply_batch_cleaning(batch_id: str, *, principal: AuthenticatedPrincipal) -> dict[str, Any]:
    """Re-apply deterministic + explicitly approved cleaning rules cleanly from immutable raw data."""
    from app.services import bi_ingestion_service

    return bi_ingestion_service.reprocess_batch_from_raw(batch_id=batch_id, principal=principal)


def get_batch_cleaning_logs(batch_id: str, *, principal: AuthenticatedPrincipal) -> dict[str, Any]:
    db = SessionLocal()
    try:
        batch = db.query(IngestionBatch).filter(IngestionBatch.batch_id == batch_id).first()
        if batch is None:
            raise CleaningNotFoundError(f"Ingestion batch not found: {batch_id}")
        ds = db.query(Dataset).filter(Dataset.dataset_id == batch.dataset_id).first()
        _ensure_dataset_role(ds, principal)

        logs = (
            db.query(CleaningLog)
            .filter(CleaningLog.batch_id == batch_id)
            .order_by(CleaningLog.created_at.asc(), CleaningLog.id.asc())
            .all()
        )
        return {
            "batch_id": batch.batch_id,
            "dataset_id": batch.dataset_id,
            "before_count": int(batch.total_rows),
            "after_count": int(batch.clean_rows),
            "records_changed": int((batch.cleaning_summary or {}).get("records_changed", 0)),
            "records_retained": int(batch.clean_rows),
            "records_quarantined": int(batch.quarantined_rows),
            "quality_score": batch.quality_score,
            "quality_breakdown": dict(batch.quality_breakdown or {}),
            "logs": [serialize_cleaning_log(l) for l in logs],
        }
    finally:
        db.close()


def list_batch_quarantine_records(
    batch_id: str,
    *,
    principal: AuthenticatedPrincipal,
    page: int = 1,
    page_size: int = 50,
) -> dict[str, Any]:
    db = SessionLocal()
    try:
        batch = db.query(IngestionBatch).filter(IngestionBatch.batch_id == batch_id).first()
        if batch is None:
            raise CleaningNotFoundError(f"Ingestion batch not found: {batch_id}")
        ds = db.query(Dataset).filter(Dataset.dataset_id == batch.dataset_id).first()
        _ensure_dataset_role(ds, principal)

        eff_page = max(1, int(page))
        eff_size = max(1, min(int(page_size), 200))
        q = db.query(QuarantinedRecord).filter(QuarantinedRecord.batch_id == batch_id)
        total = q.count()
        rows = (
            q.order_by(QuarantinedRecord.row_index.asc())
            .offset((eff_page - 1) * eff_size)
            .limit(eff_size)
            .all()
        )
        return {
            "batch_id": batch.batch_id,
            "dataset_id": batch.dataset_id,
            "total": total,
            "page": eff_page,
            "page_size": eff_size,
            "items": [
                {
                    "row_index": r.row_index,
                    "raw_data": dict(r.raw_data or {}),
                    "quarantine_reasons": list(r.quarantine_reasons or []),
                    "severity": r.severity,
                    "resolved": bool(r.resolved),
                    "created_at": _iso_utc(r.created_at),
                }
                for r in rows
            ],
        }
    finally:
        db.close()
