from __future__ import annotations

from datetime import date, datetime
import hashlib
import math
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from app.models import DataOpsRun
from app.services import approval_workflow
from app.services.file_loader import SUPPORTED_FORMATS, load_dataset
from app.services.remediation_planner import (
    RemediationPlanEligibilityError,
    RemediationPlanMissingRecommendationError,
    RemediationPlanNotFoundError,
    generate_remediation_plan_for_approval,
)


BASE_DIR = Path(__file__).resolve().parents[2]
DEFAULT_ALLOWED_DATA_DIRS = (
    BASE_DIR / "data" / "raw",
    BASE_DIR / "data" / "uploads",
)

DEFAULT_MAX_CHANGED_ROWS = 50
DEFAULT_MAX_CHANGED_CELLS = 200
DEFAULT_MAX_PREVIEW_RECORDS = 10_000
DEFAULT_MAX_FILE_SIZE_BYTES = 25 * 1024 * 1024

_NATURAL_ID_CANDIDATES = ("order_id", "employee_id")


class ArtifactSecurityError(Exception):
    """Raised when an artifact path fails directory/traversal validation."""


def _to_json_safe(value: Any) -> Any:
    if value is None:
        return None
    try:
        if pd.isna(value):
            return None
    except (TypeError, ValueError):
        pass
    if isinstance(value, (bool, np.bool_)):
        return bool(value)
    if isinstance(value, (int, np.integer)):
        return int(value)
    if isinstance(value, (float, np.floating)):
        num = float(value)
        if math.isnan(num) or math.isinf(num):
            return None
        if num.is_integer():
            return int(num)
        return num
    if isinstance(value, (pd.Timestamp, datetime, date)):
        return value.isoformat()
    if isinstance(value, str):
        return value
    return str(value)


def _values_equal(left: Any, right: Any) -> bool:
    """Compare two cell values while treating matching nulls as unchanged."""
    left_na = False
    right_na = False
    try:
        left_na = bool(pd.isna(left))
    except (TypeError, ValueError):
        pass
    try:
        right_na = bool(pd.isna(right))
    except (TypeError, ValueError):
        pass

    if left_na and right_na:
        return True
    if left_na != right_na:
        return False

    if isinstance(left, (bool, np.bool_)) or isinstance(right, (bool, np.bool_)):
        return type(bool(left)) is type(bool(right)) and bool(left) == bool(right) and (
            isinstance(left, (bool, np.bool_)) and isinstance(right, (bool, np.bool_))
        )

    if isinstance(left, (int, float, np.integer, np.floating)) and isinstance(
        right, (int, float, np.integer, np.floating)
    ):
        return float(left) == float(right)

    return left == right


def _deterministic_preview_id(plan_id: str, approval_id: str, artifact_marker: str) -> str:
    seed = f"{plan_id}|{approval_id}|{artifact_marker}"
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:24]
    return f"prev-{digest}"


def _extract_source_artifact_metadata(run_result: Any) -> dict[str, Any] | None:
    if not isinstance(run_result, dict):
        return None

    direct = run_result.get("source_artifact")
    if isinstance(direct, dict):
        return direct

    quality_report = (run_result.get("quality") or {}).get("report")
    if isinstance(quality_report, dict):
        nested = quality_report.get("source_artifact")
        if isinstance(nested, dict):
            return nested

    return None


def _resolve_trusted_artifact(
    *,
    run_id: str,
    dataset: str,
    run_result: Any,
    allowed_data_dirs: tuple[Path, ...],
    max_file_size_bytes: int,
) -> tuple[Path | None, str | None, str | None]:
    """Resolve and validate the original source artifact path from trusted metadata."""
    meta = _extract_source_artifact_metadata(run_result)
    if not meta:
        return (
            None,
            "source_artifact_unavailable",
            (
                "Original source artifact metadata is unavailable for this run "
                "(temporary uploads are deleted after pipeline execution)."
            ),
        )

    raw_path = meta.get("path")
    if not isinstance(raw_path, str) or not raw_path.strip():
        return (
            None,
            "source_artifact_unavailable",
            "Source artifact metadata does not contain a valid file path.",
        )

    # Verify metadata belongs to the intended DataOps run and dataset
    meta_run_id = meta.get("run_id")
    if meta_run_id is not None and str(meta_run_id) != run_id:
        raise ArtifactSecurityError("Source artifact metadata run_id mismatch.")

    meta_dataset = meta.get("dataset")
    if meta_dataset is not None and str(meta_dataset) != dataset:
        raise ArtifactSecurityError("Source artifact metadata dataset mismatch.")

    candidate = Path(raw_path.strip())
    if ".." in candidate.parts:
        raise ArtifactSecurityError("Path traversal segments are not permitted.")

    if not candidate.is_absolute():
        candidate = (BASE_DIR / candidate).resolve()
    else:
        candidate = candidate.resolve()

    approved_roots = [root.resolve() for root in allowed_data_dirs]
    if not any(candidate.is_relative_to(root) for root in approved_roots):
        raise ArtifactSecurityError(
            "Resolved source artifact path is outside approved project data directories."
        )

    if not candidate.exists() or not candidate.is_file():
        return (
            None,
            "source_artifact_unavailable",
            "Original source artifact no longer exists on disk.",
        )

    if candidate.suffix.lower() not in SUPPORTED_FORMATS:
        return (
            None,
            "preview_failed",
            f"Unsupported source artifact file format: {candidate.suffix.lower()}",
        )

    file_size = candidate.stat().st_size
    if file_size > max_file_size_bytes:
        return (
            None,
            "preview_failed",
            f"Source artifact exceeds maximum preview file size ({max_file_size_bytes} bytes).",
        )

    expected_sha = meta.get("sha256")
    if isinstance(expected_sha, str) and expected_sha.strip():
        actual_sha = hashlib.sha256(candidate.read_bytes()).hexdigest()
        if actual_sha != expected_sha.strip().lower():
            raise ArtifactSecurityError(
                "Source artifact checksum does not match persisted run metadata."
            )

    return candidate, None, None


def _simulate_date_standardization(
    df: pd.DataFrame,
    action: dict[str, Any],
    schema: str,
) -> dict[str, Any]:
    """Deterministically standardize parseable non-ISO dates to YYYY-MM-DD without guessing."""
    if schema == "generic" or schema.startswith("partial_"):
        return {
            "status": "not_previewable",
            "reason": f"Simulation is not permitted for '{schema}' schema without verified mappings.",
            "warnings": [],
        }

    params = action.get("parameters") or {}
    if params.get("target_format") != "YYYY-MM-DD":
        return {
            "status": "not_previewable",
            "reason": "Missing or unsupported target_format parameter for date standardization.",
            "warnings": [],
        }

    target_cols = [c for c in (action.get("target_columns") or []) if c in df.columns]
    if not target_cols:
        return {
            "status": "not_previewable",
            "reason": "Target date column metadata is missing or absent from source dataset.",
            "warnings": [],
        }

    warnings: list[str] = []
    for col in target_cols:
        series = df[col]
        new_values: list[Any] = []
        unparseable_count = 0
        col_changed = False

        for val in series.tolist():
            if val is None or (isinstance(val, float) and math.isnan(val)):
                new_values.append(val)
                continue
            try:
                if pd.isna(val):
                    new_values.append(val)
                    continue
            except (TypeError, ValueError):
                pass

            if isinstance(val, (pd.Timestamp, datetime, date)):
                iso_val = val.strftime("%Y-%m-%d")
                # Native datetime/Timestamp cells already represent that calendar date
                if isinstance(val, date) and not isinstance(val, datetime):
                    new_values.append(val)
                elif isinstance(val, (pd.Timestamp, datetime)) and (
                    val.hour == 0 and val.minute == 0 and val.second == 0
                ):
                    new_values.append(val)
                else:
                    new_values.append(iso_val)
                    col_changed = True
                continue

            if isinstance(val, (int, float, np.integer, np.floating)):
                unparseable_count += 1
                new_values.append(val)
                continue

            raw_str = str(val)
            stripped = raw_str.strip()
            if not stripped:
                new_values.append(val)
                continue

            parsed = pd.to_datetime(stripped, errors="coerce", format="mixed")
            if pd.isna(parsed):
                unparseable_count += 1
                new_values.append(val)
                continue

            iso_str = parsed.strftime("%Y-%m-%d")
            if raw_str != iso_str:
                new_values.append(iso_str)
                col_changed = True
            else:
                new_values.append(val)

        if unparseable_count > 0:
            warnings.append(
                f"Column '{col}' contains {unparseable_count} unparseable value(s) "
                "that cannot be safely inferred and were left unchanged."
            )

        if col_changed:
            df[col] = pd.Series(new_values, index=df.index, dtype="object")

    return {
        "status": "previewed",
        "reason": None,
        "warnings": warnings,
    }


def _not_previewable_reason(action_type: str, schema: str) -> str:
    if schema == "generic" or schema.startswith("partial_"):
        return (
            f"Action '{action_type}' on schema '{schema}' cannot be safely simulated "
            "without domain-specific business keys and schema contracts."
        )
    reasons = {
        "verify_scale_convention": (
            "Insufficient transformation metadata: cannot safely assume whether out-of-range "
            "discount values represent percentage points (0-100) or data errors."
        ),
        "review_business_keys": (
            "Duplicate business keys require human verification to distinguish multi-line "
            "records from repeated ingestion before removing rows."
        ),
        "stage_duplicate_resolution_signoff": (
            "Governance sign-off step has no deterministic data transformation."
        ),
        "trace_upstream_identifier": (
            "Missing identifier cannot be previewed without fabricating synthetic keys."
        ),
        "verify_catalog_reference": (
            "Missing product_name cannot be previewed without an external product catalog."
        ),
        "verify_hris_profile": (
            "Missing employee_name cannot be previewed without external HRIS source records."
        ),
        "verify_crm_identifier": (
            "Missing customer_id cannot be previewed without external CRM source records."
        ),
        "validate_business_rule_boundary": (
            "Invalid quantities require upstream OMS/return verification; values cannot be guessed."
        ),
        "audit_pricing_master": (
            "Negative unit prices require SKU pricing master reconciliation; values cannot be guessed."
        ),
        "reconcile_financial_totals": (
            "Negative sales totals require billing ledger reconciliation; values cannot be guessed."
        ),
        "reconcile_cross_column_rule": (
            "Net vs. gross sales discrepancies require ERP tax/discount reconciliation."
        ),
        "audit_payroll_source": (
            "Invalid annual salaries require payroll source verification; compensation cannot be guessed."
        ),
        "confirm_preboarding_status": (
            "Future joining dates require HR confirmation rather than automated modification."
        ),
        "reconcile_refund_credit_memos": (
            "Negative revenue requires refund/credit memo reconciliation; values cannot be guessed."
        ),
    }
    return reasons.get(
        action_type,
        f"Action '{action_type}' is not in the deterministic dry-run preview allowlist.",
    )


# Explicit allowlist mapping known Phase 8.1 action_types to deterministic preview handlers.
_PREVIEW_ACTION_ALLOWLIST = {
    "verify_date_format_standardization": _simulate_date_standardization,
}


def _row_identifier(row_series: pd.Series) -> dict[str, Any] | None:
    found: dict[str, Any] = {}
    for col in _NATURAL_ID_CANDIDATES:
        if col in row_series.index:
            val = _to_json_safe(row_series[col])
            if val is not None and val != "":
                found[col] = val
    return found or None


def _compute_dataframe_diff(
    *,
    original_df: pd.DataFrame,
    preview_df: pd.DataFrame,
    max_changed_rows: int,
    max_changed_cells: int,
) -> dict[str, Any]:
    """Compare original and simulated DataFrames deterministically without mutation."""
    orig_rows, orig_cols = original_df.shape
    prev_rows, prev_cols = preview_df.shape

    added_row_count = max(0, prev_rows - orig_rows)
    removed_row_count = max(0, orig_rows - prev_rows)

    common_rows = min(orig_rows, prev_rows)
    common_cols = [c for c in original_df.columns if c in preview_df.columns]

    changed_row_count = 0
    changed_cell_count = 0
    affected_columns_seen: list[str] = []
    affected_col_set: set[str] = set()
    sample_diffs: list[dict[str, Any]] = []
    truncated = False
    cells_emitted = 0

    for row_idx in range(common_rows):
        row_changes: list[dict[str, Any]] = []
        for col in common_cols:
            before_val = original_df.iloc[row_idx][col]
            after_val = preview_df.iloc[row_idx][col]
            if not _values_equal(before_val, after_val):
                changed_cell_count += 1
                col_str = str(col)
                if col_str not in affected_col_set:
                    affected_col_set.add(col_str)
                    affected_columns_seen.append(col_str)
                row_changes.append({
                    "column": col_str,
                    "before": _to_json_safe(before_val),
                    "after": _to_json_safe(after_val),
                })

        if row_changes:
            changed_row_count += 1
            if len(sample_diffs) < max_changed_rows and cells_emitted < max_changed_cells:
                remaining_cells = max_changed_cells - cells_emitted
                emitted_changes = row_changes[:remaining_cells]
                if len(emitted_changes) < len(row_changes):
                    truncated = True
                cells_emitted += len(emitted_changes)
                sample_diffs.append({
                    "row_number": int(row_idx),
                    "row_identifier": _row_identifier(original_df.iloc[row_idx]),
                    "changes": emitted_changes,
                })
            else:
                truncated = True

    return {
        "original_row_count": int(orig_rows),
        "preview_row_count": int(prev_rows),
        "original_column_count": int(orig_cols),
        "preview_column_count": int(prev_cols),
        "changed_row_count": int(changed_row_count),
        "changed_cell_count": int(changed_cell_count),
        "added_row_count": int(added_row_count),
        "removed_row_count": int(removed_row_count),
        "affected_columns": affected_columns_seen,
        "sample_diffs": sample_diffs,
        "truncated": truncated,
    }


def _empty_preview_response(
    *,
    plan: dict[str, Any],
    preview_status: str,
    source_artifact_available: bool,
    source_file_type: str | None,
    warnings: list[str],
    action_results: list[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "preview_id": _deterministic_preview_id(
            plan["plan_id"],
            plan["approval_id"],
            preview_status,
        ),
        "plan_id": plan["plan_id"],
        "approval_id": plan["approval_id"],
        "recommendation_id": plan["recommendation_id"],
        "run_id": plan["run_id"],
        "dataset": plan["dataset"],
        "schema": plan["schema"],
        "preview_status": preview_status,
        "source_artifact_available": source_artifact_available,
        "source_file_type": source_file_type,
        "original_row_count": 0,
        "preview_row_count": 0,
        "original_column_count": 0,
        "preview_column_count": 0,
        "changed_row_count": 0,
        "changed_cell_count": 0,
        "added_row_count": 0,
        "removed_row_count": 0,
        "affected_columns": list(plan.get("affected_columns") or []),
        "action_results": action_results,
        "sample_diffs": [],
        "truncated": False,
        "warnings": warnings,
        "execution_allowed": False,
        "source_modified": False,
        "created_at": plan["created_at"],
    }


def generate_remediation_preview_bundle(
    approval_id: str,
    *,
    requested_by: str | None = None,
    max_changed_rows: int = DEFAULT_MAX_CHANGED_ROWS,
    max_changed_cells: int = DEFAULT_MAX_CHANGED_CELLS,
    max_preview_records: int = DEFAULT_MAX_PREVIEW_RECORDS,
    max_file_size_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES,
    allowed_data_dirs: tuple[Path, ...] | None = None,
) -> dict[str, Any]:
    """Simulate eligible remediation plan actions and return preview plus isolated DataFrames."""
    effective_allowed_dirs = (
        DEFAULT_ALLOWED_DATA_DIRS if allowed_data_dirs is None else allowed_data_dirs
    )
    plan = generate_remediation_plan_for_approval(
        approval_id,
        requested_by=requested_by,
    )

    run_id = plan["run_id"]
    warnings = list(plan.get("warnings") or [])

    db = approval_workflow.SessionLocal()
    try:
        run_record = (
            db.query(DataOpsRun.run_id, DataOpsRun.dataset, DataOpsRun.result)
            .filter(DataOpsRun.run_id == run_id)
            .first()
        )
        run_result = run_record.result if run_record else None
    finally:
        db.close()

    artifact_path, err_status, err_msg = _resolve_trusted_artifact(
        run_id=str(run_id),
        dataset=plan["dataset"],
        run_result=run_result,
        allowed_data_dirs=effective_allowed_dirs,
        max_file_size_bytes=max_file_size_bytes,
    )

    if artifact_path is None:
        if err_msg:
            warnings.append(err_msg)
        return {
            "preview": _empty_preview_response(
                plan=plan,
                preview_status=err_status or "source_artifact_unavailable",
                source_artifact_available=False,
                source_file_type=None,
                warnings=warnings,
                action_results=[],
            ),
            "plan": plan,
            "original_df": None,
            "simulated_df": None,
        }

    source_file_type = artifact_path.suffix.lower()

    try:
        original_df = load_dataset(str(artifact_path))
    except Exception as exc:
        warnings.append(f"Unable to load source artifact for preview: {exc}")
        return {
            "preview": _empty_preview_response(
                plan=plan,
                preview_status="preview_failed",
                source_artifact_available=True,
                source_file_type=source_file_type,
                warnings=warnings,
                action_results=[],
            ),
            "plan": plan,
            "original_df": None,
            "simulated_df": None,
        }

    # Verify record count matches persisted quality report when recorded
    if isinstance(run_result, dict):
        expected_total = (
            (run_result.get("quality") or {}).get("report", {}).get("total_records")
        )
        if isinstance(expected_total, int) and len(original_df) != expected_total:
            raise ArtifactSecurityError(
                "Source artifact record count does not match persisted run metadata."
            )

    if len(original_df) > max_preview_records:
        warnings.append(
            f"Source dataset exceeds max_preview_records ({len(original_df)} > {max_preview_records})."
        )
        return {
            "preview": _empty_preview_response(
                plan=plan,
                preview_status="preview_failed",
                source_artifact_available=True,
                source_file_type=source_file_type,
                warnings=warnings,
                action_results=[],
            ),
            "plan": plan,
            "original_df": None,
            "simulated_df": None,
        }

    # Work strictly on an isolated deep copy; original_df is never mutated
    simulated_df = original_df.copy(deep=True)

    # Deduplicate proposed actions before simulation
    seen_actions: set[tuple[str, tuple[str, ...], str]] = set()
    action_results: list[dict[str, Any]] = []
    previewed_count = 0
    not_previewable_count = 0

    for action in plan.get("proposed_actions") or []:
        action_type = str(action.get("action_type") or "")
        target_cols = tuple(str(c) for c in (action.get("target_columns") or []))
        desc = str(action.get("description") or "")
        dedup_key = (action_type, target_cols, desc)

        if dedup_key in seen_actions:
            warnings.append(f"Skipped duplicate action '{action_type}'.")
            continue
        seen_actions.add(dedup_key)

        handler = _PREVIEW_ACTION_ALLOWLIST.get(action_type)
        if handler is None:
            not_previewable_count += 1
            reason = _not_previewable_reason(action_type, plan["schema"])
            warnings.append(reason)
            action_results.append({
                "action_id": action.get("action_id"),
                "action_type": action_type,
                "status": "not_previewable",
                "reason": reason,
            })
            continue

        outcome = handler(simulated_df, action, plan["schema"])
        warnings.extend(outcome.get("warnings") or [])
        if outcome["status"] == "previewed":
            previewed_count += 1
        else:
            not_previewable_count += 1
            if outcome.get("reason"):
                warnings.append(outcome["reason"])

        action_results.append({
            "action_id": action.get("action_id"),
            "action_type": action_type,
            "status": outcome["status"],
            "reason": outcome.get("reason"),
        })

    if previewed_count > 0 and not_previewable_count == 0:
        preview_status = "preview_completed"
    elif previewed_count > 0 and not_previewable_count > 0:
        preview_status = "preview_partial"
    else:
        preview_status = "not_previewable"

    diff = _compute_dataframe_diff(
        original_df=original_df,
        preview_df=simulated_df,
        max_changed_rows=max_changed_rows,
        max_changed_cells=max_changed_cells,
    )

    preview_payload = {
        "preview_id": _deterministic_preview_id(
            plan["plan_id"],
            plan["approval_id"],
            str(artifact_path.name),
        ),
        "plan_id": plan["plan_id"],
        "approval_id": plan["approval_id"],
        "recommendation_id": plan["recommendation_id"],
        "run_id": plan["run_id"],
        "dataset": plan["dataset"],
        "schema": plan["schema"],
        "preview_status": preview_status,
        "source_artifact_available": True,
        "source_file_type": source_file_type,
        **diff,
        "action_results": action_results,
        "warnings": warnings,
        "execution_allowed": False,
        "source_modified": False,
        "created_at": plan["created_at"],
    }
    return {
        "preview": preview_payload,
        "plan": plan,
        "original_df": original_df,
        "simulated_df": simulated_df,
    }


def generate_remediation_preview(
    approval_id: str,
    *,
    requested_by: str | None = None,
    max_changed_rows: int = DEFAULT_MAX_CHANGED_ROWS,
    max_changed_cells: int = DEFAULT_MAX_CHANGED_CELLS,
    max_preview_records: int = DEFAULT_MAX_PREVIEW_RECORDS,
    max_file_size_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES,
    allowed_data_dirs: tuple[Path, ...] | None = None,
) -> dict[str, Any]:
    """Simulate eligible remediation plan actions in-memory without modifying source data."""
    bundle = generate_remediation_preview_bundle(
        approval_id,
        requested_by=requested_by,
        max_changed_rows=max_changed_rows,
        max_changed_cells=max_changed_cells,
        max_preview_records=max_preview_records,
        max_file_size_bytes=max_file_size_bytes,
        allowed_data_dirs=allowed_data_dirs,
    )
    return bundle["preview"]
