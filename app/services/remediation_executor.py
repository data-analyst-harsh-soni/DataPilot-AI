from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
import hashlib
import hmac
import math
import os
from pathlib import Path
import re
from typing import Any
from uuid import uuid4

import numpy as np
import pandas as pd
from sqlalchemy import inspect as sa_inspect, insert as sa_insert, select as sa_select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.database import engine
from app.models import (
    RecommendationApproval,
    RemediationExecution,
    RemediationExecutionAuditLog,
    RemediationPlanApproval,
    RemediationPlanApprovalAuditLog,
)
from app.services import (
    remediation_approval,
    remediation_preview,
    remediation_validator,
)
from app.services.data_quality import evaluate_dataframe_quality
from app.services.file_loader import SUPPORTED_FORMATS, load_dataset
from app.services.remediation_planner import (
    RemediationPlanEligibilityError,
    RemediationPlanMissingRecommendationError,
    RemediationPlanNotFoundError,
    generate_remediation_plan_for_approval,
)
from app.services.root_cause_analyzer import investigate_anomalies


SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)

BASE_DIR = Path(__file__).resolve().parents[2]
DEFAULT_STAGING_ROOT = BASE_DIR / "data" / "remediation_staging"
FORBIDDEN_WRITE_DIRS = (
    BASE_DIR / "data" / "raw",
    BASE_DIR / "data" / "uploads",
)

EXECUTION_MODE = "isolated_staging_only"
VALID_EXECUTION_STATUSES = {"pending", "running", "completed", "failed", "discarded"}
ELIGIBLE_VALIDATION_STATUSES = {"validation_passed", "validation_passed_with_warnings"}


class ExecutionNotFoundError(Exception):
    """Raised when an approval or execution record cannot be found."""


class ExecutionAuthorizationError(Exception):
    """Raised when separation-of-duties policy blocks execution by the same actor."""


class ExecutionEligibilityError(Exception):
    """Raised when approvals, evidence, source artifacts, or actions fail eligibility."""


class ExecutionConflictError(Exception):
    """Raised on duplicate or concurrent execution attempts for the same approval."""


class ExecutionIntegrityError(Exception):
    """Raised when live evidence fingerprints fail integrity verification."""


class ExecutionValidationError(Exception):
    """Raised when post-execution validation against approved preview/rules fails."""


def calculate_artifact_sha256(file_path: Path) -> str:
    """Compute SHA-256 hex digest of a file on disk without loading blindly."""
    hasher = hashlib.sha256()
    with file_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _resolve_safe_staging_dir(staging_root: Path | None) -> Path:
    root = (staging_root or DEFAULT_STAGING_ROOT).resolve()
    if ".." in Path(root).parts:
        raise ValueError("Invalid staging directory specification.")
    for forbidden in FORBIDDEN_WRITE_DIRS:
        forbidden_resolved = forbidden.resolve()
        if root == forbidden_resolved or root.is_relative_to(forbidden_resolved):
            raise ValueError("Staging output is prohibited inside raw or upload directories.")
    root.mkdir(parents=True, exist_ok=True)
    return root


def _sanitize_stem(filename: str) -> str:
    stem = Path(filename).stem
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("._")
    return safe[:80] or "dataset"


def _build_staging_paths(
    staging_root: Path,
    execution_id: str,
    source_filename: str,
    extension: str,
) -> tuple[Path, Path]:
    ext = extension.lower()
    if ext not in SUPPORTED_FORMATS:
        raise ExecutionEligibilityError(f"Unsupported artifact extension: {ext}")
    safe_stem = _sanitize_stem(source_filename)
    temp_path = (staging_root / f".tmp_{execution_id}{ext}").resolve()
    published_path = (staging_root / f"{execution_id}_{safe_stem}{ext}").resolve()

    resolved_root = staging_root.resolve()
    if not temp_path.is_relative_to(resolved_root) or not published_path.is_relative_to(resolved_root):
        raise ExecutionEligibilityError("Resolved staging path escaped staging root.")
    for forbidden in FORBIDDEN_WRITE_DIRS:
        forbidden_res = forbidden.resolve()
        if temp_path.is_relative_to(forbidden_res) or published_path.is_relative_to(forbidden_res):
            raise ExecutionEligibilityError("Staging path cannot target raw or upload directories.")
    return temp_path, published_path


def _format_stored_staging_path(published_path: Path) -> str:
    resolved = published_path.resolve()
    base_resolved = BASE_DIR.resolve()
    if resolved.is_relative_to(base_resolved):
        return resolved.relative_to(base_resolved).as_posix()
    return str(resolved)


def _execute_date_format_standardization(
    df: pd.DataFrame,
    action: dict[str, Any],
    schema: str,
) -> dict[str, Any]:
    """Deterministically apply allowlisted date format standardization to YYYY-MM-DD."""
    if schema == "generic" or schema.startswith("partial_"):
        raise ExecutionEligibilityError(
            f"Execution is not permitted for '{schema}' schema without verified mappings."
        )

    params = action.get("parameters") or {}
    if params.get("target_format") != "YYYY-MM-DD":
        raise ExecutionEligibilityError(
            "Missing or unsupported target_format parameter for date standardization."
        )

    target_cols = [c for c in (action.get("target_columns") or []) if c in df.columns]
    if not target_cols:
        raise ExecutionEligibilityError(
            "Target date column metadata is missing or absent from source dataset."
        )

    # Strictly verify source values before execution: reject missing or ambiguous values
    for col in target_cols:
        for val in df[col].tolist():
            is_na = val is None or (isinstance(val, float) and math.isnan(val))
            if not is_na:
                try:
                    is_na = bool(pd.isna(val))
                except (TypeError, ValueError):
                    pass
            if is_na or (isinstance(val, str) and not val.strip()):
                raise ExecutionEligibilityError(
                    f"Column '{col}' contains missing or blank value(s); missing values cannot be guessed."
                )
            if isinstance(val, (int, float, np.integer, np.floating)):
                raise ExecutionEligibilityError(
                    f"Column '{col}' contains numeric/ambiguous date value(s) that cannot be safely standardized."
                )
            if not isinstance(val, (pd.Timestamp, datetime, date)):
                parsed = pd.to_datetime(str(val).strip(), errors="coerce", format="mixed")
                if pd.isna(parsed):
                    raise ExecutionEligibilityError(
                        f"Column '{col}' contains unparseable date value(s); ambiguous values are rejected."
                    )

    outcome = remediation_preview._simulate_date_standardization(df, action, schema)
    if outcome.get("status") != "previewed":
        raise ExecutionEligibilityError(
            outcome.get("reason") or "Date standardization execution precondition failed."
        )
    return outcome


_EXECUTION_ACTION_ALLOWLIST = {
    "verify_date_format_standardization": _execute_date_format_standardization,
}


def _cells_equivalent_after_reload(orig_val: Any, staged_val: Any) -> bool:
    if remediation_preview._values_equal(orig_val, staged_val):
        return True
    # Normalize midnight Timestamp/date vs exact YYYY-MM-DD ISO string after JSON/XLSX reload
    if isinstance(orig_val, (pd.Timestamp, datetime, date)) and isinstance(staged_val, str):
        if orig_val.strftime("%Y-%m-%d") == staged_val.strip():
            return True
    if isinstance(staged_val, (pd.Timestamp, datetime, date)) and isinstance(orig_val, str):
        if staged_val.strftime("%Y-%m-%d") == orig_val.strip():
            return True
    return False


def _frames_match_exactly(expected_df: pd.DataFrame, staged_df: pd.DataFrame) -> bool:
    if expected_df.shape != staged_df.shape:
        return False
    if list(expected_df.columns) != list(staged_df.columns):
        return False
    for row_idx in range(len(expected_df)):
        for col in expected_df.columns:
            if not _cells_equivalent_after_reload(
                expected_df.iloc[row_idx][col],
                staged_df.iloc[row_idx][col],
            ):
                return False
    return True


_PHASE85_CORE_COL_NAMES = (
    "execution_id",
    "approval_id",
    "source_approval_id",
    "plan_id",
    "preview_id",
    "validation_id",
    "recommendation_id",
    "run_id",
    "dataset",
    "schema_name",
    "execution_status",
    "execution_mode",
    "source_artifact_name",
    "source_sha256",
    "staging_artifact_path",
    "staging_sha256",
    "actions_attempted",
    "actions_succeeded",
    "actions_failed",
    "rows_changed",
    "cells_changed",
    "post_validation_status",
    "execution_started_at",
    "execution_completed_at",
    "error_summary",
    "created_at",
)


def _has_lifecycle_columns(db) -> bool:
    try:
        cols = {
            col["name"]
            for col in sa_inspect(db.get_bind()).get_columns("remediation_executions")
        }
        return "artifact_lifecycle_status" in cols
    except Exception:
        return False


def _serialize_execution_mapping(row: Any) -> dict[str, Any]:
    get = row.get if isinstance(row, dict) else lambda k: getattr(row, k, None)

    def _iso(key: str) -> str | None:
        val = get(key)
        return val.isoformat() if val else None

    return {
        "execution_id": get("execution_id"),
        "approval_id": get("approval_id"),
        "source_approval_id": get("source_approval_id"),
        "plan_id": get("plan_id"),
        "preview_id": get("preview_id"),
        "validation_id": get("validation_id"),
        "recommendation_id": get("recommendation_id"),
        "run_id": get("run_id"),
        "dataset": get("dataset"),
        "schema_name": get("schema_name"),
        "execution_status": get("execution_status"),
        "execution_mode": get("execution_mode"),
        "source_artifact_name": get("source_artifact_name"),
        "source_sha256": get("source_sha256"),
        "staging_artifact_path": get("staging_artifact_path"),
        "staging_sha256": get("staging_sha256"),
        "actions_attempted": int(get("actions_attempted") or 0),
        "actions_succeeded": int(get("actions_succeeded") or 0),
        "actions_failed": int(get("actions_failed") or 0),
        "rows_changed": int(get("rows_changed") or 0),
        "cells_changed": int(get("cells_changed") or 0),
        "post_validation_status": get("post_validation_status"),
        "execution_started_at": _iso("execution_started_at"),
        "execution_completed_at": _iso("execution_completed_at"),
        "error_summary": get("error_summary"),
        "artifact_lifecycle_status": get("artifact_lifecycle_status"),
        "archived_artifact_path": get("archived_artifact_path"),
        "archived_sha256": get("archived_sha256"),
        "archived_at": _iso("archived_at"),
        "discarded_at": _iso("discarded_at"),
        "retention_expires_at": _iso("retention_expires_at"),
        "recovery_status": get("recovery_status"),
        "created_at": _iso("created_at"),
        "production_modified": False,
        "source_modified": False,
    }


def _fetch_execution_dict(db, execution_id: str) -> dict[str, Any] | None:
    if _has_lifecycle_columns(db):
        row = (
            db.query(RemediationExecution)
            .filter(RemediationExecution.execution_id == execution_id)
            .first()
        )
        return _serialize_execution(row) if row else None

    tbl = RemediationExecution.__table__
    stmt = sa_select(*(tbl.c[col] for col in _PHASE85_CORE_COL_NAMES)).where(
        tbl.c.execution_id == execution_id
    )
    mapping = db.execute(stmt).mappings().first()
    return _serialize_execution_mapping(dict(mapping)) if mapping else None


def _serialize_execution(record: RemediationExecution) -> dict[str, Any]:
    return _serialize_execution_mapping(record)


def _serialize_execution_audit(entry: RemediationExecutionAuditLog) -> dict[str, Any]:
    return {
        "audit_id": entry.audit_id,
        "execution_id": entry.execution_id,
        "approval_id": entry.approval_id,
        "plan_id": entry.plan_id,
        "action": entry.action,
        "actor_id": entry.actor_id,
        "actor_role": entry.actor_role,
        "source_sha256": entry.source_sha256,
        "staging_sha256": entry.staging_sha256,
        "status": entry.status,
        "error_summary": entry.error_summary,
        "created_at": entry.created_at.isoformat() if entry.created_at else None,
    }


def verify_execution_eligibility(
    approval_id: str,
    *,
    actor_id: str,
    actor_role: str | None = None,
    allowed_data_dirs: tuple[Path, ...] | None = None,
) -> dict[str, Any]:
    """Fail-closed verification of Phase 7.4/8.1-8.4 approvals, fingerprints, artifact, and actions."""
    clean_actor = actor_id.strip() if isinstance(actor_id, str) else ""
    if not clean_actor:
        raise ExecutionAuthorizationError("Verified actor identity is required.")

    effective_allowed_dirs = (
        remediation_preview.DEFAULT_ALLOWED_DATA_DIRS
        if allowed_data_dirs is None
        else allowed_data_dirs
    )

    db = SessionLocal()
    try:
        rpa = (
            db.query(RemediationPlanApproval)
            .filter(RemediationPlanApproval.approval_id == approval_id)
            .first()
        )
        if not rpa:
            raise ExecutionNotFoundError(
                f"Phase 8.4 remediation plan approval not found: {approval_id}"
            )

        if rpa.approval_status != "approved":
            raise ExecutionEligibilityError(
                f"Remediation plan approval '{approval_id}' is '{rpa.approval_status}' (must be 'approved')."
            )

        if rpa.validation_status not in ELIGIBLE_VALIDATION_STATUSES:
            raise ExecutionEligibilityError(
                f"Approved plan validation status '{rpa.validation_status}' is not eligible for execution."
            )

        if rpa.validation_status == "validation_passed_with_warnings" and not rpa.warnings_acknowledged:
            raise ExecutionEligibilityError(
                "Warnings must be explicitly acknowledged before execution."
            )

        # Separation of duties: submitter or final approver cannot execute in staging
        initial_audit = (
            db.query(RemediationPlanApprovalAuditLog)
            .filter(
                RemediationPlanApprovalAuditLog.approval_id == approval_id,
                RemediationPlanApprovalAuditLog.previous_status.is_(None),
            )
            .order_by(RemediationPlanApprovalAuditLog.id.asc())
            .first()
        )
        submitter_id = initial_audit.reviewer_id if initial_audit else None
        if clean_actor == rpa.reviewer_id or (submitter_id and clean_actor == submitter_id):
            raise ExecutionAuthorizationError(
                "Separation-of-duties policy prohibits the submitter or final approver from executing the plan."
            )

        # Prevent duplicate or concurrent execution for the same approval
        existing_exec = (
            db.query(
                RemediationExecution.execution_id,
                RemediationExecution.execution_status,
            )
            .filter(
                RemediationExecution.approval_id == approval_id,
                RemediationExecution.execution_status.in_(["pending", "running", "completed"]),
            )
            .first()
        )
        if existing_exec:
            raise ExecutionConflictError(
                f"Duplicate execution rejected: approval '{approval_id}' already has "
                f"execution '{existing_exec.execution_id}' in status '{existing_exec.execution_status}'."
            )

        # Check Phase 7.4 approval remains approved
        src_approval = (
            db.query(RecommendationApproval)
            .filter(RecommendationApproval.approval_id == rpa.source_approval_id)
            .first()
        )
        if not src_approval:
            raise ExecutionEligibilityError(
                f"Linked Phase 7.4 recommendation approval '{rpa.source_approval_id}' is missing."
            )
        if src_approval.approval_status != "approved":
            raise ExecutionEligibilityError(
                f"Linked Phase 7.4 recommendation approval '{rpa.source_approval_id}' is "
                f"'{src_approval.approval_status}' (must remain 'approved')."
            )

        rpa_meta = {
            "approval_id": rpa.approval_id,
            "source_approval_id": rpa.source_approval_id,
            "plan_id": rpa.plan_id,
            "preview_id": rpa.preview_id,
            "validation_id": rpa.validation_id,
            "recommendation_id": rpa.recommendation_id,
            "run_id": rpa.run_id,
            "dataset": rpa.dataset,
            "schema": rpa.schema,
            "rule_name": rpa.rule_name,
            "validation_status": rpa.validation_status,
            "warnings_acknowledged": bool(rpa.warnings_acknowledged),
            "plan_fingerprint": rpa.plan_fingerprint,
            "preview_fingerprint": rpa.preview_fingerprint,
            "validation_fingerprint": rpa.validation_fingerprint,
        }
    finally:
        db.close()

    # Regenerate Phase 8.1 plan, Phase 8.2 preview, and Phase 8.3 validation
    try:
        plan = generate_remediation_plan_for_approval(
            rpa_meta["source_approval_id"],
            requested_by=clean_actor,
        )
        bundle = remediation_preview.generate_remediation_preview_bundle(
            rpa_meta["source_approval_id"],
            requested_by=clean_actor,
            allowed_data_dirs=effective_allowed_dirs,
        )
    except (RemediationPlanNotFoundError, RemediationPlanMissingRecommendationError) as exc:
        raise ExecutionEligibilityError(str(exc)) from exc
    except RemediationPlanEligibilityError as exc:
        raise ExecutionEligibilityError(str(exc)) from exc
    except remediation_preview.ArtifactSecurityError as exc:
        raise ExecutionEligibilityError(f"Source artifact security verification failed: {exc}") from exc

    preview = bundle["preview"]
    original_df = bundle["original_df"]
    expected_preview_df = bundle["simulated_df"]

    if not preview.get("source_artifact_available") or original_df is None or expected_preview_df is None:
        raise ExecutionEligibilityError(
            "Source artifact is unavailable; staging execution cannot proceed."
        )

    if preview.get("preview_status") not in {"preview_completed", "preview_partial"}:
        raise ExecutionEligibilityError(
            f"Preview status '{preview.get('preview_status')}' is not eligible for execution."
        )

    validation = remediation_validator.validate_preview_impact(
        preview=preview,
        original_df=original_df,
        simulated_df=expected_preview_df,
        plan=plan,
    )
    if validation.get("validation_status") not in ELIGIBLE_VALIDATION_STATUSES:
        raise ExecutionEligibilityError(
            f"Validation status '{validation.get('validation_status')}' blocks execution."
        )

    # Verify cross-binding IDs match Phase 8.4 approved record
    if (
        str(plan.get("plan_id")) != rpa_meta["plan_id"]
        or str(preview.get("preview_id")) != rpa_meta["preview_id"]
        or str(validation.get("validation_id")) != rpa_meta["validation_id"]
        or str(plan.get("recommendation_id")) != rpa_meta["recommendation_id"]
        or str(plan.get("run_id")) != str(rpa_meta["run_id"])
    ):
        raise ExecutionIntegrityError(
            "Regenerated plan, preview, or validation IDs do not match approved Phase 8.4 evidence."
        )

    live_plan_fp = remediation_approval.compute_canonical_fingerprint(plan)
    live_preview_fp = remediation_approval.compute_canonical_fingerprint(preview)
    live_validation_fp = remediation_approval.compute_canonical_fingerprint(validation)
    if not (
        hmac.compare_digest(live_plan_fp, rpa_meta["plan_fingerprint"])
        and hmac.compare_digest(live_preview_fp, rpa_meta["preview_fingerprint"])
        and hmac.compare_digest(live_validation_fp, rpa_meta["validation_fingerprint"])
    ):
        raise ExecutionIntegrityError(
            "Evidence fingerprint verification failed: underlying data, plan, preview, or validation has changed."
        )

    # Resolve source artifact path & compute live SHA-256
    run_id_str = str(rpa_meta["run_id"])
    db = SessionLocal()
    try:
        from app.models import DataOpsRun

        run_row = db.query(DataOpsRun.result).filter(DataOpsRun.run_id == run_id_str).first()
        run_result = run_row[0] if run_row else None
    finally:
        db.close()

    try:
        artifact_path, err_status, err_msg = remediation_preview._resolve_trusted_artifact(
            run_id=run_id_str,
            dataset=rpa_meta["dataset"],
            run_result=run_result,
            allowed_data_dirs=effective_allowed_dirs,
            max_file_size_bytes=remediation_preview.DEFAULT_MAX_FILE_SIZE_BYTES,
        )
    except remediation_preview.ArtifactSecurityError as exc:
        raise ExecutionIntegrityError(f"Source artifact verification failed: {exc}") from exc

    if artifact_path is None:
        raise ExecutionEligibilityError(err_msg or f"Source artifact unavailable ({err_status}).")

    source_sha256 = calculate_artifact_sha256(artifact_path)

    # Verify every proposed action belongs to the strict execution allowlist BEFORE creating execution
    proposed_actions = list(plan.get("proposed_actions") or [])
    if not proposed_actions:
        raise ExecutionEligibilityError("Remediation plan contains no executable actions.")

    for action in proposed_actions:
        action_type = str(action.get("action_type") or "")
        if action_type not in _EXECUTION_ACTION_ALLOWLIST:
            raise ExecutionEligibilityError(
                f"Action '{action_type}' is not supported by the Phase 8.5 execution allowlist."
            )

    return {
        "rpa": rpa_meta,
        "plan": plan,
        "preview": preview,
        "validation": validation,
        "original_df": original_df,
        "expected_preview_df": expected_preview_df,
        "artifact_path": artifact_path,
        "source_artifact_name": artifact_path.name,
        "source_sha256": source_sha256,
        "actor_id": clean_actor,
        "actor_role": actor_role,
    }


def create_staging_execution(
    *,
    eligibility: dict[str, Any],
    actor_id: str,
    actor_role: str | None = None,
) -> dict[str, Any]:
    """Create a pending execution + audit row, then atomically claim it to running."""
    rpa = eligibility["rpa"]
    execution_id = f"exec-{uuid4().hex[:24]}"
    now_utc = datetime.now(timezone.utc)

    db = SessionLocal()
    try:
        core_values = {
            "execution_id": execution_id,
            "approval_id": rpa["approval_id"],
            "source_approval_id": rpa["source_approval_id"],
            "plan_id": rpa["plan_id"],
            "preview_id": rpa["preview_id"],
            "validation_id": rpa["validation_id"],
            "recommendation_id": rpa["recommendation_id"],
            "run_id": str(rpa["run_id"]),
            "dataset": rpa["dataset"],
            "schema_name": rpa["schema"],
            "execution_status": "pending",
            "execution_mode": EXECUTION_MODE,
            "source_artifact_name": eligibility["source_artifact_name"],
            "source_sha256": eligibility["source_sha256"],
            "staging_artifact_path": None,
            "staging_sha256": None,
            "actions_attempted": 0,
            "actions_succeeded": 0,
            "actions_failed": 0,
            "rows_changed": 0,
            "cells_changed": 0,
            "post_validation_status": None,
            "execution_started_at": None,
            "execution_completed_at": None,
            "error_summary": None,
            "created_at": now_utc,
        }
        pending_audit = RemediationExecutionAuditLog(
            audit_id=f"exaud-{uuid4().hex[:24]}",
            execution_id=execution_id,
            approval_id=rpa["approval_id"],
            plan_id=rpa["plan_id"],
            action="create_staging_execution",
            actor_id=actor_id,
            actor_role=actor_role,
            source_sha256=eligibility["source_sha256"],
            staging_sha256=None,
            status="pending",
            error_summary=None,
            created_at=now_utc,
        )

        try:
            db.execute(sa_insert(RemediationExecution.__table__).values(**core_values))
            db.flush()
            db.add(pending_audit)
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            raise ExecutionConflictError(
                f"Concurrent or duplicate execution rejected for approval '{rpa['approval_id']}'."
            ) from exc

        # Atomically claim pending -> running
        claim_time = datetime.now(timezone.utc)
        claimed = (
            db.query(RemediationExecution)
            .filter(
                RemediationExecution.execution_id == execution_id,
                RemediationExecution.execution_status == "pending",
            )
            .update(
                {
                    RemediationExecution.execution_status: "running",
                    RemediationExecution.execution_started_at: claim_time,
                },
                synchronize_session=False,
            )
        )
        if claimed == 0:
            db.rollback()
            raise ExecutionConflictError(
                f"Unable to claim execution '{execution_id}' for running."
            )

        running_audit = RemediationExecutionAuditLog(
            audit_id=f"exaud-{uuid4().hex[:24]}",
            execution_id=execution_id,
            approval_id=rpa["approval_id"],
            plan_id=rpa["plan_id"],
            action="claim_staging_execution",
            actor_id=actor_id,
            actor_role=actor_role,
            source_sha256=eligibility["source_sha256"],
            staging_sha256=None,
            status="running",
            error_summary=None,
            created_at=claim_time,
        )
        db.add(running_audit)
        db.commit()

        return _fetch_execution_dict(db, execution_id)
    except ExecutionConflictError:
        raise
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def execute_remediation_actions(
    *,
    df: pd.DataFrame,
    plan: dict[str, Any],
    preview: dict[str, Any],
    schema: str,
) -> dict[str, Any]:
    """Execute deduplicated allowlisted actions on an isolated DataFrame copy."""
    working_df = df.copy(deep=True)
    seen_actions: set[tuple[str, tuple[str, ...], str]] = set()
    attempted = 0
    succeeded = 0
    failed = 0
    executed_action_types: list[str] = []

    for action in plan.get("proposed_actions") or []:
        action_type = str(action.get("action_type") or "")
        target_cols = tuple(str(c) for c in (action.get("target_columns") or []))
        desc = str(action.get("description") or "")
        dedup_key = (action_type, target_cols, desc)
        if dedup_key in seen_actions:
            continue
        seen_actions.add(dedup_key)

        handler = _EXECUTION_ACTION_ALLOWLIST.get(action_type)
        if handler is None:
            failed += 1
            raise ExecutionEligibilityError(
                f"Action '{action_type}' is not allowed for staging execution."
            )

        attempted += 1
        try:
            handler(working_df, action, schema)
            succeeded += 1
            executed_action_types.append(action_type)
        except Exception:
            failed += 1
            raise

    diff_summary = remediation_preview._compute_dataframe_diff(
        original_df=df,
        preview_df=working_df,
        max_changed_rows=remediation_preview.DEFAULT_MAX_CHANGED_ROWS,
        max_changed_cells=remediation_preview.DEFAULT_MAX_CHANGED_CELLS,
    )

    if (
        int(diff_summary["changed_row_count"]) != int(preview.get("changed_row_count", 0))
        or int(diff_summary["changed_cell_count"]) != int(preview.get("changed_cell_count", 0))
    ):
        raise ExecutionValidationError(
            "Executed changes do not match approved Phase 8.2 preview change counts."
        )

    return {
        "staged_df": working_df,
        "actions_attempted": attempted,
        "actions_succeeded": succeeded,
        "actions_failed": failed,
        "executed_actions": executed_action_types,
        "rows_changed": int(diff_summary["changed_row_count"]),
        "cells_changed": int(diff_summary["changed_cell_count"]),
    }


def _write_dataframe_to_staging_file(df: pd.DataFrame, target_path: Path) -> None:
    ext = target_path.suffix.lower()
    if ext == ".csv":
        with target_path.open("w", encoding="utf-8", newline="") as fh:
            df.to_csv(fh, index=False)
            fh.flush()
    elif ext == ".xlsx":
        df.to_excel(target_path, index=False, engine="openpyxl")
    elif ext == ".json":
        json_text = df.to_json(orient="records", indent=2)
        with target_path.open("w", encoding="utf-8") as fh:
            fh.write(json_text)
            fh.flush()
    else:
        raise ExecutionEligibilityError(f"Unsupported staging output extension: {ext}")


def validate_staging_output(
    *,
    original_df: pd.DataFrame,
    staged_file_path: Path,
    approved_preview: dict[str, Any],
    expected_preview_df: pd.DataFrame,
    plan: dict[str, Any],
    expected_validation: dict[str, Any],
) -> dict[str, Any]:
    """Reload staged output file and validate schema, rules, counts, and preview parity."""
    try:
        reloaded_df = load_dataset(str(staged_file_path))
    except Exception as exc:
        raise ExecutionValidationError(f"Unable to reload staged output artifact: {exc}") from exc

    if reloaded_df.shape != original_df.shape:
        raise ExecutionValidationError(
            f"Staged output shape {reloaded_df.shape} does not match source shape {original_df.shape}."
        )
    if list(reloaded_df.columns) != list(original_df.columns):
        raise ExecutionValidationError("Staged output columns differ from source dataset columns.")

    if not _frames_match_exactly(expected_preview_df, reloaded_df):
        raise ExecutionValidationError(
            "Reloaded staging output content diverges from approved Phase 8.2 preview."
        )

    dq_eval = evaluate_dataframe_quality(reloaded_df, dataset_name=staged_file_path.name)
    staged_schema = str(dq_eval["report"]["schema"])
    if staged_schema != str(plan["schema"]):
        raise ExecutionValidationError(
            f"Staged output schema '{staged_schema}' diverges from expected schema '{plan['schema']}'."
        )

    # Confirm schema-aware root cause checks run cleanly on reloaded output
    investigate_anomalies(staged_file_path.name, df=reloaded_df, schema=staged_schema)

    # Confirm only targeted plan columns changed
    diff_orig_to_staged = remediation_preview._compute_dataframe_diff(
        original_df=original_df,
        preview_df=reloaded_df,
        max_changed_rows=remediation_preview.DEFAULT_MAX_CHANGED_ROWS,
        max_changed_cells=remediation_preview.DEFAULT_MAX_CHANGED_CELLS,
    )
    allowed_cols = {str(c) for c in (plan.get("affected_columns") or []) if str(c).strip()}
    changed_cols = {str(c) for c in diff_orig_to_staged["affected_columns"]}
    if allowed_cols and not changed_cols.issubset(allowed_cols):
        raise ExecutionValidationError(
            f"Unexpected non-target columns modified in staging output: {sorted(changed_cols - allowed_cols)}"
        )

    post_impact = remediation_validator.validate_preview_impact(
        preview=approved_preview,
        original_df=original_df,
        simulated_df=reloaded_df,
        plan=plan,
    )
    post_status = str(post_impact.get("validation_status") or "")
    if post_status not in ELIGIBLE_VALIDATION_STATUSES:
        raise ExecutionValidationError(
            f"Post-execution validation failed with status '{post_status}'."
        )
    if post_status != str(expected_validation.get("validation_status")):
        raise ExecutionValidationError(
            f"Post-execution validation status '{post_status}' diverges from approved status "
            f"'{expected_validation.get('validation_status')}'."
        )

    return {
        "valid": True,
        "post_validation_status": post_status,
        "rows_changed": int(diff_orig_to_staged["changed_row_count"]),
        "cells_changed": int(diff_orig_to_staged["changed_cell_count"]),
    }


def finalize_staging_execution(
    *,
    execution_id: str,
    actor_id: str,
    actor_role: str | None,
    source_sha256: str,
    temp_artifact_path: Path,
    published_artifact_path: Path,
    staging_sha256: str,
    actions_attempted: int,
    actions_succeeded: int,
    actions_failed: int,
    rows_changed: int,
    cells_changed: int,
    post_validation_status: str,
) -> dict[str, Any]:
    """Atomically publish validated staging file and commit completed execution + audit records."""
    now_utc = datetime.now(timezone.utc)
    stored_path = _format_stored_staging_path(published_artifact_path)

    moved = False
    db = SessionLocal()
    try:
        exec_row = (
            db.query(
                RemediationExecution.approval_id,
                RemediationExecution.plan_id,
            )
            .filter(RemediationExecution.execution_id == execution_id)
            .first()
        )
        if not exec_row:
            raise ExecutionNotFoundError(f"Execution record not found: {execution_id}")

        os.replace(temp_artifact_path, published_artifact_path)
        moved = True

        update_payload: dict[Any, Any] = {
            RemediationExecution.execution_status: "completed",
            RemediationExecution.staging_artifact_path: stored_path,
            RemediationExecution.staging_sha256: staging_sha256,
            RemediationExecution.actions_attempted: actions_attempted,
            RemediationExecution.actions_succeeded: actions_succeeded,
            RemediationExecution.actions_failed: actions_failed,
            RemediationExecution.rows_changed: rows_changed,
            RemediationExecution.cells_changed: cells_changed,
            RemediationExecution.post_validation_status: post_validation_status,
            RemediationExecution.execution_completed_at: now_utc,
            RemediationExecution.error_summary: None,
        }
        if _has_lifecycle_columns(db):
            try:
                retention_days = max(1, int(os.getenv("REMEDIATION_STAGING_RETENTION_DAYS", "14")))
            except ValueError:
                retention_days = 14
            update_payload[RemediationExecution.artifact_lifecycle_status] = "available"
            update_payload[RemediationExecution.retention_expires_at] = now_utc + timedelta(
                days=retention_days
            )

        updated = (
            db.query(RemediationExecution)
            .filter(
                RemediationExecution.execution_id == execution_id,
                RemediationExecution.execution_status == "running",
            )
            .update(
                update_payload,
                synchronize_session=False,
            )
        )
        if updated == 0:
            raise ExecutionConflictError(
                f"Execution '{execution_id}' could not be finalized from 'running' state."
            )

        completed_audit = RemediationExecutionAuditLog(
            audit_id=f"exaud-{uuid4().hex[:24]}",
            execution_id=execution_id,
            approval_id=exec_row.approval_id,
            plan_id=exec_row.plan_id,
            action="complete_staging_execution",
            actor_id=actor_id,
            actor_role=actor_role,
            source_sha256=source_sha256,
            staging_sha256=staging_sha256,
            status="completed",
            error_summary=None,
            created_at=now_utc,
        )
        db.add(completed_audit)
        db.commit()

        audit_rows = (
            db.query(RemediationExecutionAuditLog)
            .filter(RemediationExecutionAuditLog.execution_id == execution_id)
            .order_by(
                RemediationExecutionAuditLog.created_at.asc(),
                RemediationExecutionAuditLog.id.asc(),
            )
            .all()
        )
        result = _fetch_execution_dict(db, execution_id)
        result["audit_history"] = [_serialize_execution_audit(a) for a in audit_rows]
        return result
    except Exception:
        db.rollback()
        if moved and published_artifact_path.exists():
            published_artifact_path.unlink(missing_ok=True)
        if temp_artifact_path.exists():
            temp_artifact_path.unlink(missing_ok=True)
        raise
    finally:
        db.close()


def fail_staging_execution(
    *,
    execution_id: str,
    actor_id: str,
    actor_role: str | None,
    source_sha256: str | None,
    error_summary: str,
    actions_attempted: int = 0,
    actions_succeeded: int = 0,
    actions_failed: int = 0,
    temp_artifact_path: Path | None = None,
) -> dict[str, Any] | None:
    """Clean temporary output, mark execution failed, and append immutable failure audit entry."""
    if temp_artifact_path is not None:
        temp_artifact_path.unlink(missing_ok=True)

    now_utc = datetime.now(timezone.utc)
    clean_error = str(error_summary)[:2000]
    db = SessionLocal()
    try:
        exec_row = (
            db.query(
                RemediationExecution.approval_id,
                RemediationExecution.plan_id,
                RemediationExecution.execution_status,
            )
            .filter(RemediationExecution.execution_id == execution_id)
            .first()
        )
        if not exec_row:
            return None

        if exec_row.execution_status != "completed":
            db.query(RemediationExecution).filter(
                RemediationExecution.execution_id == execution_id,
                RemediationExecution.execution_status != "completed",
            ).update(
                {
                    RemediationExecution.execution_status: "failed",
                    RemediationExecution.staging_artifact_path: None,
                    RemediationExecution.staging_sha256: None,
                    RemediationExecution.actions_attempted: actions_attempted,
                    RemediationExecution.actions_succeeded: actions_succeeded,
                    RemediationExecution.actions_failed: actions_failed,
                    RemediationExecution.execution_completed_at: now_utc,
                    RemediationExecution.error_summary: clean_error,
                },
                synchronize_session=False,
            )
            try:
                fail_audit = RemediationExecutionAuditLog(
                    audit_id=f"exaud-{uuid4().hex[:24]}",
                    execution_id=execution_id,
                    approval_id=exec_row.approval_id,
                    plan_id=exec_row.plan_id,
                    action="fail_staging_execution",
                    actor_id=actor_id,
                    actor_role=actor_role,
                    source_sha256=source_sha256,
                    staging_sha256=None,
                    status="failed",
                    error_summary=clean_error,
                    created_at=now_utc,
                )
                db.add(fail_audit)
            except Exception:
                pass
            db.commit()

        return _fetch_execution_dict(db, execution_id)
    except Exception:
        db.rollback()
        return None
    finally:
        db.close()


def execute_staging_remediation(
    approval_id: str,
    *,
    actor_id: str,
    actor_role: str | None = None,
    allowed_data_dirs: tuple[Path, ...] | None = None,
    staging_root: Path | None = None,
) -> dict[str, Any]:
    """Execute an approved validated remediation plan strictly in isolated staging."""
    eligibility = verify_execution_eligibility(
        approval_id,
        actor_id=actor_id,
        actor_role=actor_role,
        allowed_data_dirs=allowed_data_dirs,
    )

    resolved_staging_dir = _resolve_safe_staging_dir(staging_root)
    execution_record = create_staging_execution(
        eligibility=eligibility,
        actor_id=actor_id,
        actor_role=actor_role,
    )
    execution_id = execution_record["execution_id"]

    artifact_path: Path = eligibility["artifact_path"]
    temp_path, published_path = _build_staging_paths(
        resolved_staging_dir,
        execution_id,
        artifact_path.name,
        artifact_path.suffix,
    )

    attempted = 0
    succeeded = 0
    failed = 0
    try:
        exec_res = execute_remediation_actions(
            df=eligibility["original_df"],
            plan=eligibility["plan"],
            preview=eligibility["preview"],
            schema=eligibility["rpa"]["schema"],
        )
        attempted = exec_res["actions_attempted"]
        succeeded = exec_res["actions_succeeded"]
        failed = exec_res["actions_failed"]

        _write_dataframe_to_staging_file(exec_res["staged_df"], temp_path)

        post_check = validate_staging_output(
            original_df=eligibility["original_df"],
            staged_file_path=temp_path,
            approved_preview=eligibility["preview"],
            expected_preview_df=eligibility["expected_preview_df"],
            plan=eligibility["plan"],
            expected_validation=eligibility["validation"],
        )
        staging_sha256 = calculate_artifact_sha256(temp_path)

        return finalize_staging_execution(
            execution_id=execution_id,
            actor_id=actor_id,
            actor_role=actor_role,
            source_sha256=eligibility["source_sha256"],
            temp_artifact_path=temp_path,
            published_artifact_path=published_path,
            staging_sha256=staging_sha256,
            actions_attempted=attempted,
            actions_succeeded=succeeded,
            actions_failed=failed,
            rows_changed=post_check["rows_changed"],
            cells_changed=post_check["cells_changed"],
            post_validation_status=post_check["post_validation_status"],
        )
    except Exception as exc:
        fail_staging_execution(
            execution_id=execution_id,
            actor_id=actor_id,
            actor_role=actor_role,
            source_sha256=eligibility["source_sha256"],
            error_summary=str(exc),
            actions_attempted=attempted,
            actions_succeeded=succeeded,
            actions_failed=max(failed, 1 if attempted > succeeded else 0),
            temp_artifact_path=temp_path,
        )
        raise


def list_remediation_executions(
    *,
    execution_status: str | None = None,
    dataset: str | None = None,
    run_id: str | None = None,
    approval_id: str | None = None,
    page: int = 1,
    page_size: int = 10,
) -> dict[str, Any]:
    """List staging remediation executions (strictly read-only)."""
    norm_status = execution_status.strip().lower() if execution_status and execution_status.strip() else None
    dataset_filter = dataset.strip() if dataset and dataset.strip() else None
    run_filter = run_id.strip() if run_id and run_id.strip() else None
    approval_filter = approval_id.strip() if approval_id and approval_id.strip() else None

    db = SessionLocal()
    try:
        tbl = RemediationExecution.__table__
        if _has_lifecycle_columns(db):
            stmt = sa_select(tbl)
        else:
            stmt = sa_select(*(tbl.c[col] for col in _PHASE85_CORE_COL_NAMES))

        if norm_status:
            stmt = stmt.where(tbl.c.execution_status == norm_status)
        if dataset_filter:
            stmt = stmt.where(tbl.c.dataset.ilike(f"%{dataset_filter}%"))
        if run_filter:
            stmt = stmt.where(tbl.c.run_id == run_filter)
        if approval_filter:
            stmt = stmt.where(tbl.c.approval_id == approval_filter)

        all_rows = db.execute(stmt.order_by(tbl.c.created_at.desc(), tbl.c.id.desc())).mappings().all()
        total = len(all_rows)
        paged = all_rows[(page - 1) * page_size : page * page_size]
        total_pages = (total + page_size - 1) // page_size if total else 0
        return {
            "filters": {
                "execution_status": norm_status,
                "dataset": dataset_filter,
                "run_id": run_filter,
                "approval_id": approval_filter,
            },
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": total_pages,
            "items": [_serialize_execution_mapping(dict(r)) for r in paged],
            "execution_mode": EXECUTION_MODE,
        }
    finally:
        db.close()


def get_remediation_execution_details(execution_id: str) -> dict[str, Any] | None:
    """Retrieve read-only details for a staging remediation execution."""
    db = SessionLocal()
    try:
        result = _fetch_execution_dict(db, execution_id)
        if not result:
            return None
        audit_rows = (
            db.query(RemediationExecutionAuditLog)
            .filter(RemediationExecutionAuditLog.execution_id == execution_id)
            .order_by(
                RemediationExecutionAuditLog.created_at.asc(),
                RemediationExecutionAuditLog.id.asc(),
            )
            .all()
        )
        result["audit_history"] = [_serialize_execution_audit(a) for a in audit_rows]
        return result
    finally:
        db.close()


def get_remediation_execution_audit(execution_id: str) -> list[dict[str, Any]] | None:
    """Retrieve read-only immutable audit history for a staging remediation execution."""
    db = SessionLocal()
    try:
        exists = (
            db.query(RemediationExecution.execution_id)
            .filter(RemediationExecution.execution_id == execution_id)
            .first()
        )
        if not exists:
            return None
        audit_rows = (
            db.query(RemediationExecutionAuditLog)
            .filter(RemediationExecutionAuditLog.execution_id == execution_id)
            .order_by(
                RemediationExecutionAuditLog.created_at.asc(),
                RemediationExecutionAuditLog.id.asc(),
            )
            .all()
        )
        return [_serialize_execution_audit(a) for a in audit_rows]
    finally:
        db.close()
