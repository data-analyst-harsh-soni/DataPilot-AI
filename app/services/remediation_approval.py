from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
from typing import Any
from uuid import uuid4

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.database import engine
from app.models import (
    RecommendationApproval,
    RemediationPlanApproval,
    RemediationPlanApprovalAuditLog,
)
from app.services import remediation_preview, remediation_validator
from app.services.remediation_planner import (
    RemediationPlanEligibilityError,
    RemediationPlanMissingRecommendationError,
    RemediationPlanNotFoundError,
    generate_remediation_plan_for_approval,
)


SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)

VALID_FINAL_APPROVAL_STATUSES = {"pending", "approved", "rejected"}
TRANSITION_TARGET_STATUSES = {"approved", "rejected"}
VALID_ELIGIBLE_VALIDATION_STATUSES = {
    "validation_passed",
    "validation_passed_with_warnings",
}
_VOLATILE_FINGERPRINT_KEYS = {"created_at", "requested_by", "auth_type"}


class RemediationApprovalNotFoundError(Exception):
    """Raised when a Phase 8.4 final remediation approval or source approval does not exist."""


class RemediationApprovalEligibilityError(Exception):
    """Raised when a plan, preview, or validation is not eligible for final remediation approval."""


class RemediationApprovalConflictError(Exception):
    """Raised on invalid, repeated, conflicting, or concurrent approval transitions."""


class EvidenceIntegrityError(Exception):
    """Raised when live evidence fingerprints no longer match stored submission fingerprints."""


class WarningAcknowledgmentRequiredError(Exception):
    """Raised when approving a validation_passed_with_warnings plan without acknowledge_warnings=True."""


def _strip_volatile_keys(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(k): _strip_volatile_keys(v)
            for k, v in value.items()
            if str(k) not in _VOLATILE_FINGERPRINT_KEYS
        }
    if isinstance(value, list):
        return [_strip_volatile_keys(item) for item in value]
    return value


def compute_canonical_fingerprint(payload: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 fingerprint excluding volatile metadata."""
    cleaned = _strip_volatile_keys(payload)
    serialized = json.dumps(
        cleaned,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _deterministic_rpa_id(
    *,
    plan_id: str,
    plan_fingerprint: str,
    preview_fingerprint: str,
    validation_fingerprint: str,
) -> str:
    seed = f"{plan_id}|{plan_fingerprint}|{preview_fingerprint}|{validation_fingerprint}"
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:24]
    return f"rpa-{digest}"


def _serialize_rpa(record: RemediationPlanApproval, *, include_snapshot: bool = False) -> dict[str, Any]:
    snapshot = record.evidence_snapshot if isinstance(record.evidence_snapshot, dict) else {}
    warnings = list(snapshot.get("warnings") or [])
    payload: dict[str, Any] = {
        "approval_id": record.approval_id,
        "source_approval_id": record.source_approval_id,
        "plan_id": record.plan_id,
        "preview_id": record.preview_id,
        "validation_id": record.validation_id,
        "recommendation_id": record.recommendation_id,
        "run_id": record.run_id,
        "dataset": record.dataset,
        "schema": record.schema,
        "rule_name": record.rule_name,
        "validation_status": record.validation_status,
        "approval_status": record.approval_status,
        "requires_warning_acknowledgment": (
            record.validation_status == "validation_passed_with_warnings"
        ),
        "warnings_acknowledged": bool(record.warnings_acknowledged),
        "warnings": warnings,
        "reviewer_id": record.reviewer_id,
        "reviewer_role": record.reviewer_role,
        "review_comment": record.review_comment,
        "plan_fingerprint": record.plan_fingerprint,
        "preview_fingerprint": record.preview_fingerprint,
        "validation_fingerprint": record.validation_fingerprint,
        "created_at": record.created_at.isoformat() if record.created_at else None,
        "reviewed_at": record.reviewed_at.isoformat() if record.reviewed_at else None,
        "execution_allowed": False,
        "source_modified": False,
        "remediation_executed": False,
    }
    if include_snapshot:
        payload["evidence"] = {
            "plan": snapshot.get("plan"),
            "preview": snapshot.get("preview"),
            "validation": snapshot.get("validation"),
        }
    return payload


def _serialize_rpa_audit(entry: RemediationPlanApprovalAuditLog) -> dict[str, Any]:
    return {
        "audit_id": entry.audit_id,
        "approval_id": entry.approval_id,
        "source_approval_id": entry.source_approval_id,
        "plan_id": entry.plan_id,
        "preview_id": entry.preview_id,
        "validation_id": entry.validation_id,
        "recommendation_id": entry.recommendation_id,
        "run_id": entry.run_id,
        "previous_status": entry.previous_status,
        "new_status": entry.new_status,
        "reviewer_id": entry.reviewer_id,
        "reviewer_role": entry.reviewer_role,
        "review_comment": entry.review_comment,
        "warnings_acknowledged": bool(entry.warnings_acknowledged),
        "plan_fingerprint": entry.plan_fingerprint,
        "preview_fingerprint": entry.preview_fingerprint,
        "validation_fingerprint": entry.validation_fingerprint,
        "created_at": entry.created_at.isoformat() if entry.created_at else None,
    }


def _collect_and_verify_evidence(
    db,
    *,
    source_approval_id: str,
    requested_by: str,
) -> dict[str, Any]:
    """Verify Phase 7.4 approval, regenerate Phase 8.1-8.3 evidence, check eligibility, and hash."""
    source_record = (
        db.query(RecommendationApproval)
        .filter(RecommendationApproval.approval_id == source_approval_id)
        .first()
    )
    if not source_record:
        raise RemediationApprovalNotFoundError(
            f"Phase 7.4 recommendation approval not found: {source_approval_id}"
        )

    if source_record.approval_status != "approved":
        raise RemediationApprovalEligibilityError(
            f"Original recommendation approval '{source_approval_id}' is "
            f"'{source_record.approval_status}' (must remain 'approved')."
        )

    try:
        plan = generate_remediation_plan_for_approval(
            source_approval_id,
            requested_by=requested_by,
        )
        bundle = remediation_preview.generate_remediation_preview_bundle(
            source_approval_id,
            requested_by=requested_by,
        )
    except (RemediationPlanNotFoundError, RemediationPlanMissingRecommendationError) as exc:
        raise RemediationApprovalNotFoundError(str(exc)) from exc
    except RemediationPlanEligibilityError as exc:
        raise RemediationApprovalEligibilityError(str(exc)) from exc

    preview = bundle["preview"]
    validation = remediation_validator.validate_preview_impact(
        preview=preview,
        original_df=bundle["original_df"],
        simulated_df=bundle["simulated_df"],
        plan=bundle["plan"],
    )

    # Verify cross-evidence binding across Phase 7.4, 8.1, 8.2, and 8.3
    bound_run_ids = {
        str(source_record.run_id),
        str(plan.get("run_id")),
        str(preview.get("run_id")),
        str(validation.get("run_id")),
    }
    bound_rec_ids = {
        str(source_record.recommendation_id),
        str(plan.get("recommendation_id")),
        str(preview.get("recommendation_id")),
        str(validation.get("recommendation_id")),
    }
    bound_source_approvals = {
        str(source_approval_id),
        str(plan.get("approval_id")),
        str(preview.get("approval_id")),
        str(validation.get("approval_id")),
    }
    if (
        len(bound_run_ids) != 1
        or len(bound_rec_ids) != 1
        or len(bound_source_approvals) != 1
        or str(plan.get("plan_id")) != str(preview.get("plan_id"))
        or str(plan.get("plan_id")) != str(validation.get("plan_id"))
        or str(preview.get("preview_id")) != str(validation.get("preview_id"))
    ):
        raise RemediationApprovalEligibilityError(
            "Evidence cross-binding mismatch detected across plan, preview, and validation."
        )

    preview_status = str(preview.get("preview_status") or "")
    if not preview.get("source_artifact_available") or preview_status == "source_artifact_unavailable":
        raise RemediationApprovalEligibilityError(
            "Remediation plan is not eligible: source artifact is unavailable for dry-run preview."
        )

    if preview_status not in {"preview_completed", "preview_partial"}:
        raise RemediationApprovalEligibilityError(
            f"Remediation plan is not eligible: preview status is '{preview_status}'."
        )

    validation_status = str(validation.get("validation_status") or "")
    if validation_status not in VALID_ELIGIBLE_VALIDATION_STATUSES:
        raise RemediationApprovalEligibilityError(
            f"Remediation plan is not eligible for approval: validation status is '{validation_status}'."
        )

    plan_fp = compute_canonical_fingerprint(plan)
    preview_fp = compute_canonical_fingerprint(preview)
    validation_fp = compute_canonical_fingerprint(validation)

    seen_warnings: set[str] = set()
    combined_warnings: list[str] = []
    for item in [
        *(plan.get("warnings") or []),
        *(preview.get("warnings") or []),
        *(validation.get("warnings") or []),
    ]:
        text = str(item).strip()
        if text and text not in seen_warnings:
            seen_warnings.add(text)
            combined_warnings.append(text)

    if validation_status == "validation_passed_with_warnings" and not combined_warnings:
        combined_warnings.append(
            "Validation passed with pre-existing unrelated warnings; review and acknowledge before approving."
        )

    return {
        "source_record": source_record,
        "plan": plan,
        "preview": preview,
        "validation": validation,
        "plan_fingerprint": plan_fp,
        "preview_fingerprint": preview_fp,
        "validation_fingerprint": validation_fp,
        "warnings": combined_warnings,
    }


def submit_remediation_plan_for_approval(
    *,
    source_approval_id: str,
    submitted_by: str,
    submitted_role: str | None = None,
    submission_comment: str | None = None,
) -> dict[str, Any]:
    """Create or idempotently retrieve a pending Phase 8.4 final approval for validated evidence."""
    clean_submitter = submitted_by.strip() if isinstance(submitted_by, str) else ""
    if not clean_submitter:
        raise ValueError("Verified submitter identity is required.")

    clean_comment = (
        submission_comment.strip()
        if isinstance(submission_comment, str) and submission_comment.strip()
        else "Submitted validated remediation plan for human review."
    )

    db = SessionLocal()
    try:
        evidence = _collect_and_verify_evidence(
            db,
            source_approval_id=source_approval_id,
            requested_by=clean_submitter,
        )
        plan = evidence["plan"]
        preview = evidence["preview"]
        validation = evidence["validation"]
        plan_fp = evidence["plan_fingerprint"]
        preview_fp = evidence["preview_fingerprint"]
        validation_fp = evidence["validation_fingerprint"]

        existing = (
            db.query(RemediationPlanApproval)
            .filter(
                RemediationPlanApproval.plan_id == plan["plan_id"],
                RemediationPlanApproval.plan_fingerprint == plan_fp,
                RemediationPlanApproval.preview_fingerprint == preview_fp,
                RemediationPlanApproval.validation_fingerprint == validation_fp,
            )
            .first()
        )
        if existing:
            audit_rows = (
                db.query(RemediationPlanApprovalAuditLog)
                .filter(RemediationPlanApprovalAuditLog.approval_id == existing.approval_id)
                .order_by(
                    RemediationPlanApprovalAuditLog.created_at.asc(),
                    RemediationPlanApprovalAuditLog.id.asc(),
                )
                .all()
            )
            result = _serialize_rpa(existing, include_snapshot=True)
            result["already_exists"] = True
            result["audit_history"] = [_serialize_rpa_audit(a) for a in audit_rows]
            return result

        approval_id = _deterministic_rpa_id(
            plan_id=plan["plan_id"],
            plan_fingerprint=plan_fp,
            preview_fingerprint=preview_fp,
            validation_fingerprint=validation_fp,
        )
        now_utc = datetime.now(timezone.utc)
        snapshot = {
            "plan": plan,
            "preview": preview,
            "validation": validation,
            "warnings": evidence["warnings"],
        }

        rpa_row = RemediationPlanApproval(
            approval_id=approval_id,
            source_approval_id=source_approval_id,
            plan_id=plan["plan_id"],
            preview_id=preview["preview_id"],
            validation_id=validation["validation_id"],
            recommendation_id=plan["recommendation_id"],
            run_id=str(plan["run_id"]),
            dataset=plan["dataset"],
            schema=plan["schema"],
            rule_name=plan["rule_name"],
            validation_status=validation["validation_status"],
            approval_status="pending",
            warnings_acknowledged=False,
            reviewer_id=None,
            reviewer_role=None,
            review_comment=None,
            plan_fingerprint=plan_fp,
            preview_fingerprint=preview_fp,
            validation_fingerprint=validation_fp,
            evidence_snapshot=snapshot,
            created_at=now_utc,
            reviewed_at=None,
        )
        audit_row = RemediationPlanApprovalAuditLog(
            audit_id=f"rpaud-{uuid4().hex[:24]}",
            approval_id=approval_id,
            source_approval_id=source_approval_id,
            plan_id=plan["plan_id"],
            preview_id=preview["preview_id"],
            validation_id=validation["validation_id"],
            recommendation_id=plan["recommendation_id"],
            run_id=str(plan["run_id"]),
            previous_status=None,
            new_status="pending",
            reviewer_id=clean_submitter,
            reviewer_role=submitted_role,
            review_comment=clean_comment,
            warnings_acknowledged=False,
            plan_fingerprint=plan_fp,
            preview_fingerprint=preview_fp,
            validation_fingerprint=validation_fp,
            created_at=now_utc,
        )

        try:
            db.add(rpa_row)
            db.flush()
            db.add(audit_row)
            db.commit()
        except IntegrityError:
            db.rollback()
            concurrent_existing = (
                db.query(RemediationPlanApproval)
                .filter(
                    RemediationPlanApproval.plan_id == plan["plan_id"],
                    RemediationPlanApproval.plan_fingerprint == plan_fp,
                    RemediationPlanApproval.preview_fingerprint == preview_fp,
                    RemediationPlanApproval.validation_fingerprint == validation_fp,
                )
                .first()
            )
            if concurrent_existing is None:
                raise
            audit_rows = (
                db.query(RemediationPlanApprovalAuditLog)
                .filter(RemediationPlanApprovalAuditLog.approval_id == concurrent_existing.approval_id)
                .order_by(
                    RemediationPlanApprovalAuditLog.created_at.asc(),
                    RemediationPlanApprovalAuditLog.id.asc(),
                )
                .all()
            )
            res = _serialize_rpa(concurrent_existing, include_snapshot=True)
            res["already_exists"] = True
            res["audit_history"] = [_serialize_rpa_audit(a) for a in audit_rows]
            return res

        refreshed = (
            db.query(RemediationPlanApproval)
            .filter(RemediationPlanApproval.approval_id == approval_id)
            .first()
        )
        audit_rows = (
            db.query(RemediationPlanApprovalAuditLog)
            .filter(RemediationPlanApprovalAuditLog.approval_id == approval_id)
            .order_by(
                RemediationPlanApprovalAuditLog.created_at.asc(),
                RemediationPlanApprovalAuditLog.id.asc(),
            )
            .all()
        )
        result = _serialize_rpa(refreshed, include_snapshot=True)
        result["already_exists"] = False
        result["audit_history"] = [_serialize_rpa_audit(a) for a in audit_rows]
        return result
    finally:
        db.close()


def list_remediation_approvals(
    *,
    approval_status: str | None = None,
    dataset: str | None = None,
    schema: str | None = None,
    page: int = 1,
    page_size: int = 10,
) -> dict[str, Any]:
    """List persisted Phase 8.4 final remediation plan approvals (strictly read-only)."""
    norm_status = (
        approval_status.strip().lower()
        if approval_status and approval_status.strip()
        else None
    )
    dataset_filter = dataset.strip() if dataset and dataset.strip() else None
    schema_filter = schema.strip().lower() if schema and schema.strip() else None

    db = SessionLocal()
    try:
        query = db.query(RemediationPlanApproval)
        if norm_status:
            query = query.filter(RemediationPlanApproval.approval_status == norm_status)
        if dataset_filter:
            query = query.filter(RemediationPlanApproval.dataset.ilike(f"%{dataset_filter}%"))
        if schema_filter:
            query = query.filter(RemediationPlanApproval.schema.ilike(schema_filter))

        total = query.count()
        records = (
            query.order_by(
                RemediationPlanApproval.created_at.desc(),
                RemediationPlanApproval.id.desc(),
            )
            .offset((page - 1) * page_size)
            .limit(page_size)
            .all()
        )
        total_pages = (total + page_size - 1) // page_size if total else 0

        return {
            "filters": {
                "approval_status": norm_status,
                "dataset": dataset_filter,
                "schema": schema_filter,
            },
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": total_pages,
            "items": [_serialize_rpa(r, include_snapshot=False) for r in records],
            "execution_allowed": False,
            "source_modified": False,
        }
    finally:
        db.close()


def get_remediation_approval_details(approval_id: str) -> dict[str, Any] | None:
    """Retrieve full Phase 8.4 approval details, evidence snapshot, and audit history."""
    db = SessionLocal()
    try:
        record = (
            db.query(RemediationPlanApproval)
            .filter(RemediationPlanApproval.approval_id == approval_id)
            .first()
        )
        if not record:
            return None

        audit_rows = (
            db.query(RemediationPlanApprovalAuditLog)
            .filter(RemediationPlanApprovalAuditLog.approval_id == approval_id)
            .order_by(
                RemediationPlanApprovalAuditLog.created_at.asc(),
                RemediationPlanApprovalAuditLog.id.asc(),
            )
            .all()
        )
        payload = _serialize_rpa(record, include_snapshot=True)
        payload["audit_history"] = [_serialize_rpa_audit(a) for a in audit_rows]
        return payload
    finally:
        db.close()


def decide_remediation_plan_approval(
    *,
    approval_id: str,
    target_status: str,
    reviewer_id: str,
    reviewer_role: str | None = None,
    review_comment: str | None = None,
    acknowledge_warnings: bool = False,
) -> dict[str, Any]:
    """Approve or reject a pending Phase 8.4 approval after live evidence fingerprint verification."""
    if target_status not in TRANSITION_TARGET_STATUSES:
        raise ValueError(f"Unsupported target_status: {target_status}")

    clean_reviewer = reviewer_id.strip() if isinstance(reviewer_id, str) else ""
    if not clean_reviewer:
        raise ValueError("Verified reviewer_id must be a non-empty string.")

    clean_comment = (
        review_comment.strip()
        if isinstance(review_comment, str) and review_comment.strip()
        else None
    )

    db = SessionLocal()
    try:
        record = (
            db.query(RemediationPlanApproval)
            .filter(RemediationPlanApproval.approval_id == approval_id)
            .first()
        )
        if not record:
            raise RemediationApprovalNotFoundError(
                f"Remediation plan approval record not found: {approval_id}"
            )

        current_status = record.approval_status
        if current_status == target_status:
            raise RemediationApprovalConflictError(
                f"Remediation plan approval '{approval_id}' is already {target_status}."
            )
        if current_status != "pending":
            raise RemediationApprovalConflictError(
                f"Cannot transition remediation plan approval '{approval_id}' from '{current_status}' "
                f"to '{target_status}'. Only 'pending' proposals can be reviewed."
            )

        # Re-verify live Phase 7.4 approval + Phase 8.1-8.3 evidence & fingerprints before review
        try:
            live = _collect_and_verify_evidence(
                db,
                source_approval_id=record.source_approval_id,
                requested_by=clean_reviewer,
            )
        except remediation_preview.ArtifactSecurityError as exc:
            raise EvidenceIntegrityError(
                f"Evidence integrity verification failed: {exc}"
            ) from exc

        if not (
            hmac.compare_digest(live["plan_fingerprint"], record.plan_fingerprint)
            and hmac.compare_digest(live["preview_fingerprint"], record.preview_fingerprint)
            and hmac.compare_digest(live["validation_fingerprint"], record.validation_fingerprint)
        ):
            raise EvidenceIntegrityError(
                "Evidence integrity verification failed: underlying plan, preview, or validation "
                "evidence has changed since submission. Submit a fresh remediation plan approval."
            )

        if (
            target_status == "approved"
            and record.validation_status == "validation_passed_with_warnings"
            and not acknowledge_warnings
        ):
            raise WarningAcknowledgmentRequiredError(
                "Validation passed with warnings. Reviewer must explicitly set acknowledge_warnings=true "
                "to approve this validated remediation plan."
            )

        now_utc = datetime.now(timezone.utc)
        effective_ack = bool(acknowledge_warnings)

        # Atomic compare-and-swap prevents concurrent double-approval / approve+reject races
        updated_rows = (
            db.query(RemediationPlanApproval)
            .filter(
                RemediationPlanApproval.approval_id == approval_id,
                RemediationPlanApproval.approval_status == "pending",
            )
            .update(
                {
                    RemediationPlanApproval.approval_status: target_status,
                    RemediationPlanApproval.warnings_acknowledged: effective_ack,
                    RemediationPlanApproval.reviewer_id: clean_reviewer,
                    RemediationPlanApproval.reviewer_role: reviewer_role,
                    RemediationPlanApproval.review_comment: clean_comment,
                    RemediationPlanApproval.reviewed_at: now_utc,
                },
                synchronize_session=False,
            )
        )
        if updated_rows == 0:
            db.rollback()
            latest = (
                db.query(RemediationPlanApproval)
                .filter(RemediationPlanApproval.approval_id == approval_id)
                .first()
            )
            latest_status = latest.approval_status if latest else "unknown"
            raise RemediationApprovalConflictError(
                f"Concurrent approval conflict: '{approval_id}' is already '{latest_status}'."
            )

        audit_entry = RemediationPlanApprovalAuditLog(
            audit_id=f"rpaud-{uuid4().hex[:24]}",
            approval_id=approval_id,
            source_approval_id=record.source_approval_id,
            plan_id=record.plan_id,
            preview_id=record.preview_id,
            validation_id=record.validation_id,
            recommendation_id=record.recommendation_id,
            run_id=record.run_id,
            previous_status="pending",
            new_status=target_status,
            reviewer_id=clean_reviewer,
            reviewer_role=reviewer_role,
            review_comment=clean_comment,
            warnings_acknowledged=effective_ack,
            plan_fingerprint=record.plan_fingerprint,
            preview_fingerprint=record.preview_fingerprint,
            validation_fingerprint=record.validation_fingerprint,
            created_at=now_utc,
        )
        db.add(audit_entry)
        db.commit()

        refreshed = (
            db.query(RemediationPlanApproval)
            .filter(RemediationPlanApproval.approval_id == approval_id)
            .first()
        )
        audit_rows = (
            db.query(RemediationPlanApprovalAuditLog)
            .filter(RemediationPlanApprovalAuditLog.approval_id == approval_id)
            .order_by(
                RemediationPlanApprovalAuditLog.created_at.asc(),
                RemediationPlanApprovalAuditLog.id.asc(),
            )
            .all()
        )

        result = _serialize_rpa(refreshed, include_snapshot=True)
        result["evidence_integrity_verified"] = True
        result["audit_history"] = [_serialize_rpa_audit(a) for a in audit_rows]
        return result

    except (
        RemediationApprovalNotFoundError,
        RemediationApprovalEligibilityError,
        RemediationApprovalConflictError,
        EvidenceIntegrityError,
        WarningAcknowledgmentRequiredError,
    ):
        db.rollback()
        raise
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
