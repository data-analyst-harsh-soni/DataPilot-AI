from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from typing import Any
from uuid import uuid4

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.database import engine
from app.models import ApprovalAuditLog, DataOpsRun, RecommendationApproval
from app.services.recommendation_engine import _generate_recommendations_for_run


SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)

VALID_APPROVAL_STATUSES = {"pending", "approved", "rejected"}
TRANSITION_TARGET_STATUSES = {"approved", "rejected"}


class ApprovalNotFoundError(Exception):
    """Raised when an approval_id does not exist."""


class ApprovalConflictError(Exception):
    """Raised on invalid, repeated, conflicting, or concurrent state transitions."""


def _deterministic_approval_id(recommendation_id: str) -> str:
    digest = hashlib.sha256(recommendation_id.encode("utf-8")).hexdigest()[:24]
    return f"apr-{digest}"


def _serialize_approval(record: RecommendationApproval) -> dict[str, Any]:
    return {
        "approval_id": record.approval_id,
        "recommendation_id": record.recommendation_id,
        "run_id": record.run_id,
        "rule_name": record.rule_name,
        "dataset": record.dataset,
        "schema": record.schema,
        "approval_status": record.approval_status,
        "reviewer_id": record.reviewer_id,
        "reviewer_comments": record.reviewer_comments,
        "created_at": record.created_at.isoformat() if record.created_at else None,
        "reviewed_at": record.reviewed_at.isoformat() if record.reviewed_at else None,
    }


def _serialize_audit_entry(entry: ApprovalAuditLog) -> dict[str, Any]:
    return {
        "audit_id": entry.audit_id,
        "approval_id": entry.approval_id,
        "recommendation_id": entry.recommendation_id,
        "run_id": entry.run_id,
        "previous_status": entry.previous_status,
        "new_status": entry.new_status,
        "reviewer_id": entry.reviewer_id,
        "reviewer_comments": entry.reviewer_comments,
        "created_at": entry.created_at.isoformat() if entry.created_at else None,
    }


def _sync_pending_approvals(db) -> int:
    """Initialize pending approval + initial audit rows for unsynced recommendations."""
    completed_runs = (
        db.query(
            DataOpsRun.run_id,
            DataOpsRun.dataset,
            DataOpsRun.status,
            DataOpsRun.result,
            DataOpsRun.started_at,
            DataOpsRun.completed_at,
        )
        .filter(DataOpsRun.status == "completed")
        .order_by(DataOpsRun.started_at.desc())
        .all()
    )

    if not completed_runs:
        return 0

    existing_rec_ids = {
        getattr(row, "recommendation_id", None) or row[0]
        for row in db.query(RecommendationApproval.recommendation_id).all()
    }

    created_count = 0
    now_utc = datetime.now(timezone.utc)

    for run_row in completed_runs:
        generated = _generate_recommendations_for_run(
            run_id=run_row.run_id,
            dataset=run_row.dataset,
            pipeline_status=run_row.status,
            result=run_row.result,
            started_at=run_row.started_at,
            completed_at=run_row.completed_at,
        )

        for rec in generated["recommendations"]:
            rec_id = rec["recommendation_id"]
            if rec_id in existing_rec_ids:
                continue

            existing_rec_ids.add(rec_id)
            approval_id = _deterministic_approval_id(rec_id)

            approval_row = RecommendationApproval(
                approval_id=approval_id,
                recommendation_id=rec_id,
                run_id=run_row.run_id,
                rule_name=rec["rule_name"],
                dataset=rec["dataset"],
                schema=rec["schema"],
                approval_status="pending",
                reviewer_id=None,
                reviewer_comments=None,
                created_at=now_utc,
                reviewed_at=None,
            )
            audit_row = ApprovalAuditLog(
                audit_id=f"aud-{uuid4().hex[:24]}",
                approval_id=approval_id,
                recommendation_id=rec_id,
                run_id=run_row.run_id,
                previous_status=None,
                new_status="pending",
                reviewer_id="system",
                reviewer_comments="Initial pending approval state created from recommendation.",
                created_at=now_utc,
            )

            try:
                db.add(approval_row)
                db.flush()
                db.add(audit_row)
                db.commit()
                created_count += 1
            except IntegrityError:
                db.rollback()

    return created_count


def sync_pending_approvals() -> dict[str, Any]:
    """Controlled internal/admin synchronization of pending approval records."""
    db = SessionLocal()
    try:
        created = _sync_pending_approvals(db)
        total = db.query(RecommendationApproval).count()
        return {
            "status": "completed",
            "created_pending_approvals": created,
            "total_approval_records": total,
        }
    finally:
        db.close()


def list_approvals(
    *,
    approval_status: str | None = None,
    dataset: str | None = None,
    schema: str | None = None,
    page: int = 1,
    page_size: int = 10,
) -> dict[str, Any]:
    """List persisted recommendation approvals (strictly read-only)."""
    norm_status = (
        approval_status.strip().lower()
        if approval_status and approval_status.strip()
        else None
    )
    dataset_filter = dataset.strip() if dataset and dataset.strip() else None
    schema_filter = schema.strip().lower() if schema and schema.strip() else None

    db = SessionLocal()
    try:
        query = db.query(RecommendationApproval)

        if norm_status:
            query = query.filter(RecommendationApproval.approval_status == norm_status)
        if dataset_filter:
            query = query.filter(
                RecommendationApproval.dataset.ilike(f"%{dataset_filter}%")
            )
        if schema_filter:
            query = query.filter(
                RecommendationApproval.schema.ilike(schema_filter)
            )

        total = query.count()
        records = (
            query.order_by(
                RecommendationApproval.created_at.desc(),
                RecommendationApproval.id.desc(),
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
            "items": [_serialize_approval(record) for record in records],
        }
    finally:
        db.close()


def _lookup_recommendation_details(db, run_id: str, recommendation_id: str) -> dict[str, Any] | None:
    run_record = (
        db.query(
            DataOpsRun.run_id,
            DataOpsRun.dataset,
            DataOpsRun.status,
            DataOpsRun.result,
            DataOpsRun.started_at,
            DataOpsRun.completed_at,
        )
        .filter(DataOpsRun.run_id == run_id)
        .first()
    )
    if not run_record:
        return None

    generated = _generate_recommendations_for_run(
        run_id=run_record.run_id,
        dataset=run_record.dataset,
        pipeline_status=run_record.status,
        result=run_record.result,
        started_at=run_record.started_at,
        completed_at=run_record.completed_at,
    )
    for rec in generated["recommendations"]:
        if rec["recommendation_id"] == recommendation_id:
            return rec
    return None


def get_approval_details(approval_id: str) -> dict[str, Any] | None:
    """Retrieve full approval details, recommendation context, and immutable audit history."""
    db = SessionLocal()
    try:
        record = (
            db.query(RecommendationApproval)
            .filter(RecommendationApproval.approval_id == approval_id)
            .first()
        )
        if not record:
            return None

        audit_rows = (
            db.query(ApprovalAuditLog)
            .filter(ApprovalAuditLog.approval_id == approval_id)
            .order_by(ApprovalAuditLog.created_at.asc(), ApprovalAuditLog.id.asc())
            .all()
        )
        rec_details = _lookup_recommendation_details(
            db,
            record.run_id,
            record.recommendation_id,
        )

        payload = _serialize_approval(record)
        payload["recommendation_details"] = rec_details
        payload["audit_history"] = [
            _serialize_audit_entry(entry) for entry in audit_rows
        ]
        return payload
    finally:
        db.close()


def decide_approval(
    *,
    approval_id: str,
    target_status: str,
    reviewer_id: str,
    reviewer_role: str | None = None,
    reviewer_comments: str | None = None,
) -> dict[str, Any]:
    """Transition a pending approval to approved or rejected with an immutable audit entry."""
    if target_status not in TRANSITION_TARGET_STATUSES:
        raise ValueError(f"Unsupported target_status: {target_status}")

    clean_reviewer = reviewer_id.strip() if isinstance(reviewer_id, str) else ""
    if not clean_reviewer:
        raise ValueError("Verified reviewer_id must be a non-empty string")

    clean_comments = (
        reviewer_comments.strip()
        if isinstance(reviewer_comments, str) and reviewer_comments.strip()
        else None
    )

    db = SessionLocal()
    try:
        record = (
            db.query(RecommendationApproval)
            .filter(RecommendationApproval.approval_id == approval_id)
            .first()
        )
        if not record:
            raise ApprovalNotFoundError(f"Approval record not found: {approval_id}")

        current_status = record.approval_status
        if current_status == target_status:
            raise ApprovalConflictError(
                f"Recommendation approval '{approval_id}' is already {target_status}."
            )
        if current_status != "pending":
            raise ApprovalConflictError(
                f"Cannot transition approval '{approval_id}' from '{current_status}' "
                f"to '{target_status}'. Only 'pending' recommendations can be reviewed."
            )

        now_utc = datetime.now(timezone.utc)

        # Atomic compare-and-swap guard prevents concurrent double-transitions
        updated_rows = (
            db.query(RecommendationApproval)
            .filter(
                RecommendationApproval.approval_id == approval_id,
                RecommendationApproval.approval_status == "pending",
            )
            .update(
                {
                    RecommendationApproval.approval_status: target_status,
                    RecommendationApproval.reviewer_id: clean_reviewer,
                    RecommendationApproval.reviewer_comments: clean_comments,
                    RecommendationApproval.reviewed_at: now_utc,
                },
                synchronize_session=False,
            )
        )

        if updated_rows == 0:
            db.rollback()
            latest = (
                db.query(RecommendationApproval)
                .filter(RecommendationApproval.approval_id == approval_id)
                .first()
            )
            latest_status = latest.approval_status if latest else "unknown"
            raise ApprovalConflictError(
                f"Concurrent approval conflict: '{approval_id}' is already '{latest_status}'."
            )

        audit_entry = ApprovalAuditLog(
            audit_id=f"aud-{uuid4().hex[:24]}",
            approval_id=approval_id,
            recommendation_id=record.recommendation_id,
            run_id=record.run_id,
            previous_status="pending",
            new_status=target_status,
            reviewer_id=clean_reviewer,
            reviewer_comments=clean_comments,
            created_at=now_utc,
        )
        db.add(audit_entry)
        db.commit()

        # Re-read updated record and full immutable audit history
        refreshed = (
            db.query(RecommendationApproval)
            .filter(RecommendationApproval.approval_id == approval_id)
            .first()
        )
        audit_rows = (
            db.query(ApprovalAuditLog)
            .filter(ApprovalAuditLog.approval_id == approval_id)
            .order_by(ApprovalAuditLog.created_at.asc(), ApprovalAuditLog.id.asc())
            .all()
        )

        result = _serialize_approval(refreshed)
        result["audit_history"] = [_serialize_audit_entry(e) for e in audit_rows]
        result["remediation_executed"] = False
        result["auth_type"] = "jwt_bearer"
        if reviewer_role:
            result["reviewer_role"] = reviewer_role
        return result

    except (ApprovalNotFoundError, ApprovalConflictError):
        db.rollback()
        raise
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
