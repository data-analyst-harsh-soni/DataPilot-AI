from datetime import datetime, timezone
import re

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    DDL,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    event,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import declarative_base

from app.database import engine


Base = declarative_base()


class QualityRun(Base):
    __tablename__ = "quality_runs"

    id = Column(Integer, primary_key=True, index=True)
    dataset = Column(String(255), nullable=False)
    total_records = Column(Integer, nullable=False)
    valid_records = Column(Integer, nullable=False)
    invalid_records = Column(Integer, nullable=False)
    quality_score = Column(Float, nullable=False)
    issues = Column(JSONB, nullable=False)

    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class DataOpsRun(Base):
    __tablename__ = "dataops_runs"
    __table_args__ = (
        Index("ix_dataops_runs_status_started_at", "status", "started_at"),
        Index("ix_dataops_runs_dataset_started_at", "dataset", "started_at"),
        Index("ix_dataops_runs_started_at", "started_at"),
    )

    id = Column(Integer, primary_key=True, index=True)

    run_id = Column(String(64), unique=True, nullable=False, index=True)
    dataset = Column(String(255), nullable=False)

    status = Column(String(30), nullable=False)

    stages = Column(JSONB, nullable=False)
    result = Column(JSONB, nullable=True)

    error = Column(Text, nullable=True)

    started_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    completed_at = Column(DateTime(timezone=True), nullable=True)

    duration_ms = Column(Float, nullable=True)


class RecommendationApproval(Base):
    __tablename__ = "recommendation_approvals"
    __table_args__ = (
        CheckConstraint(
            "approval_status IN ('pending', 'approved', 'rejected')",
            name="ck_recommendation_approvals_status",
        ),
        Index(
            "ix_approvals_status_dataset_schema",
            "approval_status",
            "dataset",
            "schema",
        ),
    )

    id = Column(Integer, primary_key=True, index=True)
    approval_id = Column(String(64), unique=True, nullable=False, index=True)
    recommendation_id = Column(String(160), unique=True, nullable=False, index=True)
    run_id = Column(
        String(64),
        ForeignKey("dataops_runs.run_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    rule_name = Column(String(120), nullable=False)
    dataset = Column(String(255), nullable=False, index=True)
    schema = Column(String(100), nullable=False, index=True)
    approval_status = Column(
        String(20),
        nullable=False,
        default="pending",
        index=True,
    )
    reviewer_id = Column(String(120), nullable=True)
    reviewer_comments = Column(Text, nullable=True)

    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    reviewed_at = Column(DateTime(timezone=True), nullable=True)


class ApprovalAuditLog(Base):
    __tablename__ = "approval_audit_logs"
    __table_args__ = (
        CheckConstraint(
            "new_status IN ('pending', 'approved', 'rejected')",
            name="ck_approval_audit_logs_new_status",
        ),
        Index(
            "ix_audit_approval_created",
            "approval_id",
            "created_at",
        ),
    )

    id = Column(Integer, primary_key=True, index=True)
    audit_id = Column(String(64), unique=True, nullable=False, index=True)
    approval_id = Column(
        String(64),
        ForeignKey("recommendation_approvals.approval_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    recommendation_id = Column(String(160), nullable=False, index=True)
    run_id = Column(
        String(64),
        ForeignKey("dataops_runs.run_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    previous_status = Column(String(20), nullable=True)
    new_status = Column(String(20), nullable=False)
    reviewer_id = Column(String(120), nullable=True)
    reviewer_comments = Column(Text, nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )


class RemediationPlanApproval(Base):
    __tablename__ = "remediation_plan_approvals"
    __table_args__ = (
        CheckConstraint(
            "approval_status IN ('pending', 'approved', 'rejected')",
            name="ck_remediation_plan_approvals_status",
        ),
        CheckConstraint(
            "validation_status IN ('validation_passed', 'validation_passed_with_warnings')",
            name="ck_remediation_plan_approvals_val_status",
        ),
        UniqueConstraint(
            "plan_id",
            "plan_fingerprint",
            "preview_fingerprint",
            "validation_fingerprint",
            name="uq_remediation_plan_approvals_evidence",
        ),
        Index(
            "ix_rpa_status_dataset_schema",
            "approval_status",
            "dataset",
            "schema",
        ),
    )

    id = Column(Integer, primary_key=True, index=True)
    approval_id = Column(String(64), unique=True, nullable=False, index=True)
    source_approval_id = Column(
        String(64),
        ForeignKey("recommendation_approvals.approval_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    plan_id = Column(String(64), nullable=False, index=True)
    preview_id = Column(String(64), nullable=False, index=True)
    validation_id = Column(String(64), nullable=False, index=True)
    recommendation_id = Column(String(160), nullable=False, index=True)
    run_id = Column(
        String(64),
        ForeignKey("dataops_runs.run_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    dataset = Column(String(255), nullable=False, index=True)
    schema = Column(String(100), nullable=False, index=True)
    rule_name = Column(String(120), nullable=False)
    validation_status = Column(String(40), nullable=False)
    approval_status = Column(
        String(20),
        nullable=False,
        default="pending",
        index=True,
    )
    warnings_acknowledged = Column(Boolean, nullable=False, default=False)
    reviewer_id = Column(String(120), nullable=True)
    reviewer_role = Column(String(50), nullable=True)
    review_comment = Column(Text, nullable=True)
    plan_fingerprint = Column(String(64), nullable=False)
    preview_fingerprint = Column(String(64), nullable=False)
    validation_fingerprint = Column(String(64), nullable=False)
    evidence_snapshot = Column(JSONB, nullable=False)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    reviewed_at = Column(DateTime(timezone=True), nullable=True)


class RemediationPlanApprovalAuditLog(Base):
    __tablename__ = "remediation_plan_approval_audit_logs"
    __table_args__ = (
        CheckConstraint(
            "new_status IN ('pending', 'approved', 'rejected')",
            name="ck_rpa_audit_logs_new_status",
        ),
        Index(
            "ix_rpa_audit_approval_created",
            "approval_id",
            "created_at",
        ),
    )

    id = Column(Integer, primary_key=True, index=True)
    audit_id = Column(String(64), unique=True, nullable=False, index=True)
    approval_id = Column(
        String(64),
        ForeignKey("remediation_plan_approvals.approval_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    source_approval_id = Column(
        String(64),
        ForeignKey("recommendation_approvals.approval_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    plan_id = Column(String(64), nullable=False, index=True)
    preview_id = Column(String(64), nullable=False, index=True)
    validation_id = Column(String(64), nullable=False, index=True)
    recommendation_id = Column(String(160), nullable=False, index=True)
    run_id = Column(
        String(64),
        ForeignKey("dataops_runs.run_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    previous_status = Column(String(20), nullable=True)
    new_status = Column(String(20), nullable=False)
    reviewer_id = Column(String(120), nullable=True)
    reviewer_role = Column(String(50), nullable=True)
    review_comment = Column(Text, nullable=True)
    warnings_acknowledged = Column(Boolean, nullable=False, default=False)
    plan_fingerprint = Column(String(64), nullable=False)
    preview_fingerprint = Column(String(64), nullable=False)
    validation_fingerprint = Column(String(64), nullable=False)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )


class RemediationExecution(Base):
    __tablename__ = "remediation_executions"
    __table_args__ = (
        CheckConstraint(
            "execution_status IN ('pending', 'running', 'completed', 'failed', 'discarded')",
            name="ck_remediation_executions_status",
        ),
        CheckConstraint(
            "execution_mode = 'isolated_staging_only'",
            name="ck_remediation_executions_mode",
        ),
        CheckConstraint(
            "artifact_lifecycle_status IS NULL OR artifact_lifecycle_status IN ('available', 'archived', 'discarded', 'missing', 'corrupted', 'manual_review_required')",
            name="ck_remediation_executions_lifecycle_status",
        ),
        Index(
            "uq_rem_exec_active_approval",
            "approval_id",
            unique=True,
            sqlite_where=text("execution_status IN ('pending', 'running', 'completed')"),
            postgresql_where=text("execution_status IN ('pending', 'running', 'completed')"),
        ),
        Index(
            "ix_rem_exec_status_dataset_run",
            "execution_status",
            "dataset",
            "run_id",
        ),
    )

    id = Column(Integer, primary_key=True, index=True)
    execution_id = Column(String(64), unique=True, nullable=False, index=True)
    approval_id = Column(
        String(64),
        ForeignKey("remediation_plan_approvals.approval_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    source_approval_id = Column(
        String(64),
        ForeignKey("recommendation_approvals.approval_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    plan_id = Column(String(64), nullable=False, index=True)
    preview_id = Column(String(64), nullable=False, index=True)
    validation_id = Column(String(64), nullable=False, index=True)
    recommendation_id = Column(String(160), nullable=False, index=True)
    run_id = Column(
        String(64),
        ForeignKey("dataops_runs.run_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    dataset = Column(String(255), nullable=False, index=True)
    schema_name = Column(String(100), nullable=False, index=True)
    execution_status = Column(
        String(20),
        nullable=False,
        default="pending",
        index=True,
    )
    execution_mode = Column(
        String(40),
        nullable=False,
        default="isolated_staging_only",
    )
    source_artifact_name = Column(String(255), nullable=False)
    source_sha256 = Column(String(64), nullable=True)
    staging_artifact_path = Column(Text, nullable=True)
    staging_sha256 = Column(String(64), nullable=True)
    actions_attempted = Column(Integer, nullable=False, default=0)
    actions_succeeded = Column(Integer, nullable=False, default=0)
    actions_failed = Column(Integer, nullable=False, default=0)
    rows_changed = Column(Integer, nullable=False, default=0)
    cells_changed = Column(Integer, nullable=False, default=0)
    post_validation_status = Column(String(40), nullable=True)
    execution_started_at = Column(DateTime(timezone=True), nullable=True)
    execution_completed_at = Column(DateTime(timezone=True), nullable=True)
    error_summary = Column(Text, nullable=True)
    artifact_lifecycle_status = Column(String(30), nullable=True, index=True)
    archived_artifact_path = Column(Text, nullable=True)
    archived_sha256 = Column(String(64), nullable=True)
    archived_at = Column(DateTime(timezone=True), nullable=True)
    discarded_at = Column(DateTime(timezone=True), nullable=True)
    retention_expires_at = Column(DateTime(timezone=True), nullable=True, index=True)
    recovery_status = Column(String(40), nullable=True, index=True)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )


class RemediationExecutionAuditLog(Base):
    __tablename__ = "remediation_execution_audit_logs"
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'running', 'completed', 'failed', 'discarded')",
            name="ck_rem_exec_audit_status",
        ),
        Index(
            "ix_rem_exec_audit_exec_created",
            "execution_id",
            "created_at",
        ),
    )

    id = Column(Integer, primary_key=True, index=True)
    audit_id = Column(String(64), unique=True, nullable=False, index=True)
    execution_id = Column(
        String(64),
        ForeignKey("remediation_executions.execution_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    approval_id = Column(
        String(64),
        ForeignKey("remediation_plan_approvals.approval_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    plan_id = Column(String(64), nullable=False, index=True)
    action = Column(String(120), nullable=False)
    actor_id = Column(String(120), nullable=False)
    actor_role = Column(String(50), nullable=True)
    source_sha256 = Column(String(64), nullable=True)
    staging_sha256 = Column(String(64), nullable=True)
    status = Column(String(20), nullable=False)
    error_summary = Column(Text, nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )


class RemediationArtifactLifecycleAuditLog(Base):
    __tablename__ = "remediation_artifact_lifecycle_audit_logs"
    __table_args__ = (
        CheckConstraint(
            "new_lifecycle_status IS NULL OR new_lifecycle_status IN ('available', 'archived', 'discarded', 'missing', 'corrupted', 'manual_review_required')",
            name="ck_rem_lifecycle_audit_new_status",
        ),
        Index(
            "ix_rem_lifecycle_audit_exec_created",
            "execution_id",
            "created_at",
        ),
    )

    id = Column(Integer, primary_key=True, index=True)
    audit_id = Column(String(64), unique=True, nullable=False, index=True)
    execution_id = Column(
        String(64),
        ForeignKey("remediation_executions.execution_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    action = Column(String(80), nullable=False)
    actor_id = Column(String(120), nullable=False)
    actor_role = Column(String(50), nullable=True)
    previous_lifecycle_status = Column(String(30), nullable=True)
    new_lifecycle_status = Column(String(30), nullable=True)
    recovery_status = Column(String(40), nullable=True)
    artifact_path = Column(Text, nullable=True)
    artifact_sha256 = Column(String(64), nullable=True)
    details = Column(Text, nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )


class ScheduledJob(Base):
    __tablename__ = "scheduled_jobs"
    __table_args__ = (
        CheckConstraint(
            "schedule_type IN ('once', 'interval', 'cron')",
            name="ck_scheduled_jobs_type",
        ),
        CheckConstraint(
            "schedule_status IN ('active', 'paused', 'completed', 'disabled')",
            name="ck_scheduled_jobs_status",
        ),
        CheckConstraint("priority >= 1 AND priority <= 1000", name="ck_scheduled_jobs_priority"),
        CheckConstraint("max_attempts >= 1 AND max_attempts <= 20", name="ck_scheduled_jobs_max_attempts"),
        Index("ix_scheduled_jobs_due", "enabled", "schedule_status", "next_run_at"),
    )

    id = Column(Integer, primary_key=True, index=True)
    schedule_id = Column(String(64), unique=True, nullable=False, index=True)
    schedule_name = Column(String(120), unique=True, nullable=False)
    description = Column(Text, nullable=True)
    job_type = Column(String(50), nullable=False, default="dataops_pipeline")
    schedule_type = Column(String(20), nullable=False)
    schedule_expression = Column(String(120), nullable=False)
    timezone_name = Column(String(64), nullable=False, default="UTC")
    enabled = Column(Boolean, nullable=False, default=True, index=True)
    schedule_status = Column(String(20), nullable=False, default="active", index=True)
    allow_overlap = Column(Boolean, nullable=False, default=False)
    priority = Column(Integer, nullable=False, default=100)
    max_attempts = Column(Integer, nullable=False, default=3)
    dataset_name = Column(String(255), nullable=False)
    original_filename = Column(String(255), nullable=False)
    input_artifact_path = Column(Text, nullable=False)
    input_artifact_sha256 = Column(String(64), nullable=False)
    owner_id = Column(String(120), nullable=False, index=True)
    owner_role = Column(String(50), nullable=True)
    next_run_at = Column(DateTime(timezone=True), nullable=True, index=True)
    last_run_at = Column(DateTime(timezone=True), nullable=True)
    last_job_id = Column(String(64), nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class BackgroundJob(Base):
    __tablename__ = "background_jobs"
    __table_args__ = (
        CheckConstraint(
            "job_status IN ('queued', 'scheduled', 'running', 'retry_wait', 'completed', 'failed', 'cancelled')",
            name="ck_background_jobs_status",
        ),
        CheckConstraint("priority >= 1 AND priority <= 1000", name="ck_background_jobs_priority"),
        CheckConstraint("attempt_count >= 0", name="ck_background_jobs_attempts"),
        CheckConstraint("max_attempts >= 1 AND max_attempts <= 20", name="ck_background_jobs_max_attempts"),
        UniqueConstraint(
            "schedule_id",
            "schedule_occurrence_key",
            name="uq_bg_jobs_schedule_occurrence",
        ),
        Index(
            "ix_bg_jobs_claim_queue",
            "job_status",
            "priority",
            "scheduled_at",
            "next_retry_at",
            "created_at",
        ),
        Index("ix_bg_jobs_lease_expiry", "job_status", "lease_expires_at"),
    )

    id = Column(Integer, primary_key=True, index=True)
    job_id = Column(String(64), unique=True, nullable=False, index=True)
    job_type = Column(String(50), nullable=False, default="dataops_pipeline", index=True)
    job_status = Column(String(20), nullable=False, default="queued", index=True)
    priority = Column(Integer, nullable=False, default=100)
    dataset_name = Column(String(255), nullable=False, index=True)
    original_filename = Column(String(255), nullable=False)
    input_artifact_path = Column(Text, nullable=False)
    input_artifact_sha256 = Column(String(64), nullable=False)
    artifact_cleaned_at = Column(DateTime(timezone=True), nullable=True)
    created_by = Column(String(120), nullable=False, index=True)
    created_role = Column(String(50), nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )
    scheduled_at = Column(DateTime(timezone=True), nullable=True, index=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    duration_ms = Column(Float, nullable=True)
    attempt_count = Column(Integer, nullable=False, default=0)
    max_attempts = Column(Integer, nullable=False, default=3)
    next_retry_at = Column(DateTime(timezone=True), nullable=True, index=True)
    last_error_category = Column(String(60), nullable=True)
    safe_error_summary = Column(Text, nullable=True)
    result_reference = Column(
        String(64),
        ForeignKey("dataops_runs.run_id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    worker_id = Column(String(120), nullable=True, index=True)
    lease_expires_at = Column(DateTime(timezone=True), nullable=True, index=True)
    heartbeat_at = Column(DateTime(timezone=True), nullable=True)
    idempotency_key = Column(String(160), unique=True, nullable=True, index=True)
    schedule_id = Column(
        String(64),
        ForeignKey("scheduled_jobs.schedule_id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    schedule_occurrence_key = Column(String(120), nullable=True)
    cancelled_at = Column(DateTime(timezone=True), nullable=True)
    cancelled_by = Column(String(120), nullable=True)


class BackgroundJobEvent(Base):
    __tablename__ = "background_job_events"
    __table_args__ = (
        CheckConstraint(
            "new_status IN ('queued', 'scheduled', 'running', 'retry_wait', 'completed', 'failed', 'cancelled')",
            name="ck_bg_job_events_new_status",
        ),
        Index("ix_bg_job_events_job_created", "job_id", "created_at"),
    )

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(String(64), unique=True, nullable=False, index=True)
    job_id = Column(
        String(64),
        ForeignKey("background_jobs.job_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    previous_status = Column(String(20), nullable=True)
    new_status = Column(String(20), nullable=False)
    event_type = Column(String(40), nullable=False)
    attempt_number = Column(Integer, nullable=False, default=0)
    worker_id = Column(String(120), nullable=True)
    actor_id = Column(String(120), nullable=True)
    error_category = Column(String(60), nullable=True)
    safe_details = Column(Text, nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )


class WorkerHeartbeat(Base):
    __tablename__ = "worker_heartbeats"
    __table_args__ = (
        CheckConstraint(
            "status IN ('starting', 'idle', 'busy', 'stopped', 'stale')",
            name="ck_worker_heartbeats_status",
        ),
    )

    worker_id = Column(String(120), primary_key=True)
    worker_type = Column(String(30), nullable=False, default="job_worker")
    status = Column(String(20), nullable=False, default="idle")
    active_job_id = Column(String(64), nullable=True)
    last_heartbeat_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )
    last_successful_at = Column(DateTime(timezone=True), nullable=True)
    started_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    jobs_processed = Column(Integer, nullable=False, default=0)
    jobs_failed = Column(Integer, nullable=False, default=0)


class SchedulerLeaderLock(Base):
    __tablename__ = "scheduler_leader_locks"

    lock_name = Column(String(64), primary_key=True)
    leader_id = Column(String(120), nullable=False)
    acquired_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    lease_expires_at = Column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
    )


class AlertRule(Base):
    __tablename__ = "alert_rules"
    __table_args__ = (
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_alert_rules_severity",
        ),
        CheckConstraint("cooldown_seconds >= 0", name="ck_alert_rules_cooldown"),
        Index("ix_alert_rules_event_enabled", "event_type", "enabled"),
    )

    id = Column(Integer, primary_key=True, index=True)
    rule_id = Column(String(64), unique=True, nullable=False, index=True)
    rule_name = Column(String(120), unique=True, nullable=False)
    event_type = Column(String(60), nullable=False, index=True)
    enabled = Column(Boolean, nullable=False, default=True, index=True)
    severity = Column(String(20), nullable=False, default="high")
    threshold_configuration = Column(JSONB, nullable=False, default=dict)
    channel_configuration = Column(JSONB, nullable=False, default=dict)
    cooldown_seconds = Column(Integer, nullable=False, default=300)
    created_by = Column(String(120), nullable=False)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class Notification(Base):
    __tablename__ = "notifications"
    __table_args__ = (
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_notifications_severity",
        ),
        CheckConstraint(
            "status IN ('unread', 'read', 'acknowledged', 'resolved')",
            name="ck_notifications_status",
        ),
        CheckConstraint("occurrence_count >= 1", name="ck_notifications_occ_count"),
        Index("ix_notifications_status_sev_created", "status", "severity", "created_at"),
        Index("ix_notifications_source", "source_type", "source_id"),
    )

    id = Column(Integer, primary_key=True, index=True)
    notification_id = Column(String(64), unique=True, nullable=False, index=True)
    rule_id = Column(
        String(64),
        ForeignKey("alert_rules.rule_id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    event_type = Column(String(60), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    message = Column(Text, nullable=False)
    severity = Column(String(20), nullable=False, default="high", index=True)
    source_type = Column(String(60), nullable=False)
    source_id = Column(String(120), nullable=False)
    status = Column(String(20), nullable=False, default="unread", index=True)
    dedup_key = Column(String(200), unique=True, nullable=True, index=True)
    occurrence_count = Column(Integer, nullable=False, default=1)
    owner_id = Column(String(120), nullable=True, index=True)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )
    last_occurred_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    read_at = Column(DateTime(timezone=True), nullable=True)
    read_by = Column(String(120), nullable=True)
    acknowledged_at = Column(DateTime(timezone=True), nullable=True)
    acknowledged_by = Column(String(120), nullable=True)
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    resolved_by = Column(String(120), nullable=True)
    metadata_json = Column(JSONB, nullable=False, default=dict)


class NotificationDelivery(Base):
    __tablename__ = "notification_deliveries"
    __table_args__ = (
        CheckConstraint(
            "channel IN ('in_app', 'webhook', 'email', 'slack')",
            name="ck_notification_deliveries_channel",
        ),
        CheckConstraint(
            "delivery_status IN ('pending', 'processing', 'delivered', 'retry_wait', 'failed', 'skipped_unconfigured')",
            name="ck_notification_deliveries_status",
        ),
        CheckConstraint("attempt_count >= 0", name="ck_notification_deliveries_attempts"),
        CheckConstraint("max_attempts >= 1 AND max_attempts <= 20", name="ck_notification_deliveries_max_attempts"),
        Index(
            "ix_notif_deliv_claim_queue",
            "delivery_status",
            "next_retry_at",
            "created_at",
        ),
        Index("ix_notif_deliv_lease", "delivery_status", "lease_expires_at"),
    )

    id = Column(Integer, primary_key=True, index=True)
    delivery_id = Column(String(64), unique=True, nullable=False, index=True)
    notification_id = Column(
        String(64),
        ForeignKey("notifications.notification_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    channel = Column(String(30), nullable=False, index=True)
    recipient_reference = Column(String(255), nullable=False)
    delivery_status = Column(String(30), nullable=False, default="pending", index=True)
    idempotency_key = Column(String(200), unique=True, nullable=False, index=True)
    attempt_count = Column(Integer, nullable=False, default=0)
    max_attempts = Column(Integer, nullable=False, default=3)
    next_retry_at = Column(DateTime(timezone=True), nullable=True, index=True)
    sent_at = Column(DateTime(timezone=True), nullable=True)
    worker_id = Column(String(120), nullable=True, index=True)
    lease_expires_at = Column(DateTime(timezone=True), nullable=True, index=True)
    last_error_category = Column(String(60), nullable=True)
    safe_error_summary = Column(Text, nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class NotificationAuditLog(Base):
    __tablename__ = "notification_audit_logs"
    __table_args__ = (
        Index("ix_notif_audit_notif_created", "notification_id", "created_at"),
    )

    id = Column(Integer, primary_key=True, index=True)
    audit_id = Column(String(64), unique=True, nullable=False, index=True)
    notification_id = Column(
        String(64),
        ForeignKey("notifications.notification_id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    rule_id = Column(
        String(64),
        ForeignKey("alert_rules.rule_id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    delivery_id = Column(String(64), nullable=True, index=True)
    action = Column(String(60), nullable=False)
    actor_id = Column(String(120), nullable=False)
    actor_role = Column(String(50), nullable=True)
    previous_status = Column(String(30), nullable=True)
    new_status = Column(String(30), nullable=True)
    safe_details = Column(Text, nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )


class ArtifactRetentionPolicy(Base):
    __tablename__ = "artifact_retention_policies"
    __table_args__ = (
        CheckConstraint(
            "artifact_type IN ('raw_upload', 'processed_data', 'quarantine_data', 'job_input', 'remediation_staging', 'remediation_archive', 'temporary_artifact')",
            name="ck_artifact_policies_type",
        ),
        CheckConstraint("retention_days >= 1", name="ck_artifact_policies_retention_days"),
        CheckConstraint("minimum_age_hours >= 0", name="ck_artifact_policies_min_age_hours"),
    )

    id = Column(Integer, primary_key=True, index=True)
    policy_id = Column(String(64), unique=True, nullable=False, index=True)
    policy_name = Column(String(120), unique=True, nullable=False)
    artifact_type = Column(String(40), unique=True, nullable=False, index=True)
    retention_days = Column(Integer, nullable=False, default=30)
    enabled = Column(Boolean, nullable=False, default=True, index=True)
    archive_before_delete = Column(Boolean, nullable=False, default=False)
    minimum_age_hours = Column(Integer, nullable=False, default=24)
    preserve_if_referenced = Column(Boolean, nullable=False, default=True)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    updated_by = Column(String(120), nullable=False)


class ArtifactRegistry(Base):
    __tablename__ = "artifact_registry"
    __table_args__ = (
        CheckConstraint(
            "artifact_type IN ('raw_upload', 'processed_data', 'quarantine_data', 'job_input', 'remediation_staging', 'remediation_archive', 'temporary_artifact')",
            name="ck_artifact_registry_type",
        ),
        CheckConstraint(
            "artifact_status IN ('active', 'retained', 'eligible_for_cleanup', 'archived', 'deleted', 'missing', 'corrupted', 'manual_review_required')",
            name="ck_artifact_registry_status",
        ),
        CheckConstraint(
            "integrity_status IN ('verified', 'unverified', 'missing', 'corrupted', 'manual_review_required')",
            name="ck_artifact_registry_integrity",
        ),
        Index("ix_artifact_registry_type_status", "artifact_type", "artifact_status"),
    )

    id = Column(Integer, primary_key=True, index=True)
    artifact_id = Column(String(64), unique=True, nullable=False, index=True)
    artifact_name = Column(String(255), nullable=False)
    artifact_type = Column(String(40), nullable=False, index=True)
    storage_backend = Column(String(30), nullable=False, default="local_filesystem")
    storage_path = Column(Text, unique=True, nullable=False)
    original_filename = Column(String(255), nullable=True)
    file_extension = Column(String(20), nullable=True)
    mime_type = Column(String(120), nullable=True)
    file_size_bytes = Column(BigInteger, nullable=True)
    sha256_checksum = Column(String(64), nullable=True)
    artifact_status = Column(String(30), nullable=False, default="active", index=True)
    retention_hold = Column(Boolean, nullable=False, default=False, index=True)
    source_module = Column(String(80), nullable=True)
    source_reference_id = Column(String(120), nullable=True)
    related_run_id = Column(
        String(64),
        ForeignKey("dataops_runs.run_id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    related_job_id = Column(
        String(64),
        ForeignKey("background_jobs.job_id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    related_execution_id = Column(
        String(64),
        ForeignKey("remediation_executions.execution_id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    created_by = Column(String(120), nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )
    last_accessed_at = Column(DateTime(timezone=True), nullable=True)
    last_verified_at = Column(DateTime(timezone=True), nullable=True)
    retention_policy_id = Column(
        String(64),
        ForeignKey("artifact_retention_policies.policy_id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    retention_expires_at = Column(DateTime(timezone=True), nullable=True, index=True)
    archived_at = Column(DateTime(timezone=True), nullable=True)
    deleted_at = Column(DateTime(timezone=True), nullable=True)
    integrity_status = Column(String(30), nullable=False, default="unverified", index=True)
    metadata_json = Column(JSONB, nullable=False, default=dict)


class ArtifactStorageAuditLog(Base):
    __tablename__ = "artifact_storage_audit_logs"
    __table_args__ = (
        Index("ix_art_storage_audit_art_created", "artifact_id", "created_at"),
    )

    id = Column(Integer, primary_key=True, index=True)
    audit_id = Column(String(64), unique=True, nullable=False, index=True)
    artifact_id = Column(
        String(64),
        ForeignKey("artifact_registry.artifact_id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    policy_id = Column(
        String(64),
        ForeignKey("artifact_retention_policies.policy_id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    action = Column(String(60), nullable=False)
    actor_id = Column(String(120), nullable=False)
    actor_role = Column(String(50), nullable=True)
    previous_status = Column(String(30), nullable=True)
    new_status = Column(String(30), nullable=True)
    details = Column(Text, nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint(
            "role IN ('admin', 'data_steward', 'reviewer', 'viewer')",
            name="ck_users_role",
        ),
        CheckConstraint(
            "username = lower(username) AND length(trim(username)) >= 3",
            name="ck_users_username_norm",
        ),
        CheckConstraint(
            "email = lower(email) AND email LIKE '%_@%_._%'",
            name="ck_users_email_norm",
        ),
        Index("ix_users_role_active", "role", "is_active"),
        Index(
            "uq_users_single_bootstrap_admin",
            "is_bootstrap_admin",
            unique=True,
            postgresql_where=text("is_bootstrap_admin IS TRUE"),
            sqlite_where=text("is_bootstrap_admin = 1"),
        ),
        CheckConstraint(
            "token_version >= 1",
            name="ck_users_token_version_positive",
        ),
    )

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    password_hash = Column(Text, nullable=False)
    role = Column(String(32), nullable=False, index=True)
    is_active = Column(Boolean, nullable=False, default=True, index=True)
    is_bootstrap_admin = Column(Boolean, nullable=False, default=False)
    token_version = Column(
        Integer,
        nullable=False,
        default=1,
        server_default=text("1"),
    )
    password_changed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    last_login_at = Column(DateTime(timezone=True), nullable=True)


class RevokedToken(Base):
    __tablename__ = "revoked_tokens"
    __table_args__ = (
        CheckConstraint("length(token_hash) = 64", name="ck_revoked_tokens_hash_len"),
        CheckConstraint(
            "reason IN ('logout', 'admin_revoke', 'deactivated', 'role_changed', 'password_changed')",
            name="ck_revoked_tokens_reason",
        ),
        Index("ix_revoked_tokens_expires_at", "token_expires_at"),
    )

    id = Column(Integer, primary_key=True)
    token_hash = Column(String(64), unique=True, nullable=False)
    user_id = Column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    reason = Column(
        String(32),
        nullable=False,
        default="logout",
        server_default=text("'logout'"),
    )
    token_expires_at = Column(DateTime(timezone=True), nullable=False)
    revoked_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class LoginThrottleState(Base):
    __tablename__ = "login_throttle_states"
    __table_args__ = (
        CheckConstraint("length(account_hash) = 64", name="ck_login_throttle_hash_len"),
        CheckConstraint("failure_count >= 0", name="ck_login_throttle_failure_count_nonneg"),
    )

    account_hash = Column(String(64), primary_key=True)
    failure_count = Column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    window_started_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    locked_until = Column(DateTime(timezone=True), nullable=True, index=True)
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


# Match migration 011 PostgreSQL regex CHECK constraints when Base.metadata.create_all()
# is used on PostgreSQL (e.g., isolated PG18 tests) without breaking SQLite metadata DDL.
event.listen(
    RevokedToken.__table__,
    "after_create",
    DDL(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1
                FROM information_schema.table_constraints
                WHERE constraint_schema = current_schema()
                  AND table_name = 'revoked_tokens'
                  AND constraint_name = 'ck_revoked_tokens_hash_hex'
            ) THEN
                ALTER TABLE revoked_tokens
                    ADD CONSTRAINT ck_revoked_tokens_hash_hex
                    CHECK (token_hash ~ '^[0-9a-f]{64}$');
            END IF;
        END $$;
        """
    ).execute_if(dialect="postgresql"),
)

event.listen(
    LoginThrottleState.__table__,
    "after_create",
    DDL(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1
                FROM information_schema.table_constraints
                WHERE constraint_schema = current_schema()
                  AND table_name = 'login_throttle_states'
                  AND constraint_name = 'ck_login_throttle_hash_hex'
            ) THEN
                ALTER TABLE login_throttle_states
                    ADD CONSTRAINT ck_login_throttle_hash_hex
                    CHECK (account_hash ~ '^[0-9a-f]{64}$');
            END IF;
        END $$;
        """
    ).execute_if(dialect="postgresql"),
)


class Dataset(Base):
    __tablename__ = "datasets"
    __table_args__ = (
        CheckConstraint("row_count >= 0", name="ck_datasets_row_count_nonneg"),
        CheckConstraint("column_count >= 0", name="ck_datasets_col_count_nonneg"),
        Index("ix_datasets_name", "name"),
        Index("ix_datasets_owner_id", "owner_id"),
        Index("ix_datasets_updated_at", "updated_at"),
    )

    id = Column(Integer, primary_key=True)
    dataset_id = Column(String(64), unique=True, nullable=False)
    name = Column(String(255), nullable=False)
    source_type = Column(String(40), nullable=False, default="csv", server_default=text("'csv'"))
    source_name = Column(String(255), nullable=True)
    detected_schema = Column(String(100), nullable=False, default="generic", server_default=text("'generic'"))
    row_count = Column(Integer, nullable=False, default=0, server_default=text("0"))
    column_count = Column(Integer, nullable=False, default=0, server_default=text("0"))
    columns_meta = Column(JSONB, nullable=False, default=list)
    latest_batch_id = Column(String(64), nullable=True)
    latest_quality_score = Column(Float, nullable=True)
    owner_id = Column(String(120), nullable=False, default="system", server_default=text("'system'"))
    allowed_roles = Column(JSONB, nullable=False, default=lambda: ["viewer", "reviewer", "data_steward", "admin"])
    is_archived = Column(Boolean, nullable=False, default=False, server_default=text("false"))
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class IngestionBatch(Base):
    __tablename__ = "ingestion_batches"
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed', 'awaiting_approval', 'duplicate_skipped')",
            name="ck_ingestion_batches_status",
        ),
        CheckConstraint("length(content_sha256) = 64", name="ck_ingestion_batches_sha_len"),
        CheckConstraint("total_rows >= 0", name="ck_ingestion_batches_total_rows"),
        CheckConstraint("clean_rows >= 0", name="ck_ingestion_batches_clean_rows"),
        CheckConstraint("quarantined_rows >= 0", name="ck_ingestion_batches_quarantine_rows"),
        CheckConstraint("duplicate_rows >= 0", name="ck_ingestion_batches_dup_rows"),
        CheckConstraint("missing_cell_count >= 0", name="ck_ingestion_batches_missing_cells"),
        Index("ix_ingestion_batches_dataset_id", "dataset_id"),
        Index("ix_ingestion_batches_status", "status"),
        Index("ix_ingestion_batches_ds_sha256", "dataset_id", "content_sha256"),
        Index("ix_ingestion_batches_created_at", "created_at"),
    )

    id = Column(Integer, primary_key=True)
    batch_id = Column(String(64), unique=True, nullable=False)
    dataset_id = Column(
        String(64),
        ForeignKey("datasets.dataset_id", ondelete="CASCADE"),
        nullable=False,
    )
    source_type = Column(String(40), nullable=False, default="csv", server_default=text("'csv'"))
    source_name = Column(String(255), nullable=True)
    original_filename = Column(String(255), nullable=False)
    content_sha256 = Column(String(64), nullable=False)
    idempotency_key = Column(String(160), unique=True, nullable=True)
    status = Column(String(30), nullable=False, default="queued", server_default=text("'queued'"))
    raw_artifact_path = Column(Text, nullable=True)
    cleaned_artifact_path = Column(Text, nullable=True)
    quarantine_artifact_path = Column(Text, nullable=True)
    raw_sha256 = Column(String(64), nullable=True)
    cleaned_sha256 = Column(String(64), nullable=True)
    quarantine_sha256 = Column(String(64), nullable=True)
    total_rows = Column(Integer, nullable=False, default=0, server_default=text("0"))
    clean_rows = Column(Integer, nullable=False, default=0, server_default=text("0"))
    quarantined_rows = Column(Integer, nullable=False, default=0, server_default=text("0"))
    duplicate_rows = Column(Integer, nullable=False, default=0, server_default=text("0"))
    missing_cell_count = Column(Integer, nullable=False, default=0, server_default=text("0"))
    quality_score = Column(Float, nullable=True)
    schema_name = Column(String(100), nullable=True)
    schema_meta = Column(JSONB, nullable=False, default=dict)
    quality_breakdown = Column(JSONB, nullable=False, default=dict)
    cleaning_summary = Column(JSONB, nullable=False, default=dict)
    summary_payload = Column(JSONB, nullable=False, default=dict)
    dataops_run_id = Column(
        String(64),
        ForeignKey("dataops_runs.run_id", ondelete="SET NULL"),
        nullable=True,
    )
    error_summary = Column(Text, nullable=True)
    created_by = Column(String(120), nullable=False, default="system", server_default=text("'system'"))
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    completed_at = Column(DateTime(timezone=True), nullable=True)


class DatasetRecord(Base):
    __tablename__ = "dataset_records"
    __table_args__ = (
        CheckConstraint("row_index >= 0", name="ck_dataset_records_row_index_nonneg"),
        Index("ix_dataset_records_ds_date", "dataset_id", "record_date"),
        Index("ix_dataset_records_batch_row", "batch_id", "row_index"),
    )

    id = Column(Integer, primary_key=True)
    dataset_id = Column(
        String(64),
        ForeignKey("datasets.dataset_id", ondelete="CASCADE"),
        nullable=False,
    )
    batch_id = Column(
        String(64),
        ForeignKey("ingestion_batches.batch_id", ondelete="CASCADE"),
        nullable=False,
    )
    row_index = Column(Integer, nullable=False)
    record_date = Column(DateTime(timezone=True), nullable=True)
    row_data = Column(JSONB, nullable=False)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class QuarantinedRecord(Base):
    __tablename__ = "quarantined_records"
    __table_args__ = (
        CheckConstraint("row_index >= 0", name="ck_quarantined_records_row_index_nonneg"),
        CheckConstraint("severity IN ('critical', 'high', 'medium', 'low')", name="ck_quarantined_records_severity"),
        Index("ix_quarantined_records_dataset_id", "dataset_id"),
        Index("ix_quarantined_records_batch_id", "batch_id"),
    )

    id = Column(Integer, primary_key=True)
    dataset_id = Column(
        String(64),
        ForeignKey("datasets.dataset_id", ondelete="CASCADE"),
        nullable=False,
    )
    batch_id = Column(
        String(64),
        ForeignKey("ingestion_batches.batch_id", ondelete="CASCADE"),
        nullable=False,
    )
    row_index = Column(Integer, nullable=False)
    raw_data = Column(JSONB, nullable=False)
    quarantine_reasons = Column(JSONB, nullable=False, default=list)
    severity = Column(String(20), nullable=False, default="high", server_default=text("'high'"))
    resolved = Column(Boolean, nullable=False, default=False, server_default=text("false"))
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class CleaningRule(Base):
    __tablename__ = "cleaning_rules"
    __table_args__ = (
        CheckConstraint(
            "rule_type IN ('missing_value', 'duplicate', 'type_cast', 'date_normalize', 'numeric_normalize', 'whitespace_text', 'invalid_category', 'outlier', 'schema_mismatch', 'format_check', 'referential_integrity')",
            name="ck_cleaning_rules_type",
        ),
        CheckConstraint(
            "mode IN ('deterministic', 'approval_required')",
            name="ck_cleaning_rules_mode",
        ),
        Index("ix_cleaning_rules_dataset_id", "dataset_id"),
        Index("ix_cleaning_rules_enabled_mode", "enabled", "mode"),
    )

    id = Column(Integer, primary_key=True)
    rule_id = Column(String(64), unique=True, nullable=False)
    dataset_id = Column(
        String(64),
        ForeignKey("datasets.dataset_id", ondelete="CASCADE"),
        nullable=True,
    )
    name = Column(String(120), nullable=False)
    rule_type = Column(String(40), nullable=False)
    target_column = Column(String(120), nullable=True)
    config = Column(JSONB, nullable=False, default=dict)
    mode = Column(String(30), nullable=False, default="deterministic", server_default=text("'deterministic'"))
    enabled = Column(Boolean, nullable=False, default=True, server_default=text("true"))
    approved = Column(Boolean, nullable=False, default=True, server_default=text("true"))
    approved_by = Column(String(120), nullable=True)
    approved_at = Column(DateTime(timezone=True), nullable=True)
    created_by = Column(String(120), nullable=False, default="system", server_default=text("'system'"))
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class CleaningLog(Base):
    __tablename__ = "cleaning_logs"
    __table_args__ = (
        CheckConstraint(
            "action_status IN ('previewed', 'applied', 'skipped', 'awaiting_approval', 'rejected')",
            name="ck_cleaning_logs_action_status",
        ),
        CheckConstraint("before_count >= 0", name="ck_cleaning_logs_before_count"),
        CheckConstraint("after_count >= 0", name="ck_cleaning_logs_after_count"),
        CheckConstraint("records_changed >= 0", name="ck_cleaning_logs_changed"),
        CheckConstraint("records_retained >= 0", name="ck_cleaning_logs_retained"),
        CheckConstraint("records_quarantined >= 0", name="ck_cleaning_logs_quarantined"),
        Index("ix_cleaning_logs_batch_id", "batch_id"),
        Index("ix_cleaning_logs_dataset_id", "dataset_id"),
    )

    id = Column(Integer, primary_key=True)
    log_id = Column(String(64), unique=True, nullable=False)
    batch_id = Column(
        String(64),
        ForeignKey("ingestion_batches.batch_id", ondelete="CASCADE"),
        nullable=False,
    )
    dataset_id = Column(
        String(64),
        ForeignKey("datasets.dataset_id", ondelete="CASCADE"),
        nullable=False,
    )
    rule_id = Column(
        String(64),
        ForeignKey("cleaning_rules.rule_id", ondelete="SET NULL"),
        nullable=True,
    )
    rule_name = Column(String(120), nullable=False)
    rule_type = Column(String(40), nullable=False)
    action_status = Column(String(30), nullable=False)
    target_column = Column(String(120), nullable=True)
    before_count = Column(Integer, nullable=False, default=0, server_default=text("0"))
    after_count = Column(Integer, nullable=False, default=0, server_default=text("0"))
    records_changed = Column(Integer, nullable=False, default=0, server_default=text("0"))
    records_retained = Column(Integer, nullable=False, default=0, server_default=text("0"))
    records_quarantined = Column(Integer, nullable=False, default=0, server_default=text("0"))
    details = Column(JSONB, nullable=False, default=dict)
    created_by = Column(String(120), nullable=False, default="system", server_default=text("'system'"))
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class DailyInsight(Base):
    __tablename__ = "daily_insights"
    __table_args__ = (
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_daily_insights_severity",
        ),
        Index("ix_daily_insights_ds_report_date", "dataset_id", "report_date"),
        Index("ix_daily_insights_batch_id", "batch_id"),
    )

    id = Column(Integer, primary_key=True)
    insight_id = Column(String(64), unique=True, nullable=False)
    batch_id = Column(
        String(64),
        ForeignKey("ingestion_batches.batch_id", ondelete="CASCADE"),
        nullable=False,
    )
    dataset_id = Column(
        String(64),
        ForeignKey("datasets.dataset_id", ondelete="CASCADE"),
        nullable=False,
    )
    report_date = Column(DateTime(timezone=True), nullable=False)
    title = Column(String(255), nullable=False)
    explanation = Column(Text, nullable=False)
    supporting_metric = Column(String(120), nullable=False)
    metric_value = Column(Float, nullable=True)
    comparison_period = Column(String(120), nullable=True)
    severity = Column(String(20), nullable=False, default="info", server_default=text("'info'"))
    insight_type = Column(String(50), nullable=False, default="summary", server_default=text("'summary'"))
    relevant_columns = Column(JSONB, nullable=False, default=list)
    suggested_action = Column(Text, nullable=False)
    kpi_snapshot = Column(JSONB, nullable=False, default=dict)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class SavedChartConfig(Base):
    __tablename__ = "saved_chart_configs"
    __table_args__ = (
        CheckConstraint(
            "chart_type IN ('bar', 'line', 'area', 'pie', 'donut', 'scatter', 'histogram', 'kpi', 'table')",
            name="ck_saved_charts_chart_type",
        ),
        CheckConstraint(
            "aggregation IN ('SUM', 'COUNT', 'AVG', 'MIN', 'MAX')",
            name="ck_saved_charts_aggregation",
        ),
        CheckConstraint("limit_rows >= 1 AND limit_rows <= 2000", name="ck_saved_charts_limit_rows"),
        CheckConstraint(
            "source_kind IN ('uploaded_dataset', 'canonical_ecom')",
            name="ck_saved_charts_source_kind",
        ),
        CheckConstraint(
            "(source_kind = 'uploaded_dataset' AND dataset_id IS NOT NULL AND canonical_metric_id IS NULL) "
            "OR (source_kind = 'canonical_ecom' AND canonical_metric_id IS NOT NULL AND dataset_id IS NULL)",
            name="ck_saved_charts_source_binding",
        ),
        CheckConstraint(
            "default_currency IS NULL OR length(default_currency) = 3",
            name="ck_saved_charts_currency_len",
        ),
        Index("ix_saved_chart_configs_dataset_id", "dataset_id"),
        Index("ix_saved_chart_configs_owner_id", "owner_id"),
        Index("ix_saved_chart_configs_pinned", "is_pinned_to_dashboard"),
        Index("ix_saved_chart_configs_source_kind", "source_kind"),
    )

    id = Column(Integer, primary_key=True)
    chart_id = Column(String(64), unique=True, nullable=False)
    dataset_id = Column(
        String(64),
        ForeignKey("datasets.dataset_id", ondelete="CASCADE"),
        nullable=True,
    )
    source_kind = Column(
        String(32),
        nullable=False,
        default="uploaded_dataset",
        server_default=text("'uploaded_dataset'"),
    )
    canonical_metric_id = Column(String(64), nullable=True)
    default_currency = Column(String(8), nullable=True)
    query_options = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    title = Column(String(160), nullable=False)
    description = Column(Text, nullable=True)
    chart_type = Column(String(30), nullable=False)
    x_field = Column(String(120), nullable=False)
    y_field = Column(String(120), nullable=True)
    aggregation = Column(String(20), nullable=False, default="COUNT", server_default=text("'COUNT'"))
    group_by_field = Column(String(120), nullable=True)
    filters = Column(JSONB, nullable=False, default=list)
    date_field = Column(String(120), nullable=True)
    date_from = Column(DateTime(timezone=True), nullable=True)
    date_to = Column(DateTime(timezone=True), nullable=True)
    limit_rows = Column(Integer, nullable=False, default=50, server_default=text("50"))
    is_pinned_to_dashboard = Column(Boolean, nullable=False, default=True, server_default=text("true"))
    display_order = Column(Integer, nullable=False, default=0, server_default=text("0"))
    owner_id = Column(String(120), nullable=False)
    allowed_roles = Column(JSONB, nullable=False, default=lambda: ["viewer", "reviewer", "data_steward", "admin"])
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


event.listen(
    IngestionBatch.__table__,
    "after_create",
    DDL(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1
                FROM information_schema.table_constraints
                WHERE constraint_schema = current_schema()
                  AND table_name = 'ingestion_batches'
                  AND constraint_name = 'ck_ingestion_batches_sha_hex'
            ) THEN
                ALTER TABLE ingestion_batches
                    ADD CONSTRAINT ck_ingestion_batches_sha_hex
                    CHECK (content_sha256 ~ '^[0-9a-f]{64}$');
            END IF;
        END $$;
        """
    ).execute_if(dialect="postgresql"),
)


_PG_IDENTIFIER_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")
_PG_CHECK_TEMPLATE = (
    "DO $$ BEGIN "
    "IF NOT EXISTS ("
    "SELECT 1 FROM information_schema.table_constraints "
    "WHERE constraint_schema = current_schema() "
    "AND table_name = '__TABLE__' "
    "AND constraint_name = '__CONSTRAINT__'"
    ") THEN "
    "ALTER TABLE __TABLE__ ADD CONSTRAINT __CONSTRAINT__ CHECK (__EXPR__); "
    "END IF; END $$;"
)


def _register_pg_check_constraint(table, constraint_name: str, check_sql: str) -> None:
    """Register PostgreSQL-only CHECK constraints (e.g., POSIX regex or EXTRACT) safely alongside SQLite."""
    if not _PG_IDENTIFIER_RE.match(table.name) or not _PG_IDENTIFIER_RE.match(constraint_name):
        raise ValueError(f"Invalid PostgreSQL identifier: table={table.name!r}, constraint={constraint_name!r}")
    ddl_sql = (
        _PG_CHECK_TEMPLATE
        .replace("__TABLE__", table.name)
        .replace("__CONSTRAINT__", constraint_name)
        .replace("__EXPR__", check_sql)
    )
    event.listen(table, "after_create", DDL(ddl_sql).execute_if(dialect="postgresql"))


# ---------------------------------------------------------------------------
# Phase 12: Canonical Relational E-Commerce Data Model & Automated Reporting
# Cleanly separated from Migration 012 generic JSONB BI dataset tables.
# ---------------------------------------------------------------------------


class SchemaMappingProfile(Base):
    """Reusable source-to-canonical column mapping profiles across Amazon-style CSV inputs."""

    __tablename__ = "schema_mapping_profiles"
    __table_args__ = (
        CheckConstraint(
            "entity_type IN ('categories', 'customers', 'products', 'orders', 'order_items', 'payments', 'shipments', 'returns', 'inventory', 'product_reviews')",
            name="ck_schema_mapping_profiles_entity",
        ),
        CheckConstraint(
            "header_signature_hash IS NULL OR length(header_signature_hash) = 64",
            name="ck_schema_mapping_profiles_sig_len",
        ),
        Index("ix_schema_mapping_profiles_entity", "entity_type"),
        Index("ix_schema_mapping_profiles_sig", "header_signature_hash"),
    )

    id = Column(Integer, primary_key=True)
    profile_id = Column(String(64), unique=True, nullable=False)
    profile_name = Column(String(120), unique=True, nullable=False)
    entity_type = Column(String(40), nullable=False)
    header_signature_hash = Column(String(64), nullable=True)
    column_mappings = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    transform_rules = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    hydrate_parent_entities = Column(Boolean, nullable=False, default=False, server_default=text("false"))
    is_active = Column(Boolean, nullable=False, default=True, server_default=text("true"))
    created_by_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class EcomSyncRun(Base):
    """Parent multi-file / ZIP / scheduled synchronization batch with nullable scheduled trigger user."""

    __tablename__ = "ecom_sync_runs"
    __table_args__ = (
        CheckConstraint(
            "source_type IN ('single_csv', 'multi_csv', 'zip_bundle', 'scheduled')",
            name="ck_ecom_sync_runs_source_type",
        ),
        CheckConstraint(
            "ingest_mode IN ('append', 'upsert', 'validation_only', 'full_refresh')",
            name="ck_ecom_sync_runs_ingest_mode",
        ),
        CheckConstraint(
            "status IN ('queued', 'mapping_required', 'validating', 'running', 'completed', 'completed_with_errors', 'failed')",
            name="ck_ecom_sync_runs_status",
        ),
        CheckConstraint(
            "bundle_sha256 IS NULL OR length(bundle_sha256) = 64",
            name="ck_ecom_sync_runs_sha_len",
        ),
        CheckConstraint("total_files >= 0", name="ck_ecom_sync_runs_total_files"),
        CheckConstraint("processed_files >= 0", name="ck_ecom_sync_runs_processed_files"),
        CheckConstraint("total_rows >= 0", name="ck_ecom_sync_runs_total_rows"),
        CheckConstraint("inserted_rows >= 0", name="ck_ecom_sync_runs_inserted_rows"),
        CheckConstraint("updated_rows >= 0", name="ck_ecom_sync_runs_updated_rows"),
        CheckConstraint("unchanged_rows >= 0", name="ck_ecom_sync_runs_unchanged_rows"),
        CheckConstraint("quarantined_rows >= 0", name="ck_ecom_sync_runs_quarantined_rows"),
        Index("ix_ecom_sync_runs_status", "status"),
        Index("ix_ecom_sync_runs_created_at", "created_at"),
        Index("ix_ecom_sync_runs_user_id", "triggered_by_user_id"),
        Index("ix_ecom_sync_runs_bundle_sha", "bundle_sha256"),
    )

    id = Column(Integer, primary_key=True)
    sync_run_id = Column(String(64), unique=True, nullable=False)
    source_type = Column(String(30), nullable=False, default="single_csv", server_default=text("'single_csv'"))
    ingest_mode = Column(String(30), nullable=False, default="upsert", server_default=text("'upsert'"))
    status = Column(String(30), nullable=False, default="queued", server_default=text("'queued'"))
    triggered_by_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    triggered_by_actor = Column(String(120), nullable=False, default="scheduler", server_default=text("'scheduler'"))
    background_job_id = Column(String(64), ForeignKey("background_jobs.job_id", ondelete="SET NULL"), nullable=True)
    upload_filename = Column(String(255), nullable=True)
    bundle_sha256 = Column(String(64), nullable=True)
    hydrate_parent_entities = Column(Boolean, nullable=False, default=False, server_default=text("false"))
    total_files = Column(Integer, nullable=False, default=0, server_default=text("0"))
    processed_files = Column(Integer, nullable=False, default=0, server_default=text("0"))
    total_rows = Column(Integer, nullable=False, default=0, server_default=text("0"))
    inserted_rows = Column(Integer, nullable=False, default=0, server_default=text("0"))
    updated_rows = Column(Integer, nullable=False, default=0, server_default=text("0"))
    unchanged_rows = Column(Integer, nullable=False, default=0, server_default=text("0"))
    quarantined_rows = Column(Integer, nullable=False, default=0, server_default=text("0"))
    error_summary = Column(Text, nullable=True)
    summary_payload = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class IngestionFileHistory(Base):
    """Per-CSV file execution history, mapping metadata, unknown columns, and upsert counts."""

    __tablename__ = "ingestion_file_history"
    __table_args__ = (
        CheckConstraint(
            "entity_type IN ('categories', 'customers', 'products', 'orders', 'order_items', 'payments', 'shipments', 'returns', 'inventory', 'product_reviews', 'unknown')",
            name="ck_ingest_file_hist_entity",
        ),
        CheckConstraint("length(file_sha256) = 64", name="ck_ingest_file_hist_sha_len"),
        CheckConstraint("file_size_bytes >= 0", name="ck_ingest_file_hist_size"),
        CheckConstraint(
            "detection_confidence >= 0.0 AND detection_confidence <= 1.0",
            name="ck_ingest_file_hist_confidence",
        ),
        CheckConstraint("original_row_count >= 0", name="ck_ingest_file_hist_orig_rows"),
        CheckConstraint("inserted_rows >= 0", name="ck_ingest_file_hist_ins_rows"),
        CheckConstraint("updated_rows >= 0", name="ck_ingest_file_hist_upd_rows"),
        CheckConstraint("unchanged_duplicate_rows >= 0", name="ck_ingest_file_hist_dup_rows"),
        CheckConstraint("quarantined_rows >= 0", name="ck_ingest_file_hist_quar_rows"),
        CheckConstraint(
            "status IN ('queued', 'mapping_required', 'validated', 'running', 'completed', 'duplicate_skipped', 'failed')",
            name="ck_ingest_file_hist_status",
        ),
        Index("ix_ingest_file_hist_sync_run", "sync_run_id"),
        Index("ix_ingest_file_hist_entity_sha", "entity_type", "file_sha256"),
        Index("ix_ingest_file_hist_status", "status"),
        Index("ix_ingest_file_hist_created_at", "created_at"),
    )

    id = Column(Integer, primary_key=True)
    file_history_id = Column(String(64), unique=True, nullable=False)
    sync_run_id = Column(String(64), ForeignKey("ecom_sync_runs.sync_run_id", ondelete="CASCADE"), nullable=False)
    legacy_batch_id = Column(String(64), ForeignKey("ingestion_batches.batch_id", ondelete="SET NULL"), nullable=True)
    entity_type = Column(String(40), nullable=False)
    source_filename = Column(String(255), nullable=False)
    file_sha256 = Column(String(64), nullable=False)
    idempotency_key = Column(String(180), unique=True, nullable=True)
    file_size_bytes = Column(BigInteger, nullable=False, default=0, server_default=text("0"))
    detection_confidence = Column(Float, nullable=False, default=0.0, server_default=text("0.0"))
    mapping_profile_id = Column(
        String(64),
        ForeignKey("schema_mapping_profiles.profile_id", ondelete="SET NULL"),
        nullable=True,
    )
    column_mapping = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    unknown_columns = Column(JSONB, nullable=False, default=list, server_default=text("'[]'"))
    original_row_count = Column(Integer, nullable=False, default=0, server_default=text("0"))
    inserted_rows = Column(Integer, nullable=False, default=0, server_default=text("0"))
    updated_rows = Column(Integer, nullable=False, default=0, server_default=text("0"))
    unchanged_duplicate_rows = Column(Integer, nullable=False, default=0, server_default=text("0"))
    quarantined_rows = Column(Integer, nullable=False, default=0, server_default=text("0"))
    status = Column(String(30), nullable=False, default="queued", server_default=text("'queued'"))
    raw_artifact_path = Column(Text, nullable=True)
    error_summary = Column(Text, nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    completed_at = Column(DateTime(timezone=True), nullable=True)


class IngestionRowError(Base):
    """Row-level quarantine store capturing type, duplicate, cleaning, and FK failures."""

    __tablename__ = "ingestion_row_errors"
    __table_args__ = (
        CheckConstraint("row_number >= 0", name="ck_ingest_row_err_row_nonneg"),
        CheckConstraint(
            "error_stage IN ('schema', 'type_cast', 'cleaning', 'fk_referential', 'duplicate', 'business_rule')",
            name="ck_ingest_row_err_stage",
        ),
        Index("ix_ingest_row_err_file_row", "file_history_id", "row_number"),
        Index("ix_ingest_row_err_sync_run", "sync_run_id"),
        Index("ix_ingest_row_err_entity_code", "entity_type", "error_code"),
    )

    id = Column(Integer, primary_key=True)
    row_error_id = Column(String(64), unique=True, nullable=False)
    file_history_id = Column(
        String(64),
        ForeignKey("ingestion_file_history.file_history_id", ondelete="CASCADE"),
        nullable=False,
    )
    sync_run_id = Column(String(64), ForeignKey("ecom_sync_runs.sync_run_id", ondelete="CASCADE"), nullable=False)
    entity_type = Column(String(40), nullable=False)
    row_number = Column(Integer, nullable=False)
    business_key = Column(String(200), nullable=True)
    error_stage = Column(String(30), nullable=False)
    error_code = Column(String(64), nullable=False)
    error_message = Column(Text, nullable=False)
    raw_row = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    resolved = Column(Boolean, nullable=False, default=False, server_default=text("false"))
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class DataQualityResult(Base):
    """Explainable completeness, validity, uniqueness, and referential integrity metrics per sync/file."""

    __tablename__ = "data_quality_results"
    __table_args__ = (
        CheckConstraint("completeness_score >= 0.0 AND completeness_score <= 100.0", name="ck_dq_results_completeness"),
        CheckConstraint("validity_score >= 0.0 AND validity_score <= 100.0", name="ck_dq_results_validity"),
        CheckConstraint("uniqueness_score >= 0.0 AND uniqueness_score <= 100.0", name="ck_dq_results_uniqueness"),
        CheckConstraint("referential_integrity_score >= 0.0 AND referential_integrity_score <= 100.0", name="ck_dq_results_ri"),
        CheckConstraint("overall_quality_score >= 0.0 AND overall_quality_score <= 100.0", name="ck_dq_results_overall"),
        CheckConstraint("missing_cell_count >= 0", name="ck_dq_results_missing_cells"),
        CheckConstraint("total_cell_count >= 0", name="ck_dq_results_total_cells"),
        CheckConstraint("duplicate_row_count >= 0", name="ck_dq_results_dup_rows"),
        CheckConstraint("fk_violation_count >= 0", name="ck_dq_results_fk_violations"),
        Index("ix_dq_results_sync_run", "sync_run_id"),
        Index("ix_dq_results_file_history", "file_history_id"),
        Index("ix_dq_results_entity", "entity_type"),
    )

    id = Column(Integer, primary_key=True)
    dq_result_id = Column(String(64), unique=True, nullable=False)
    sync_run_id = Column(String(64), ForeignKey("ecom_sync_runs.sync_run_id", ondelete="CASCADE"), nullable=False)
    file_history_id = Column(
        String(64),
        ForeignKey("ingestion_file_history.file_history_id", ondelete="CASCADE"),
        nullable=True,
    )
    entity_type = Column(String(40), nullable=False)
    completeness_score = Column(Float, nullable=False, default=100.0, server_default=text("100.0"))
    validity_score = Column(Float, nullable=False, default=100.0, server_default=text("100.0"))
    uniqueness_score = Column(Float, nullable=False, default=100.0, server_default=text("100.0"))
    referential_integrity_score = Column(Float, nullable=False, default=100.0, server_default=text("100.0"))
    overall_quality_score = Column(Float, nullable=False, default=100.0, server_default=text("100.0"))
    missing_cell_count = Column(Integer, nullable=False, default=0, server_default=text("0"))
    total_cell_count = Column(Integer, nullable=False, default=0, server_default=text("0"))
    duplicate_row_count = Column(Integer, nullable=False, default=0, server_default=text("0"))
    fk_violation_count = Column(Integer, nullable=False, default=0, server_default=text("0"))
    details = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    computed_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class ReturnsFeedCoverage(Base):
    """Auditable ledger of authoritative vs unattested observed returns-feed coverage windows."""

    __tablename__ = "returns_feed_coverages"
    __table_args__ = (
        CheckConstraint("length(currency) = 3", name="ck_rfc_currency_len"),
        CheckConstraint("coverage_end_date >= coverage_start_date", name="ck_rfc_date_order"),
        CheckConstraint(
            "attestation_type IN ('declared_upload_window', 'empty_period_attestation', 'observed_event_bounds_only')",
            name="ck_rfc_attestation_type",
        ),
        CheckConstraint(
            "(attestation_type = 'observed_event_bounds_only' AND is_authoritative = FALSE) "
            "OR (attestation_type IN ('declared_upload_window', 'empty_period_attestation') AND is_authoritative = TRUE)",
            name="ck_rfc_authoritative_match",
        ),
        Index("ix_returns_feed_cov_cur_dates", "currency", "coverage_start_date", "coverage_end_date"),
        Index("ix_returns_feed_cov_sync_run", "sync_run_id"),
        Index("ix_returns_feed_cov_auth", "currency", "is_authoritative", "coverage_end_date"),
    )

    id = Column(Integer, primary_key=True)
    coverage_id = Column(String(64), unique=True, nullable=False)
    sync_run_id = Column(String(64), ForeignKey("ecom_sync_runs.sync_run_id", ondelete="CASCADE"), nullable=True)
    file_history_id = Column(
        String(64),
        ForeignKey("ingestion_file_history.file_history_id", ondelete="CASCADE"),
        nullable=True,
    )
    currency = Column(String(3), nullable=False, default="INR", server_default=text("'INR'"))
    coverage_start_date = Column(Date, nullable=False)
    coverage_end_date = Column(Date, nullable=False)
    attestation_type = Column(String(40), nullable=False)
    is_authoritative = Column(Boolean, nullable=False, default=False, server_default=text("false"))
    declared_by_actor = Column(String(120), nullable=False, default="scheduler", server_default=text("'scheduler'"))
    declared_by_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    notes = Column(Text, nullable=True)
    provenance_payload = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class EcomCategory(Base):
    """Canonical category hierarchy (Tier 1)."""

    __tablename__ = "categories"
    __table_args__ = (
        CheckConstraint("length(row_hash) = 64", name="ck_ecom_categories_hash_len"),
        Index("ix_ecom_categories_name", "category_name"),
        Index("ix_ecom_categories_parent", "parent_category_id"),
    )

    category_id = Column(String(128), primary_key=True)
    category_name = Column(String(180), nullable=False)
    parent_category_id = Column(
        String(128),
        ForeignKey("categories.category_id", ondelete="SET NULL"),
        nullable=True,
    )
    department = Column(String(120), nullable=True)
    is_active = Column(Boolean, nullable=False, default=True, server_default=text("true"))
    row_hash = Column(String(64), nullable=False)
    extra_attributes = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    last_sync_run_id = Column(String(64), ForeignKey("ecom_sync_runs.sync_run_id", ondelete="SET NULL"), nullable=True)
    last_file_history_id = Column(
        String(64),
        ForeignKey("ingestion_file_history.file_history_id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class EcomCustomer(Base):
    """Canonical customer master table (Tier 1)."""

    __tablename__ = "customers"
    __table_args__ = (
        CheckConstraint("customer_age IS NULL OR (customer_age >= 0 AND customer_age <= 130)", name="ck_ecom_customers_age"),
        CheckConstraint("length(row_hash) = 64", name="ck_ecom_customers_hash_len"),
        Index("ix_ecom_customers_email", "customer_email"),
        Index("ix_ecom_customers_region_state", "region", "state"),
        Index("ix_ecom_customers_updated_at", "updated_at"),
    )

    customer_id = Column(String(128), primary_key=True)
    customer_name = Column(String(255), nullable=True)
    customer_email = Column(String(255), nullable=True)
    customer_age = Column(Integer, nullable=True)
    gender = Column(String(32), nullable=True)
    city = Column(String(120), nullable=True)
    state = Column(String(120), nullable=True)
    region = Column(String(120), nullable=True)
    country = Column(String(120), nullable=False, default="India", server_default=text("'India'"))
    segment = Column(String(80), nullable=True)
    registered_at = Column(DateTime(timezone=True), nullable=True)
    is_active = Column(Boolean, nullable=False, default=True, server_default=text("true"))
    row_hash = Column(String(64), nullable=False)
    extra_attributes = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    last_sync_run_id = Column(String(64), ForeignKey("ecom_sync_runs.sync_run_id", ondelete="SET NULL"), nullable=True)
    last_file_history_id = Column(
        String(64),
        ForeignKey("ingestion_file_history.file_history_id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class EcomProduct(Base):
    """Canonical product catalog (Tier 2)."""

    __tablename__ = "products"
    __table_args__ = (
        CheckConstraint("unit_cost IS NULL OR unit_cost >= 0", name="ck_ecom_products_unit_cost"),
        CheckConstraint("list_price IS NULL OR list_price >= 0", name="ck_ecom_products_list_price"),
        CheckConstraint("length(currency) = 3", name="ck_ecom_products_currency_len"),
        CheckConstraint("length(row_hash) = 64", name="ck_ecom_products_hash_len"),
        Index("ix_ecom_products_category_id", "category_id"),
        Index("ix_ecom_products_name", "product_name"),
        Index("ix_ecom_products_updated_at", "updated_at"),
    )

    product_id = Column(String(128), primary_key=True)
    sku = Column(String(128), unique=True, nullable=True)
    product_name = Column(String(255), nullable=False)
    category_id = Column(String(128), ForeignKey("categories.category_id", ondelete="SET NULL"), nullable=True)
    brand = Column(String(120), nullable=True)
    unit_cost = Column(Numeric(14, 2), nullable=True)
    list_price = Column(Numeric(14, 2), nullable=True)
    currency = Column(String(3), nullable=False, default="INR", server_default=text("'INR'"))
    is_active = Column(Boolean, nullable=False, default=True, server_default=text("true"))
    row_hash = Column(String(64), nullable=False)
    extra_attributes = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    last_sync_run_id = Column(String(64), ForeignKey("ecom_sync_runs.sync_run_id", ondelete="SET NULL"), nullable=True)
    last_file_history_id = Column(
        String(64),
        ForeignKey("ingestion_file_history.file_history_id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class EcomOrder(Base):
    """Canonical order header with currency-safe revenue, discount, net revenue, and cost/profit tracking (Tier 3)."""

    __tablename__ = "orders"
    __table_args__ = (
        CheckConstraint("length(currency) = 3", name="ck_ecom_orders_currency_len"),
        CheckConstraint("subtotal_amount IS NULL OR subtotal_amount >= 0", name="ck_ecom_orders_subtotal_nonneg"),
        CheckConstraint("discount_amount IS NULL OR discount_amount >= 0", name="ck_ecom_orders_discount_nonneg"),
        CheckConstraint("net_revenue IS NULL OR net_revenue >= 0", name="ck_ecom_orders_net_rev_nonneg"),
        CheckConstraint("tax_amount IS NULL OR tax_amount >= 0", name="ck_ecom_orders_tax_nonneg"),
        CheckConstraint("shipping_amount IS NULL OR shipping_amount >= 0", name="ck_ecom_orders_shipping_nonneg"),
        CheckConstraint("total_amount IS NULL OR total_amount >= 0", name="ck_ecom_orders_total_nonneg"),
        CheckConstraint("cost_amount IS NULL OR cost_amount >= 0", name="ck_ecom_orders_cost_nonneg"),
        CheckConstraint("length(row_hash) = 64", name="ck_ecom_orders_hash_len"),
        Index("ix_ecom_orders_customer_id", "customer_id"),
        Index("ix_ecom_orders_date_currency", "order_date", "currency"),
        Index("ix_ecom_orders_status_date", "order_status", "order_date"),
        Index("ix_ecom_orders_updated_at", "updated_at"),
        Index("ix_ecom_orders_cur_date_status", "currency", "order_date", "order_status"),
        Index("ix_ecom_orders_cust_cur_date", "customer_id", "currency", "order_date"),
    )

    order_id = Column(String(128), primary_key=True)
    customer_id = Column(String(128), ForeignKey("customers.customer_id", ondelete="RESTRICT"), nullable=False)
    order_date = Column(Date, nullable=False)
    order_timestamp = Column(DateTime(timezone=True), nullable=True)
    sales_channel = Column(String(64), nullable=True)
    order_status = Column(String(40), nullable=False, default="placed", server_default=text("'placed'"))
    currency = Column(String(3), nullable=False, default="INR", server_default=text("'INR'"))
    subtotal_amount = Column(Numeric(14, 2), nullable=True)
    discount_amount = Column(Numeric(14, 2), nullable=True)
    net_revenue = Column(Numeric(14, 2), nullable=True)
    tax_amount = Column(Numeric(14, 2), nullable=True)
    shipping_amount = Column(Numeric(14, 2), nullable=True)
    total_amount = Column(Numeric(14, 2), nullable=True)
    cost_amount = Column(Numeric(14, 2), nullable=True)
    profit_amount = Column(Numeric(14, 2), nullable=True)
    financial_provenance = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    shipping_city = Column(String(120), nullable=True)
    shipping_state = Column(String(120), nullable=True)
    shipping_region = Column(String(120), nullable=True)
    row_hash = Column(String(64), nullable=False)
    extra_attributes = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    last_sync_run_id = Column(String(64), ForeignKey("ecom_sync_runs.sync_run_id", ondelete="SET NULL"), nullable=True)
    last_file_history_id = Column(
        String(64),
        ForeignKey("ingestion_file_history.file_history_id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class EcomInventory(Base):
    """Canonical product inventory per warehouse (Tier 3)."""

    __tablename__ = "inventory"
    __table_args__ = (
        UniqueConstraint("product_id", "warehouse_code", name="uq_inventory_product_warehouse"),
        CheckConstraint("stock_on_hand >= 0", name="ck_ecom_inventory_stock_nonneg"),
        CheckConstraint("reserved_qty >= 0", name="ck_ecom_inventory_reserved_nonneg"),
        CheckConstraint("reorder_level >= 0", name="ck_ecom_inventory_reorder_nonneg"),
        CheckConstraint("unit_valuation IS NULL OR unit_valuation >= 0", name="ck_ecom_inventory_val_nonneg"),
        CheckConstraint("length(currency) = 3", name="ck_ecom_inventory_currency_len"),
        CheckConstraint("length(row_hash) = 64", name="ck_ecom_inventory_hash_len"),
        Index("ix_ecom_inventory_product_id", "product_id"),
        Index("ix_ecom_inventory_warehouse", "warehouse_code"),
    )

    inventory_id = Column(String(180), primary_key=True)
    product_id = Column(String(128), ForeignKey("products.product_id", ondelete="CASCADE"), nullable=False)
    warehouse_code = Column(String(64), nullable=False, default="DEFAULT", server_default=text("'DEFAULT'"))
    stock_on_hand = Column(Integer, nullable=False, default=0, server_default=text("0"))
    reserved_qty = Column(Integer, nullable=False, default=0, server_default=text("0"))
    reorder_level = Column(Integer, nullable=False, default=0, server_default=text("0"))
    unit_valuation = Column(Numeric(14, 2), nullable=True)
    currency = Column(String(3), nullable=False, default="INR", server_default=text("'INR'"))
    snapshot_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    row_hash = Column(String(64), nullable=False)
    extra_attributes = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    last_sync_run_id = Column(String(64), ForeignKey("ecom_sync_runs.sync_run_id", ondelete="SET NULL"), nullable=True)
    last_file_history_id = Column(
        String(64),
        ForeignKey("ingestion_file_history.file_history_id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class EcomProductReview(Base):
    """Canonical product reviews linked to product, customer, and optional order (Tier 3)."""

    __tablename__ = "product_reviews"
    __table_args__ = (
        CheckConstraint("rating >= 1.0 AND rating <= 5.0", name="ck_ecom_reviews_rating_range"),
        CheckConstraint("helpful_votes >= 0", name="ck_ecom_reviews_votes_nonneg"),
        CheckConstraint("length(row_hash) = 64", name="ck_ecom_reviews_hash_len"),
        Index("ix_ecom_reviews_product_id", "product_id"),
        Index("ix_ecom_reviews_customer_id", "customer_id"),
        Index("ix_ecom_reviews_reviewed_at", "reviewed_at"),
    )

    review_id = Column(String(128), primary_key=True)
    product_id = Column(String(128), ForeignKey("products.product_id", ondelete="CASCADE"), nullable=False)
    customer_id = Column(String(128), ForeignKey("customers.customer_id", ondelete="SET NULL"), nullable=True)
    order_id = Column(String(128), ForeignKey("orders.order_id", ondelete="SET NULL"), nullable=True)
    rating = Column(Numeric(3, 2), nullable=False)
    review_title = Column(String(255), nullable=True)
    review_body = Column(Text, nullable=True)
    verified_purchase = Column(Boolean, nullable=False, default=False, server_default=text("false"))
    helpful_votes = Column(Integer, nullable=False, default=0, server_default=text("0"))
    reviewed_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    row_hash = Column(String(64), nullable=False)
    extra_attributes = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    last_sync_run_id = Column(String(64), ForeignKey("ecom_sync_runs.sync_run_id", ondelete="SET NULL"), nullable=True)
    last_file_history_id = Column(
        String(64),
        ForeignKey("ingestion_file_history.file_history_id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class EcomOrderItem(Base):
    """Canonical order line items supporting explicit or deterministic (order_id, product_id, line_number) key (Tier 4)."""

    __tablename__ = "order_items"
    __table_args__ = (
        UniqueConstraint("order_id", "product_id", "line_number", name="uq_order_items_order_product_line"),
        CheckConstraint("line_number >= 1", name="ck_ecom_order_items_line_pos"),
        CheckConstraint("quantity > 0", name="ck_ecom_order_items_qty_pos"),
        CheckConstraint("unit_price >= 0", name="ck_ecom_order_items_unit_price"),
        CheckConstraint("discount_pct IS NULL OR (discount_pct >= 0 AND discount_pct <= 1)", name="ck_ecom_order_items_disc_pct"),
        CheckConstraint("discount_amount IS NULL OR discount_amount >= 0", name="ck_ecom_order_items_disc_amt"),
        CheckConstraint("line_gross_amount IS NULL OR line_gross_amount >= 0", name="ck_ecom_order_items_gross_amt"),
        CheckConstraint("line_sales_amount IS NULL OR line_sales_amount >= 0", name="ck_ecom_order_items_sales_amt"),
        CheckConstraint("line_cost_amount IS NULL OR line_cost_amount >= 0", name="ck_ecom_order_items_cost_amt"),
        CheckConstraint("length(currency) = 3", name="ck_ecom_order_items_currency_len"),
        CheckConstraint("length(row_hash) = 64", name="ck_ecom_order_items_hash_len"),
        Index("ix_ecom_order_items_order_id", "order_id"),
        Index("ix_ecom_order_items_product_id", "product_id"),
    )

    order_item_id = Column(String(180), primary_key=True)
    order_id = Column(String(128), ForeignKey("orders.order_id", ondelete="CASCADE"), nullable=False)
    product_id = Column(String(128), ForeignKey("products.product_id", ondelete="RESTRICT"), nullable=False)
    line_number = Column(Integer, nullable=False, default=1, server_default=text("1"))
    quantity = Column(Integer, nullable=False)
    unit_price = Column(Numeric(14, 2), nullable=False)
    discount_pct = Column(Numeric(6, 4), nullable=True)
    discount_amount = Column(Numeric(14, 2), nullable=True)
    line_gross_amount = Column(Numeric(14, 2), nullable=True)
    line_sales_amount = Column(Numeric(14, 2), nullable=True)
    line_cost_amount = Column(Numeric(14, 2), nullable=True)
    line_profit_amount = Column(Numeric(14, 2), nullable=True)
    financial_provenance = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    currency = Column(String(3), nullable=False, default="INR", server_default=text("'INR'"))
    row_hash = Column(String(64), nullable=False)
    extra_attributes = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    last_sync_run_id = Column(String(64), ForeignKey("ecom_sync_runs.sync_run_id", ondelete="SET NULL"), nullable=True)
    last_file_history_id = Column(
        String(64),
        ForeignKey("ingestion_file_history.file_history_id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class EcomPayment(Base):
    """Canonical payments linked to orders; never infers transaction_reference from payment_method (Tier 4)."""

    __tablename__ = "payments"
    __table_args__ = (
        CheckConstraint("paid_amount >= 0", name="ck_ecom_payments_paid_nonneg"),
        CheckConstraint("length(currency) = 3", name="ck_ecom_payments_currency_len"),
        CheckConstraint(
            "transaction_reference IS NULL OR (length(trim(transaction_reference)) > 0 AND lower(trim(transaction_reference)) <> lower(trim(payment_method)))",
            name="ck_ecom_payments_txn_ref_valid",
        ),
        CheckConstraint("length(row_hash) = 64", name="ck_ecom_payments_hash_len"),
        Index("ix_ecom_payments_order_id", "order_id"),
        Index("ix_ecom_payments_method_status", "payment_method", "payment_status"),
        Index("ix_ecom_payments_paid_at", "paid_at"),
    )

    payment_id = Column(String(128), primary_key=True)
    order_id = Column(String(128), ForeignKey("orders.order_id", ondelete="CASCADE"), nullable=False)
    payment_method = Column(String(64), nullable=False)
    payment_status = Column(String(40), nullable=False, default="completed", server_default=text("'completed'"))
    paid_amount = Column(Numeric(14, 2), nullable=False)
    currency = Column(String(3), nullable=False, default="INR", server_default=text("'INR'"))
    transaction_reference = Column(String(128), nullable=True)
    paid_at = Column(DateTime(timezone=True), nullable=True)
    row_hash = Column(String(64), nullable=False)
    extra_attributes = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    last_sync_run_id = Column(String(64), ForeignKey("ecom_sync_runs.sync_run_id", ondelete="SET NULL"), nullable=True)
    last_file_history_id = Column(
        String(64),
        ForeignKey("ingestion_file_history.file_history_id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class EcomShipment(Base):
    """Canonical order shipments (Tier 4)."""

    __tablename__ = "shipments"
    __table_args__ = (
        CheckConstraint("shipping_cost IS NULL OR shipping_cost >= 0", name="ck_ecom_shipments_cost_nonneg"),
        CheckConstraint("length(currency) = 3", name="ck_ecom_shipments_currency_len"),
        CheckConstraint("length(row_hash) = 64", name="ck_ecom_shipments_hash_len"),
        Index("ix_ecom_shipments_order_id", "order_id"),
        Index("ix_ecom_shipments_status", "shipment_status"),
        Index("ix_ecom_shipments_tracking", "tracking_number"),
        Index("ix_ecom_shipments_order_status", "order_id", "shipment_status"),
        Index(
            "ux_ecom_shipments_order_tracking_norm",
            "order_id",
            text("lower(trim(tracking_number))"),
            unique=True,
            postgresql_where=text("tracking_number IS NOT NULL AND length(trim(tracking_number)) > 0"),
            sqlite_where=text("tracking_number IS NOT NULL AND length(trim(tracking_number)) > 0"),
        ),
    )

    shipment_id = Column(String(128), primary_key=True)
    order_id = Column(String(128), ForeignKey("orders.order_id", ondelete="CASCADE"), nullable=False)
    carrier = Column(String(80), nullable=True)
    tracking_number = Column(String(128), nullable=True)
    shipment_status = Column(String(40), nullable=False, default="pending", server_default=text("'pending'"))
    warehouse_code = Column(String(64), nullable=True)
    shipping_cost = Column(Numeric(14, 2), nullable=True)
    currency = Column(String(3), nullable=False, default="INR", server_default=text("'INR'"))
    shipped_at = Column(DateTime(timezone=True), nullable=True)
    estimated_delivery_at = Column(DateTime(timezone=True), nullable=True)
    delivered_at = Column(DateTime(timezone=True), nullable=True)
    row_hash = Column(String(64), nullable=False)
    extra_attributes = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    last_sync_run_id = Column(String(64), ForeignKey("ecom_sync_runs.sync_run_id", ondelete="SET NULL"), nullable=True)
    last_file_history_id = Column(
        String(64),
        ForeignKey("ingestion_file_history.file_history_id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class EcomReturn(Base):
    """Canonical customer returns and refunds (Tier 5)."""

    __tablename__ = "returns"
    __table_args__ = (
        CheckConstraint("quantity_returned >= 1", name="ck_ecom_returns_qty_pos"),
        CheckConstraint("refund_amount >= 0", name="ck_ecom_returns_refund_nonneg"),
        CheckConstraint("length(currency) = 3", name="ck_ecom_returns_currency_len"),
        CheckConstraint("length(row_hash) = 64", name="ck_ecom_returns_hash_len"),
        Index("ix_ecom_returns_order_id", "order_id"),
        Index("ix_ecom_returns_product_id", "product_id"),
        Index("ix_ecom_returns_req_res", "requested_at", "resolved_at"),
        Index("ix_ecom_returns_updated_at", "updated_at"),
        Index("ix_ecom_returns_cur_status_res", "currency", "return_status", "resolved_at"),
    )

    return_id = Column(String(128), primary_key=True)
    order_id = Column(String(128), ForeignKey("orders.order_id", ondelete="CASCADE"), nullable=False)
    order_item_id = Column(String(180), ForeignKey("order_items.order_item_id", ondelete="SET NULL"), nullable=True)
    product_id = Column(String(128), ForeignKey("products.product_id", ondelete="SET NULL"), nullable=True)
    return_reason = Column(String(255), nullable=True)
    return_status = Column(String(40), nullable=False, default="requested", server_default=text("'requested'"))
    quantity_returned = Column(Integer, nullable=False, default=1, server_default=text("1"))
    refund_amount = Column(Numeric(14, 2), nullable=False)
    currency = Column(String(3), nullable=False, default="INR", server_default=text("'INR'"))
    requested_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    row_hash = Column(String(64), nullable=False)
    extra_attributes = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    last_sync_run_id = Column(String(64), ForeignKey("ecom_sync_runs.sync_run_id", ondelete="SET NULL"), nullable=True)
    last_file_history_id = Column(
        String(64),
        ForeignKey("ingestion_file_history.file_history_id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class DailySalesSummary(Base):
    """Currency-safe daily financial summary supporting historical recalculation for late arrivals."""

    __tablename__ = "daily_sales_summary"
    __table_args__ = (
        UniqueConstraint("summary_date", "currency", name="uq_daily_sales_summary_date_cur"),
        CheckConstraint("length(currency) = 3", name="ck_daily_sum_currency_len"),
        CheckConstraint("total_orders >= 0", name="ck_daily_sum_orders_nonneg"),
        CheckConstraint("qualifying_orders IS NULL OR qualifying_orders >= 0", name="ck_daily_sum_qual_orders_nonneg"),
        CheckConstraint("cancelled_orders IS NULL OR cancelled_orders >= 0", name="ck_daily_sum_canc_orders_nonneg"),
        CheckConstraint("unique_customers >= 0", name="ck_daily_sum_cust_nonneg"),
        CheckConstraint("total_units_sold >= 0", name="ck_daily_sum_units_nonneg"),
        CheckConstraint("gross_revenue IS NULL OR gross_revenue >= 0", name="ck_daily_sum_gross_nonneg"),
        CheckConstraint("total_discounts IS NULL OR total_discounts >= 0", name="ck_daily_sum_disc_nonneg"),
        CheckConstraint("net_revenue IS NULL OR net_revenue >= 0", name="ck_daily_sum_net_nonneg"),
        CheckConstraint("tax_amount IS NULL OR tax_amount >= 0", name="ck_daily_sum_tax_nonneg"),
        CheckConstraint("shipping_amount IS NULL OR shipping_amount >= 0", name="ck_daily_sum_ship_nonneg"),
        CheckConstraint("refund_amount IS NULL OR refund_amount >= 0", name="ck_daily_sum_refund_nonneg"),
        CheckConstraint("return_count >= 0", name="ck_daily_sum_returns_nonneg"),
        CheckConstraint("total_cost IS NULL OR total_cost >= 0", name="ck_daily_sum_cost_nonneg"),
        CheckConstraint("avg_order_value IS NULL OR avg_order_value >= 0", name="ck_daily_sum_aov_nonneg"),
        CheckConstraint("cancellation_rate >= 0.0 AND cancellation_rate <= 1.0", name="ck_daily_sum_cancel_rate"),
        CheckConstraint("recalculation_version >= 1", name="ck_daily_sum_recalc_ver"),
        Index("ix_daily_sales_summary_date", "summary_date"),
        Index("ix_daily_sales_summary_stale", "is_stale"),
    )

    id = Column(Integer, primary_key=True)
    summary_id = Column(String(64), unique=True, nullable=False)
    summary_date = Column(Date, nullable=False)
    currency = Column(String(3), nullable=False, default="INR", server_default=text("'INR'"))
    timezone_name = Column(String(64), nullable=False, default="Asia/Kolkata", server_default=text("'Asia/Kolkata'"))
    total_orders = Column(Integer, nullable=False, default=0, server_default=text("0"))
    qualifying_orders = Column(Integer, nullable=True)
    cancelled_orders = Column(Integer, nullable=True)
    unique_customers = Column(Integer, nullable=False, default=0, server_default=text("0"))
    total_units_sold = Column(Integer, nullable=False, default=0, server_default=text("0"))
    gross_revenue = Column(Numeric(16, 2), nullable=True)
    total_discounts = Column(Numeric(16, 2), nullable=True)
    net_revenue = Column(Numeric(16, 2), nullable=True)
    tax_amount = Column(Numeric(16, 2), nullable=True)
    shipping_amount = Column(Numeric(16, 2), nullable=True)
    refund_amount = Column(Numeric(16, 2), nullable=True)
    net_revenue_after_refunds = Column(Numeric(16, 2), nullable=True)
    return_count = Column(Integer, nullable=False, default=0, server_default=text("0"))
    total_cost = Column(Numeric(16, 2), nullable=True)
    gross_profit = Column(Numeric(16, 2), nullable=True)
    net_profit = Column(Numeric(16, 2), nullable=True)
    avg_order_value = Column(Numeric(14, 2), nullable=True)
    cancellation_rate = Column(Float, nullable=False, default=0.0, server_default=text("0.0"))
    top_category = Column(String(180), nullable=True)
    top_channel = Column(String(64), nullable=True)
    metrics_breakdown = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    recalculation_version = Column(Integer, nullable=False, default=1, server_default=text("1"))
    is_stale = Column(Boolean, nullable=False, default=False, server_default=text("false"))
    last_sync_run_id = Column(String(64), ForeignKey("ecom_sync_runs.sync_run_id", ondelete="SET NULL"), nullable=True)
    source_max_updated_at = Column(DateTime(timezone=True), nullable=True)
    computed_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    last_recalculated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class WeeklySalesSummary(Base):
    """Currency-safe Monday-Sunday weekly summary supporting late-arriving historical recalculation."""

    __tablename__ = "weekly_sales_summary"
    __table_args__ = (
        UniqueConstraint("week_start_date", "currency", name="uq_weekly_sales_summary_week_cur"),
        CheckConstraint("week_end_date >= week_start_date", name="ck_weekly_sum_date_order"),
        CheckConstraint("length(currency) = 3", name="ck_weekly_sum_currency_len"),
        CheckConstraint("total_orders >= 0", name="ck_weekly_sum_orders_nonneg"),
        CheckConstraint("qualifying_orders IS NULL OR qualifying_orders >= 0", name="ck_weekly_sum_qual_orders_nonneg"),
        CheckConstraint("cancelled_orders IS NULL OR cancelled_orders >= 0", name="ck_weekly_sum_canc_orders_nonneg"),
        CheckConstraint("unique_customers >= 0", name="ck_weekly_sum_cust_nonneg"),
        CheckConstraint("total_units_sold >= 0", name="ck_weekly_sum_units_nonneg"),
        CheckConstraint("gross_revenue IS NULL OR gross_revenue >= 0", name="ck_weekly_sum_gross_nonneg"),
        CheckConstraint("total_discounts IS NULL OR total_discounts >= 0", name="ck_weekly_sum_disc_nonneg"),
        CheckConstraint("net_revenue IS NULL OR net_revenue >= 0", name="ck_weekly_sum_net_nonneg"),
        CheckConstraint("tax_amount IS NULL OR tax_amount >= 0", name="ck_weekly_sum_tax_nonneg"),
        CheckConstraint("shipping_amount IS NULL OR shipping_amount >= 0", name="ck_weekly_sum_ship_nonneg"),
        CheckConstraint("refund_amount IS NULL OR refund_amount >= 0", name="ck_weekly_sum_refund_nonneg"),
        CheckConstraint("return_count >= 0", name="ck_weekly_sum_returns_nonneg"),
        CheckConstraint("total_cost IS NULL OR total_cost >= 0", name="ck_weekly_sum_cost_nonneg"),
        CheckConstraint("avg_order_value IS NULL OR avg_order_value >= 0", name="ck_weekly_sum_aov_nonneg"),
        CheckConstraint("cancellation_rate >= 0.0 AND cancellation_rate <= 1.0", name="ck_weekly_sum_cancel_rate"),
        CheckConstraint("recalculation_version >= 1", name="ck_weekly_sum_recalc_ver"),
        Index("ix_weekly_sales_summary_week_start", "week_start_date"),
        Index("ix_weekly_sales_summary_iso_week", "iso_year_week"),
        Index("ix_weekly_sales_summary_stale", "is_stale"),
    )

    id = Column(Integer, primary_key=True)
    summary_id = Column(String(64), unique=True, nullable=False)
    week_start_date = Column(Date, nullable=False)
    week_end_date = Column(Date, nullable=False)
    iso_year_week = Column(String(10), nullable=False)
    currency = Column(String(3), nullable=False, default="INR", server_default=text("'INR'"))
    timezone_name = Column(String(64), nullable=False, default="Asia/Kolkata", server_default=text("'Asia/Kolkata'"))
    total_orders = Column(Integer, nullable=False, default=0, server_default=text("0"))
    qualifying_orders = Column(Integer, nullable=True)
    cancelled_orders = Column(Integer, nullable=True)
    unique_customers = Column(Integer, nullable=False, default=0, server_default=text("0"))
    total_units_sold = Column(Integer, nullable=False, default=0, server_default=text("0"))
    gross_revenue = Column(Numeric(16, 2), nullable=True)
    total_discounts = Column(Numeric(16, 2), nullable=True)
    net_revenue = Column(Numeric(16, 2), nullable=True)
    tax_amount = Column(Numeric(16, 2), nullable=True)
    shipping_amount = Column(Numeric(16, 2), nullable=True)
    refund_amount = Column(Numeric(16, 2), nullable=True)
    net_revenue_after_refunds = Column(Numeric(16, 2), nullable=True)
    return_count = Column(Integer, nullable=False, default=0, server_default=text("0"))
    total_cost = Column(Numeric(16, 2), nullable=True)
    gross_profit = Column(Numeric(16, 2), nullable=True)
    net_profit = Column(Numeric(16, 2), nullable=True)
    avg_order_value = Column(Numeric(14, 2), nullable=True)
    cancellation_rate = Column(Float, nullable=False, default=0.0, server_default=text("0.0"))
    wow_revenue_delta_pct = Column(Float, nullable=True)
    wow_profit_delta_pct = Column(Float, nullable=True)
    top_category = Column(String(180), nullable=True)
    top_channel = Column(String(64), nullable=True)
    metrics_breakdown = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    recalculation_version = Column(Integer, nullable=False, default=1, server_default=text("1"))
    is_stale = Column(Boolean, nullable=False, default=False, server_default=text("false"))
    last_sync_run_id = Column(String(64), ForeignKey("ecom_sync_runs.sync_run_id", ondelete="SET NULL"), nullable=True)
    source_max_updated_at = Column(DateTime(timezone=True), nullable=True)
    computed_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    last_recalculated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class MonthlySalesSummary(Base):
    """Currency-safe calendar month summary supporting late-arriving historical recalculation."""

    __tablename__ = "monthly_sales_summary"
    __table_args__ = (
        UniqueConstraint("month_key", "currency", name="uq_monthly_sales_summary_mon_cur"),
        CheckConstraint("length(month_key) = 7", name="ck_monthly_sum_key_len"),
        CheckConstraint("month_end_date >= month_start_date", name="ck_monthly_sum_date_order"),
        CheckConstraint("length(currency) = 3", name="ck_monthly_sum_currency_len"),
        CheckConstraint("total_orders >= 0", name="ck_monthly_sum_orders_nonneg"),
        CheckConstraint("qualifying_orders IS NULL OR qualifying_orders >= 0", name="ck_monthly_sum_qual_orders_nonneg"),
        CheckConstraint("cancelled_orders IS NULL OR cancelled_orders >= 0", name="ck_monthly_sum_canc_orders_nonneg"),
        CheckConstraint("unique_customers >= 0", name="ck_monthly_sum_cust_nonneg"),
        CheckConstraint("total_units_sold >= 0", name="ck_monthly_sum_units_nonneg"),
        CheckConstraint("gross_revenue IS NULL OR gross_revenue >= 0", name="ck_monthly_sum_gross_nonneg"),
        CheckConstraint("total_discounts IS NULL OR total_discounts >= 0", name="ck_monthly_sum_disc_nonneg"),
        CheckConstraint("net_revenue IS NULL OR net_revenue >= 0", name="ck_monthly_sum_net_nonneg"),
        CheckConstraint("tax_amount IS NULL OR tax_amount >= 0", name="ck_monthly_sum_tax_nonneg"),
        CheckConstraint("shipping_amount IS NULL OR shipping_amount >= 0", name="ck_monthly_sum_ship_nonneg"),
        CheckConstraint("refund_amount IS NULL OR refund_amount >= 0", name="ck_monthly_sum_refund_nonneg"),
        CheckConstraint("return_count >= 0", name="ck_monthly_sum_returns_nonneg"),
        CheckConstraint("total_cost IS NULL OR total_cost >= 0", name="ck_monthly_sum_cost_nonneg"),
        CheckConstraint("avg_order_value IS NULL OR avg_order_value >= 0", name="ck_monthly_sum_aov_nonneg"),
        CheckConstraint("cancellation_rate >= 0.0 AND cancellation_rate <= 1.0", name="ck_monthly_sum_cancel_rate"),
        CheckConstraint("recalculation_version >= 1", name="ck_monthly_sum_recalc_ver"),
        Index("ix_monthly_sales_summary_month_key", "month_key"),
        Index("ix_monthly_sales_summary_stale", "is_stale"),
    )

    id = Column(Integer, primary_key=True)
    summary_id = Column(String(64), unique=True, nullable=False)
    month_key = Column(String(7), nullable=False)
    month_start_date = Column(Date, nullable=False)
    month_end_date = Column(Date, nullable=False)
    currency = Column(String(3), nullable=False, default="INR", server_default=text("'INR'"))
    timezone_name = Column(String(64), nullable=False, default="Asia/Kolkata", server_default=text("'Asia/Kolkata'"))
    total_orders = Column(Integer, nullable=False, default=0, server_default=text("0"))
    qualifying_orders = Column(Integer, nullable=True)
    cancelled_orders = Column(Integer, nullable=True)
    unique_customers = Column(Integer, nullable=False, default=0, server_default=text("0"))
    total_units_sold = Column(Integer, nullable=False, default=0, server_default=text("0"))
    gross_revenue = Column(Numeric(16, 2), nullable=True)
    total_discounts = Column(Numeric(16, 2), nullable=True)
    net_revenue = Column(Numeric(16, 2), nullable=True)
    tax_amount = Column(Numeric(16, 2), nullable=True)
    shipping_amount = Column(Numeric(16, 2), nullable=True)
    refund_amount = Column(Numeric(16, 2), nullable=True)
    net_revenue_after_refunds = Column(Numeric(16, 2), nullable=True)
    return_count = Column(Integer, nullable=False, default=0, server_default=text("0"))
    total_cost = Column(Numeric(16, 2), nullable=True)
    gross_profit = Column(Numeric(16, 2), nullable=True)
    net_profit = Column(Numeric(16, 2), nullable=True)
    avg_order_value = Column(Numeric(14, 2), nullable=True)
    cancellation_rate = Column(Float, nullable=False, default=0.0, server_default=text("0.0"))
    mom_revenue_delta_pct = Column(Float, nullable=True)
    mom_profit_delta_pct = Column(Float, nullable=True)
    top_category = Column(String(180), nullable=True)
    top_channel = Column(String(64), nullable=True)
    metrics_breakdown = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    recalculation_version = Column(Integer, nullable=False, default=1, server_default=text("1"))
    is_stale = Column(Boolean, nullable=False, default=False, server_default=text("false"))
    last_sync_run_id = Column(String(64), ForeignKey("ecom_sync_runs.sync_run_id", ondelete="SET NULL"), nullable=True)
    source_max_updated_at = Column(DateTime(timezone=True), nullable=True)
    computed_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    last_recalculated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class ReportHistory(Base):
    """Versioned daily/weekly/monthly intelligence reports and export artifact references."""

    __tablename__ = "report_history"
    __table_args__ = (
        UniqueConstraint("report_type", "period_key", "currency", "version_number", name="uq_report_hist_type_per_cur_ver"),
        UniqueConstraint("idempotency_key", name="uq_report_hist_idempotency_key"),
        CheckConstraint("report_type IN ('daily', 'weekly', 'monthly')", name="ck_report_hist_type"),
        CheckConstraint("length(currency) = 3", name="ck_report_hist_currency_len"),
        CheckConstraint("period_end >= period_start", name="ck_report_hist_date_order"),
        CheckConstraint(
            "generation_trigger IN ('scheduled', 'manual_admin', 'post_ingest', 'recalculation')",
            name="ck_report_hist_trigger",
        ),
        CheckConstraint("version_number >= 1", name="ck_report_hist_ver_pos"),
        CheckConstraint("status IN ('pending', 'generating', 'completed', 'failed')", name="ck_report_hist_status"),
        CheckConstraint("input_fingerprint IS NULL OR length(input_fingerprint) = 64", name="ck_report_hist_fingerprint_len"),
        CheckConstraint("source_recalculation_version IS NULL OR source_recalculation_version >= 1", name="ck_report_hist_src_recalc_pos"),
        Index("ix_report_history_type_period", "report_type", "period_key"),
        Index("ix_report_history_generated_at", "generated_at"),
        Index("ix_report_history_latest", "is_latest"),
        Index(
            "ux_report_hist_one_latest_completed",
            "report_type",
            "period_key",
            "currency",
            unique=True,
            postgresql_where=text("is_latest = TRUE AND status = 'completed'"),
            sqlite_where=text("is_latest = 1 AND status = 'completed'"),
        ),
        Index(
            "ux_report_hist_one_inflight",
            "report_type",
            "period_key",
            "currency",
            unique=True,
            postgresql_where=text("status IN ('pending', 'generating')"),
            sqlite_where=text("status IN ('pending', 'generating')"),
        ),
    )

    id = Column(Integer, primary_key=True)
    report_id = Column(String(64), unique=True, nullable=False)
    report_type = Column(String(20), nullable=False)
    period_key = Column(String(20), nullable=False)
    currency = Column(String(3), nullable=False, default="INR", server_default=text("'INR'"))
    period_start = Column(Date, nullable=False)
    period_end = Column(Date, nullable=False)
    timezone_name = Column(String(64), nullable=False, default="Asia/Kolkata", server_default=text("'Asia/Kolkata'"))
    generation_trigger = Column(String(30), nullable=False, default="scheduled", server_default=text("'scheduled'"))
    version_number = Column(Integer, nullable=False, default=1, server_default=text("1"))
    is_latest = Column(Boolean, nullable=False, default=True, server_default=text("true"))
    supersedes_report_id = Column(String(64), ForeignKey("report_history.report_id", ondelete="SET NULL"), nullable=True)
    status = Column(String(30), nullable=False, default="completed", server_default=text("'completed'"))
    idempotency_key = Column(String(180), nullable=True)
    input_fingerprint = Column(String(64), nullable=True)
    source_recalculation_version = Column(Integer, nullable=True)
    kpi_snapshot = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    comparison_snapshot = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    insights_snapshot = Column(JSONB, nullable=False, default=list, server_default=text("'[]'"))
    artifact_keys = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    generated_by_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    error_summary = Column(Text, nullable=True)
    generated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class EcomMigrationQuarantine(Base):
    """Non-destructive archive for pre-unique duplicate rows quarantined during Migration 015."""

    __tablename__ = "ecom_migration_quarantine"
    __table_args__ = (
        Index("ix_ecom_mig_quar_table_ts", "source_table", "quarantined_at"),
    )

    quarantine_id = Column(String(64), primary_key=True)
    source_migration = Column(String(64), nullable=False)
    source_table = Column(String(64), nullable=False)
    original_record_id = Column(String(120), nullable=False)
    reason_code = Column(String(80), nullable=False)
    payload = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    quarantined_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


class EcomCanonicalEpoch(Base):
    """Authoritative per-currency mutation epoch for Phase 6 concurrency and summary staleness."""

    __tablename__ = "ecom_canonical_epochs"
    __table_args__ = (
        CheckConstraint("length(currency) = 3", name="ck_ecom_epochs_currency_len"),
        CheckConstraint("mutation_epoch >= 1", name="ck_ecom_epochs_mut_pos"),
        CheckConstraint("recalculated_epoch >= 0", name="ck_ecom_epochs_recalc_nonneg"),
    )

    currency = Column(String(8), primary_key=True)
    mutation_epoch = Column(BigInteger, nullable=False, default=1, server_default=text("1"))
    recalculated_epoch = Column(BigInteger, nullable=False, default=0, server_default=text("0"))
    last_mutated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    last_recalculated_at = Column(DateTime(timezone=True), nullable=True)
    last_sync_run_id = Column(String(64), nullable=True)


class EcomDatasetSnapshot(Base):
    """Non-destructive snapshot tracking for staged full_refresh validation, activation, and rollback."""

    __tablename__ = "ecom_dataset_snapshots"
    __table_args__ = (
        CheckConstraint(
            "status IN ('staging', 'validated', 'active', 'rolled_back', 'superseded', 'failed')",
            name="ck_ecom_snapshots_status",
        ),
        CheckConstraint(
            "confirmation_token_hash IS NULL OR length(confirmation_token_hash) = 64",
            name="ck_ecom_snapshots_conf_len",
        ),
        Index(
            "ux_ecom_dataset_snapshots_single_active",
            "is_active",
            unique=True,
            postgresql_where=text("is_active IS TRUE"),
            sqlite_where=text("is_active = 1"),
        ),
        Index("ix_ecom_dataset_snapshots_status_created", "status", "created_at"),
    )

    snapshot_id = Column(String(64), primary_key=True)
    sync_run_id = Column(
        String(64),
        ForeignKey("ecom_sync_runs.sync_run_id", ondelete="SET NULL"),
        nullable=True,
    )
    status = Column(String(32), nullable=False, default="staging", server_default=text("'staging'"))
    is_active = Column(Boolean, nullable=False, default=False, server_default=text("false"))
    currency_scope = Column(String(16), nullable=True)
    epoch_watermark = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    active_entity_counts = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    validation_summary = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    backup_manifest = Column(JSONB, nullable=False, default=dict, server_default=text("'{}'"))
    confirmation_token_hash = Column(String(64), nullable=True)
    created_by_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    activated_by_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    rolled_back_by_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    activated_at = Column(DateTime(timezone=True), nullable=True)
    rolled_back_at = Column(DateTime(timezone=True), nullable=True)


class ScheduledSyncFile(Base):
    """Folder-watch sync discovery, idempotency, retry, and archive lifecycle record."""

    __tablename__ = "scheduled_sync_files"
    __table_args__ = (
        UniqueConstraint("source_path", "file_sha256", name="uq_scheduled_sync_files_path_hash"),
        CheckConstraint("length(file_sha256) = 64", name="ck_sched_sync_files_sha_len"),
        CheckConstraint("file_size_bytes >= 0", name="ck_sched_sync_files_size_nonneg"),
        CheckConstraint(
            "status IN ('DISCOVERED', 'PROCESSING', 'COMMITTED', 'QUARANTINED', 'FAILED', 'ARCHIVED', 'RETRYABLE')",
            name="ck_sched_sync_files_status",
        ),
        CheckConstraint("attempt_count >= 0", name="ck_sched_sync_files_att_nonneg"),
        Index("ix_scheduled_sync_files_status_disc", "status", "discovered_at"),
        Index("ix_scheduled_sync_files_schedule", "schedule_id", "discovered_at"),
    )

    sync_file_id = Column(String(64), primary_key=True)
    schedule_id = Column(
        String(64),
        ForeignKey("scheduled_jobs.schedule_id", ondelete="SET NULL"),
        nullable=True,
    )
    source_path = Column(String(512), nullable=False)
    filename = Column(String(255), nullable=False)
    file_sha256 = Column(String(64), nullable=False)
    file_size_bytes = Column(BigInteger, nullable=False, default=0, server_default=text("0"))
    status = Column(String(32), nullable=False, default="DISCOVERED", server_default=text("'DISCOVERED'"))
    sync_run_id = Column(
        String(64),
        ForeignKey("ecom_sync_runs.sync_run_id", ondelete="SET NULL"),
        nullable=True,
    )
    job_id = Column(String(64), nullable=True)
    attempt_count = Column(Integer, nullable=False, default=0, server_default=text("0"))
    last_error = Column(Text, nullable=True)
    archived_path = Column(String(512), nullable=True)
    discovered_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    processed_at = Column(DateTime(timezone=True), nullable=True)
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
    )


# PostgreSQL-only CHECK listeners matching migrations/013, 014, and 015
for _tbl, _cname, _sql_expr in (
    (
        SavedChartConfig.__table__,
        "ck_saved_charts_currency_iso",
        "default_currency IS NULL OR default_currency ~ '^[A-Z]{3}$'",
    ),
    (
        EcomCanonicalEpoch.__table__,
        "ck_ecom_epochs_currency_iso",
        "currency ~ '^[A-Z]{3}$'",
    ),
    (
        EcomDatasetSnapshot.__table__,
        "ck_ecom_snapshots_conf_hex",
        "confirmation_token_hash IS NULL OR confirmation_token_hash ~ '^[0-9a-f]{64}$'",
    ),
    (
        ScheduledSyncFile.__table__,
        "ck_sched_sync_files_sha_hex",
        "file_sha256 ~ '^[0-9a-f]{64}$'",
    ),
    (
        SchemaMappingProfile.__table__,
        "ck_schema_mapping_profiles_sig_hex",
        "header_signature_hash IS NULL OR header_signature_hash ~ '^[0-9a-f]{64}$'",
    ),
    (
        EcomSyncRun.__table__,
        "ck_ecom_sync_runs_sha_hex",
        "bundle_sha256 IS NULL OR bundle_sha256 ~ '^[0-9a-f]{64}$'",
    ),
    (
        IngestionFileHistory.__table__,
        "ck_ingest_file_hist_sha_hex",
        "file_sha256 ~ '^[0-9a-f]{64}$'",
    ),
    (EcomCategory.__table__, "ck_ecom_categories_hash_hex", "row_hash ~ '^[0-9a-f]{64}$'"),
    (EcomCustomer.__table__, "ck_ecom_customers_hash_hex", "row_hash ~ '^[0-9a-f]{64}$'"),
    (EcomProduct.__table__, "ck_ecom_products_hash_hex", "row_hash ~ '^[0-9a-f]{64}$'"),
    (EcomProduct.__table__, "ck_ecom_products_currency_iso", "currency ~ '^[A-Z]{3}$'"),
    (EcomOrder.__table__, "ck_ecom_orders_hash_hex", "row_hash ~ '^[0-9a-f]{64}$'"),
    (EcomOrder.__table__, "ck_ecom_orders_currency_iso", "currency ~ '^[A-Z]{3}$'"),
    (EcomInventory.__table__, "ck_ecom_inventory_hash_hex", "row_hash ~ '^[0-9a-f]{64}$'"),
    (EcomInventory.__table__, "ck_ecom_inventory_currency_iso", "currency ~ '^[A-Z]{3}$'"),
    (EcomProductReview.__table__, "ck_ecom_reviews_hash_hex", "row_hash ~ '^[0-9a-f]{64}$'"),
    (EcomOrderItem.__table__, "ck_ecom_order_items_hash_hex", "row_hash ~ '^[0-9a-f]{64}$'"),
    (EcomOrderItem.__table__, "ck_ecom_order_items_currency_iso", "currency ~ '^[A-Z]{3}$'"),
    (EcomPayment.__table__, "ck_ecom_payments_hash_hex", "row_hash ~ '^[0-9a-f]{64}$'"),
    (EcomPayment.__table__, "ck_ecom_payments_currency_iso", "currency ~ '^[A-Z]{3}$'"),
    (EcomShipment.__table__, "ck_ecom_shipments_hash_hex", "row_hash ~ '^[0-9a-f]{64}$'"),
    (EcomShipment.__table__, "ck_ecom_shipments_currency_iso", "currency ~ '^[A-Z]{3}$'"),
    (EcomReturn.__table__, "ck_ecom_returns_hash_hex", "row_hash ~ '^[0-9a-f]{64}$'"),
    (EcomReturn.__table__, "ck_ecom_returns_currency_iso", "currency ~ '^[A-Z]{3}$'"),
    (DailySalesSummary.__table__, "ck_daily_sum_currency_iso", "currency ~ '^[A-Z]{3}$'"),
    (WeeklySalesSummary.__table__, "ck_weekly_sum_monday", "EXTRACT(ISODOW FROM week_start_date) = 1"),
    (WeeklySalesSummary.__table__, "ck_weekly_sum_currency_iso", "currency ~ '^[A-Z]{3}$'"),
    (MonthlySalesSummary.__table__, "ck_monthly_sum_key_fmt", "month_key ~ '^[0-9]{4}-(0[1-9]|1[0-2])$'"),
    (MonthlySalesSummary.__table__, "ck_monthly_sum_currency_iso", "currency ~ '^[A-Z]{3}$'"),
    (ReportHistory.__table__, "ck_report_hist_currency_iso", "currency ~ '^[A-Z]{3}$'"),
    (
        ReportHistory.__table__,
        "ck_report_hist_fingerprint_hex",
        "input_fingerprint IS NULL OR input_fingerprint ~ '^[0-9a-f]{64}$'",
    ),
    (ReturnsFeedCoverage.__table__, "ck_rfc_currency_iso", "currency ~ '^[A-Z]{3}$'"),
):
    _register_pg_check_constraint(_tbl, _cname, _sql_expr)


def create_tables():
    Base.metadata.create_all(bind=engine)
