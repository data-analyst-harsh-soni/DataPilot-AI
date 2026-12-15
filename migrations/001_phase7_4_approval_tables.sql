-- Phase 7.4 Database Migration: Human-in-the-Loop Approval & Audit Workflow
-- Apply explicitly in production environments instead of relying on SQLAlchemy create_all().
-- Safe and additive: does not alter or delete dataops_runs or quality_runs records.

BEGIN;

CREATE TABLE IF NOT EXISTS recommendation_approvals (
    id SERIAL PRIMARY KEY,
    approval_id VARCHAR(64) NOT NULL UNIQUE,
    recommendation_id VARCHAR(160) NOT NULL UNIQUE,
    run_id VARCHAR(64) NOT NULL REFERENCES dataops_runs(run_id) ON DELETE RESTRICT,
    rule_name VARCHAR(120) NOT NULL,
    dataset VARCHAR(255) NOT NULL,
    schema VARCHAR(100) NOT NULL,
    approval_status VARCHAR(20) NOT NULL DEFAULT 'pending',
    reviewer_id VARCHAR(120),
    reviewer_comments TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reviewed_at TIMESTAMPTZ,
    CONSTRAINT ck_recommendation_approvals_status
        CHECK (approval_status IN ('pending', 'approved', 'rejected'))
);

CREATE INDEX IF NOT EXISTS ix_recommendation_approvals_approval_id
    ON recommendation_approvals (approval_id);
CREATE INDEX IF NOT EXISTS ix_recommendation_approvals_recommendation_id
    ON recommendation_approvals (recommendation_id);
CREATE INDEX IF NOT EXISTS ix_recommendation_approvals_run_id
    ON recommendation_approvals (run_id);
CREATE INDEX IF NOT EXISTS ix_recommendation_approvals_dataset
    ON recommendation_approvals (dataset);
CREATE INDEX IF NOT EXISTS ix_recommendation_approvals_schema
    ON recommendation_approvals (schema);
CREATE INDEX IF NOT EXISTS ix_recommendation_approvals_approval_status
    ON recommendation_approvals (approval_status);
CREATE INDEX IF NOT EXISTS ix_approvals_status_dataset_schema
    ON recommendation_approvals (approval_status, dataset, schema);

CREATE TABLE IF NOT EXISTS approval_audit_logs (
    id SERIAL PRIMARY KEY,
    audit_id VARCHAR(64) NOT NULL UNIQUE,
    approval_id VARCHAR(64) NOT NULL REFERENCES recommendation_approvals(approval_id) ON DELETE RESTRICT,
    recommendation_id VARCHAR(160) NOT NULL,
    run_id VARCHAR(64) NOT NULL REFERENCES dataops_runs(run_id) ON DELETE RESTRICT,
    previous_status VARCHAR(20),
    new_status VARCHAR(20) NOT NULL,
    reviewer_id VARCHAR(120),
    reviewer_comments TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_approval_audit_logs_new_status
        CHECK (new_status IN ('pending', 'approved', 'rejected'))
);

CREATE INDEX IF NOT EXISTS ix_approval_audit_logs_audit_id
    ON approval_audit_logs (audit_id);
CREATE INDEX IF NOT EXISTS ix_approval_audit_logs_approval_id
    ON approval_audit_logs (approval_id);
CREATE INDEX IF NOT EXISTS ix_approval_audit_logs_recommendation_id
    ON approval_audit_logs (recommendation_id);
CREATE INDEX IF NOT EXISTS ix_approval_audit_logs_run_id
    ON approval_audit_logs (run_id);
CREATE INDEX IF NOT EXISTS ix_approval_audit_logs_created_at
    ON approval_audit_logs (created_at);
CREATE INDEX IF NOT EXISTS ix_audit_approval_created
    ON approval_audit_logs (approval_id, created_at);

COMMIT;
