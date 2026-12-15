-- Phase 8.4 Additive PostgreSQL Migration: Validated Remediation Plan Approvals & Immutable Audit Trail
-- Prerequisite: Apply 001_phase7_4_approval_tables.sql and 002_phase7_5_audit_immutability_trigger.sql first.
-- Safe and additive: does not alter or delete recommendation_approvals, approval_audit_logs, dataops_runs, or quality_runs.

BEGIN;

CREATE TABLE IF NOT EXISTS remediation_plan_approvals (
    id SERIAL PRIMARY KEY,
    approval_id VARCHAR(64) NOT NULL UNIQUE,
    source_approval_id VARCHAR(64) NOT NULL REFERENCES recommendation_approvals(approval_id) ON DELETE RESTRICT,
    plan_id VARCHAR(64) NOT NULL,
    preview_id VARCHAR(64) NOT NULL,
    validation_id VARCHAR(64) NOT NULL,
    recommendation_id VARCHAR(160) NOT NULL,
    run_id VARCHAR(64) NOT NULL REFERENCES dataops_runs(run_id) ON DELETE RESTRICT,
    dataset VARCHAR(255) NOT NULL,
    schema VARCHAR(100) NOT NULL,
    rule_name VARCHAR(120) NOT NULL,
    validation_status VARCHAR(40) NOT NULL,
    approval_status VARCHAR(20) NOT NULL DEFAULT 'pending',
    warnings_acknowledged BOOLEAN NOT NULL DEFAULT FALSE,
    reviewer_id VARCHAR(120),
    reviewer_role VARCHAR(50),
    review_comment TEXT,
    plan_fingerprint VARCHAR(64) NOT NULL,
    preview_fingerprint VARCHAR(64) NOT NULL,
    validation_fingerprint VARCHAR(64) NOT NULL,
    evidence_snapshot JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reviewed_at TIMESTAMPTZ,
    CONSTRAINT ck_remediation_plan_approvals_status
        CHECK (approval_status IN ('pending', 'approved', 'rejected')),
    CONSTRAINT ck_remediation_plan_approvals_val_status
        CHECK (validation_status IN ('validation_passed', 'validation_passed_with_warnings')),
    CONSTRAINT uq_remediation_plan_approvals_evidence
        UNIQUE (plan_id, plan_fingerprint, preview_fingerprint, validation_fingerprint)
);

CREATE INDEX IF NOT EXISTS ix_remediation_plan_approvals_approval_id
    ON remediation_plan_approvals (approval_id);
CREATE INDEX IF NOT EXISTS ix_remediation_plan_approvals_source_approval_id
    ON remediation_plan_approvals (source_approval_id);
CREATE INDEX IF NOT EXISTS ix_remediation_plan_approvals_plan_id
    ON remediation_plan_approvals (plan_id);
CREATE INDEX IF NOT EXISTS ix_remediation_plan_approvals_preview_id
    ON remediation_plan_approvals (preview_id);
CREATE INDEX IF NOT EXISTS ix_remediation_plan_approvals_validation_id
    ON remediation_plan_approvals (validation_id);
CREATE INDEX IF NOT EXISTS ix_remediation_plan_approvals_recommendation_id
    ON remediation_plan_approvals (recommendation_id);
CREATE INDEX IF NOT EXISTS ix_remediation_plan_approvals_run_id
    ON remediation_plan_approvals (run_id);
CREATE INDEX IF NOT EXISTS ix_remediation_plan_approvals_dataset
    ON remediation_plan_approvals (dataset);
CREATE INDEX IF NOT EXISTS ix_remediation_plan_approvals_schema
    ON remediation_plan_approvals (schema);
CREATE INDEX IF NOT EXISTS ix_remediation_plan_approvals_approval_status
    ON remediation_plan_approvals (approval_status);
CREATE INDEX IF NOT EXISTS ix_rpa_status_dataset_schema
    ON remediation_plan_approvals (approval_status, dataset, schema);

CREATE TABLE IF NOT EXISTS remediation_plan_approval_audit_logs (
    id SERIAL PRIMARY KEY,
    audit_id VARCHAR(64) NOT NULL UNIQUE,
    approval_id VARCHAR(64) NOT NULL REFERENCES remediation_plan_approvals(approval_id) ON DELETE RESTRICT,
    source_approval_id VARCHAR(64) NOT NULL REFERENCES recommendation_approvals(approval_id) ON DELETE RESTRICT,
    plan_id VARCHAR(64) NOT NULL,
    preview_id VARCHAR(64) NOT NULL,
    validation_id VARCHAR(64) NOT NULL,
    recommendation_id VARCHAR(160) NOT NULL,
    run_id VARCHAR(64) NOT NULL REFERENCES dataops_runs(run_id) ON DELETE RESTRICT,
    previous_status VARCHAR(20),
    new_status VARCHAR(20) NOT NULL,
    reviewer_id VARCHAR(120),
    reviewer_role VARCHAR(50),
    review_comment TEXT,
    warnings_acknowledged BOOLEAN NOT NULL DEFAULT FALSE,
    plan_fingerprint VARCHAR(64) NOT NULL,
    preview_fingerprint VARCHAR(64) NOT NULL,
    validation_fingerprint VARCHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_rpa_audit_logs_new_status
        CHECK (new_status IN ('pending', 'approved', 'rejected'))
);

CREATE INDEX IF NOT EXISTS ix_rpa_audit_logs_audit_id
    ON remediation_plan_approval_audit_logs (audit_id);
CREATE INDEX IF NOT EXISTS ix_rpa_audit_logs_approval_id
    ON remediation_plan_approval_audit_logs (approval_id);
CREATE INDEX IF NOT EXISTS ix_rpa_audit_logs_source_approval_id
    ON remediation_plan_approval_audit_logs (source_approval_id);
CREATE INDEX IF NOT EXISTS ix_rpa_audit_logs_plan_id
    ON remediation_plan_approval_audit_logs (plan_id);
CREATE INDEX IF NOT EXISTS ix_rpa_audit_logs_preview_id
    ON remediation_plan_approval_audit_logs (preview_id);
CREATE INDEX IF NOT EXISTS ix_rpa_audit_logs_validation_id
    ON remediation_plan_approval_audit_logs (validation_id);
CREATE INDEX IF NOT EXISTS ix_rpa_audit_logs_recommendation_id
    ON remediation_plan_approval_audit_logs (recommendation_id);
CREATE INDEX IF NOT EXISTS ix_rpa_audit_logs_run_id
    ON remediation_plan_approval_audit_logs (run_id);
CREATE INDEX IF NOT EXISTS ix_rpa_audit_logs_created_at
    ON remediation_plan_approval_audit_logs (created_at);
CREATE INDEX IF NOT EXISTS ix_rpa_audit_approval_created
    ON remediation_plan_approval_audit_logs (approval_id, created_at);

CREATE OR REPLACE FUNCTION prevent_remediation_plan_approval_audit_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'remediation_plan_approval_audit_logs is append-only; % operations are prohibited (audit_id=%)',
        TG_OP,
        OLD.audit_id;
END;
$$;

DROP TRIGGER IF EXISTS trg_rpa_audit_logs_immutable ON remediation_plan_approval_audit_logs;

CREATE TRIGGER trg_rpa_audit_logs_immutable
BEFORE UPDATE OR DELETE ON remediation_plan_approval_audit_logs
FOR EACH ROW
EXECUTE FUNCTION prevent_remediation_plan_approval_audit_mutation();

COMMIT;
