-- Phase 8.5 Additive PostgreSQL Migration: Controlled Staging Remediation Execution & Immutable Audit Log
-- Prerequisite: Apply 001_phase7_4_approval_tables.sql, 002_phase7_5_audit_immutability_trigger.sql, and 003_phase8_4_remediation_plan_approvals.sql first.
-- Safe and additive: does not alter or delete existing approval, audit, or DataOps records.

BEGIN;

CREATE TABLE IF NOT EXISTS remediation_executions (
    id SERIAL PRIMARY KEY,
    execution_id VARCHAR(64) NOT NULL UNIQUE,
    approval_id VARCHAR(64) NOT NULL REFERENCES remediation_plan_approvals(approval_id) ON DELETE RESTRICT,
    source_approval_id VARCHAR(64) NOT NULL REFERENCES recommendation_approvals(approval_id) ON DELETE RESTRICT,
    plan_id VARCHAR(64) NOT NULL,
    preview_id VARCHAR(64) NOT NULL,
    validation_id VARCHAR(64) NOT NULL,
    recommendation_id VARCHAR(160) NOT NULL,
    run_id VARCHAR(64) NOT NULL REFERENCES dataops_runs(run_id) ON DELETE RESTRICT,
    dataset VARCHAR(255) NOT NULL,
    schema_name VARCHAR(100) NOT NULL,
    execution_status VARCHAR(20) NOT NULL DEFAULT 'pending',
    execution_mode VARCHAR(40) NOT NULL DEFAULT 'isolated_staging_only',
    source_artifact_name VARCHAR(255) NOT NULL,
    source_sha256 VARCHAR(64),
    staging_artifact_path TEXT,
    staging_sha256 VARCHAR(64),
    actions_attempted INTEGER NOT NULL DEFAULT 0,
    actions_succeeded INTEGER NOT NULL DEFAULT 0,
    actions_failed INTEGER NOT NULL DEFAULT 0,
    rows_changed INTEGER NOT NULL DEFAULT 0,
    cells_changed INTEGER NOT NULL DEFAULT 0,
    post_validation_status VARCHAR(40),
    execution_started_at TIMESTAMPTZ,
    execution_completed_at TIMESTAMPTZ,
    error_summary TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_remediation_executions_status
        CHECK (execution_status IN ('pending', 'running', 'completed', 'failed', 'discarded')),
    CONSTRAINT ck_remediation_executions_mode
        CHECK (execution_mode = 'isolated_staging_only')
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_rem_exec_active_approval
    ON remediation_executions (approval_id)
    WHERE execution_status IN ('pending', 'running', 'completed');

CREATE INDEX IF NOT EXISTS ix_remediation_executions_execution_id
    ON remediation_executions (execution_id);
CREATE INDEX IF NOT EXISTS ix_remediation_executions_approval_id
    ON remediation_executions (approval_id);
CREATE INDEX IF NOT EXISTS ix_remediation_executions_source_approval_id
    ON remediation_executions (source_approval_id);
CREATE INDEX IF NOT EXISTS ix_remediation_executions_plan_id
    ON remediation_executions (plan_id);
CREATE INDEX IF NOT EXISTS ix_remediation_executions_preview_id
    ON remediation_executions (preview_id);
CREATE INDEX IF NOT EXISTS ix_remediation_executions_validation_id
    ON remediation_executions (validation_id);
CREATE INDEX IF NOT EXISTS ix_remediation_executions_recommendation_id
    ON remediation_executions (recommendation_id);
CREATE INDEX IF NOT EXISTS ix_remediation_executions_run_id
    ON remediation_executions (run_id);
CREATE INDEX IF NOT EXISTS ix_remediation_executions_dataset
    ON remediation_executions (dataset);
CREATE INDEX IF NOT EXISTS ix_remediation_executions_schema_name
    ON remediation_executions (schema_name);
CREATE INDEX IF NOT EXISTS ix_remediation_executions_execution_status
    ON remediation_executions (execution_status);
CREATE INDEX IF NOT EXISTS ix_remediation_executions_created_at
    ON remediation_executions (created_at);
CREATE INDEX IF NOT EXISTS ix_rem_exec_status_dataset_run
    ON remediation_executions (execution_status, dataset, run_id);

CREATE TABLE IF NOT EXISTS remediation_execution_audit_logs (
    id SERIAL PRIMARY KEY,
    audit_id VARCHAR(64) NOT NULL UNIQUE,
    execution_id VARCHAR(64) NOT NULL REFERENCES remediation_executions(execution_id) ON DELETE RESTRICT,
    approval_id VARCHAR(64) NOT NULL REFERENCES remediation_plan_approvals(approval_id) ON DELETE RESTRICT,
    plan_id VARCHAR(64) NOT NULL,
    action VARCHAR(120) NOT NULL,
    actor_id VARCHAR(120) NOT NULL,
    actor_role VARCHAR(50),
    source_sha256 VARCHAR(64),
    staging_sha256 VARCHAR(64),
    status VARCHAR(20) NOT NULL,
    error_summary TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_rem_exec_audit_status
        CHECK (status IN ('pending', 'running', 'completed', 'failed', 'discarded'))
);

CREATE INDEX IF NOT EXISTS ix_rem_exec_audit_logs_audit_id
    ON remediation_execution_audit_logs (audit_id);
CREATE INDEX IF NOT EXISTS ix_rem_exec_audit_logs_execution_id
    ON remediation_execution_audit_logs (execution_id);
CREATE INDEX IF NOT EXISTS ix_rem_exec_audit_logs_approval_id
    ON remediation_execution_audit_logs (approval_id);
CREATE INDEX IF NOT EXISTS ix_rem_exec_audit_logs_plan_id
    ON remediation_execution_audit_logs (plan_id);
CREATE INDEX IF NOT EXISTS ix_rem_exec_audit_logs_created_at
    ON remediation_execution_audit_logs (created_at);
CREATE INDEX IF NOT EXISTS ix_rem_exec_audit_exec_created
    ON remediation_execution_audit_logs (execution_id, created_at);

CREATE OR REPLACE FUNCTION prevent_remediation_execution_audit_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'remediation_execution_audit_logs is append-only; % operations are prohibited (audit_id=%)',
        TG_OP,
        OLD.audit_id;
END;
$$;

DROP TRIGGER IF EXISTS trg_rem_exec_audit_logs_immutable ON remediation_execution_audit_logs;

CREATE TRIGGER trg_rem_exec_audit_logs_immutable
BEFORE UPDATE OR DELETE ON remediation_execution_audit_logs
FOR EACH ROW
EXECUTE FUNCTION prevent_remediation_execution_audit_mutation();

COMMIT;
