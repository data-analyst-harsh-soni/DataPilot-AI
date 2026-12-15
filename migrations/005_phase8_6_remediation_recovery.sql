-- Phase 8.6 Additive PostgreSQL Migration: Staging Artifact Lifecycle, Recovery & Audit
-- Prerequisite: Apply 001..004 migrations first.
-- Safe and additive: extends remediation_executions with lifecycle/recovery columns and adds an append-only lifecycle audit table.

BEGIN;

ALTER TABLE remediation_executions
    ADD COLUMN IF NOT EXISTS artifact_lifecycle_status VARCHAR(30),
    ADD COLUMN IF NOT EXISTS archived_artifact_path TEXT,
    ADD COLUMN IF NOT EXISTS archived_sha256 VARCHAR(64),
    ADD COLUMN IF NOT EXISTS archived_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS discarded_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS retention_expires_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS recovery_status VARCHAR(40);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'ck_remediation_executions_lifecycle_status'
    ) THEN
        ALTER TABLE remediation_executions
            ADD CONSTRAINT ck_remediation_executions_lifecycle_status
            CHECK (
                artifact_lifecycle_status IS NULL
                OR artifact_lifecycle_status IN (
                    'available',
                    'archived',
                    'discarded',
                    'missing',
                    'corrupted',
                    'manual_review_required'
                )
            );
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS ix_remediation_executions_artifact_lifecycle_status
    ON remediation_executions (artifact_lifecycle_status);
CREATE INDEX IF NOT EXISTS ix_remediation_executions_retention_expires_at
    ON remediation_executions (retention_expires_at);
CREATE INDEX IF NOT EXISTS ix_remediation_executions_recovery_status
    ON remediation_executions (recovery_status);

CREATE TABLE IF NOT EXISTS remediation_artifact_lifecycle_audit_logs (
    id SERIAL PRIMARY KEY,
    audit_id VARCHAR(64) NOT NULL UNIQUE,
    execution_id VARCHAR(64) NOT NULL REFERENCES remediation_executions(execution_id) ON DELETE RESTRICT,
    action VARCHAR(80) NOT NULL,
    actor_id VARCHAR(120) NOT NULL,
    actor_role VARCHAR(50),
    previous_lifecycle_status VARCHAR(30),
    new_lifecycle_status VARCHAR(30),
    recovery_status VARCHAR(40),
    artifact_path TEXT,
    artifact_sha256 VARCHAR(64),
    details TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_rem_lifecycle_audit_new_status
        CHECK (
            new_lifecycle_status IS NULL
            OR new_lifecycle_status IN (
                'available',
                'archived',
                'discarded',
                'missing',
                'corrupted',
                'manual_review_required'
            )
        )
);

CREATE INDEX IF NOT EXISTS ix_rem_lifecycle_audit_audit_id
    ON remediation_artifact_lifecycle_audit_logs (audit_id);
CREATE INDEX IF NOT EXISTS ix_rem_lifecycle_audit_execution_id
    ON remediation_artifact_lifecycle_audit_logs (execution_id);
CREATE INDEX IF NOT EXISTS ix_rem_lifecycle_audit_created_at
    ON remediation_artifact_lifecycle_audit_logs (created_at);
CREATE INDEX IF NOT EXISTS ix_rem_lifecycle_audit_exec_created
    ON remediation_artifact_lifecycle_audit_logs (execution_id, created_at);

CREATE OR REPLACE FUNCTION prevent_remediation_lifecycle_audit_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'remediation_artifact_lifecycle_audit_logs is append-only; % operations are prohibited (audit_id=%)',
        TG_OP,
        OLD.audit_id;
END;
$$;

DROP TRIGGER IF EXISTS trg_rem_lifecycle_audit_logs_immutable ON remediation_artifact_lifecycle_audit_logs;

CREATE TRIGGER trg_rem_lifecycle_audit_logs_immutable
BEFORE UPDATE OR DELETE ON remediation_artifact_lifecycle_audit_logs
FOR EACH ROW
EXECUTE FUNCTION prevent_remediation_lifecycle_audit_mutation();

COMMIT;
