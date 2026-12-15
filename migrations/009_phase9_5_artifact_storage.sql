-- Phase 9.5 Additive PostgreSQL Migration: Unified Artifact Registry, Retention Policies & Storage Audit
-- Prerequisite: Baseline tables and 001..008 migrations applied.
-- Safe and additive: creates new storage governance tables, constraints, indexes, and append-only audit trigger.

BEGIN;

CREATE TABLE IF NOT EXISTS artifact_retention_policies (
    id SERIAL PRIMARY KEY,
    policy_id VARCHAR(64) NOT NULL UNIQUE,
    policy_name VARCHAR(120) NOT NULL UNIQUE,
    artifact_type VARCHAR(40) NOT NULL UNIQUE,
    retention_days INTEGER NOT NULL DEFAULT 30,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    archive_before_delete BOOLEAN NOT NULL DEFAULT FALSE,
    minimum_age_hours INTEGER NOT NULL DEFAULT 24,
    preserve_if_referenced BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_by VARCHAR(120) NOT NULL,
    CONSTRAINT ck_artifact_policies_type
        CHECK (artifact_type IN ('raw_upload', 'processed_data', 'quarantine_data', 'job_input', 'remediation_staging', 'remediation_archive', 'temporary_artifact')),
    CONSTRAINT ck_artifact_policies_retention_days
        CHECK (retention_days >= 1),
    CONSTRAINT ck_artifact_policies_min_age_hours
        CHECK (minimum_age_hours >= 0)
);

CREATE INDEX IF NOT EXISTS ix_artifact_retention_policies_policy_id ON artifact_retention_policies (policy_id);
CREATE INDEX IF NOT EXISTS ix_artifact_retention_policies_type ON artifact_retention_policies (artifact_type);
CREATE INDEX IF NOT EXISTS ix_artifact_retention_policies_enabled ON artifact_retention_policies (enabled);

CREATE TABLE IF NOT EXISTS artifact_registry (
    id SERIAL PRIMARY KEY,
    artifact_id VARCHAR(64) NOT NULL UNIQUE,
    artifact_name VARCHAR(255) NOT NULL,
    artifact_type VARCHAR(40) NOT NULL,
    storage_backend VARCHAR(30) NOT NULL DEFAULT 'local_filesystem',
    storage_path TEXT NOT NULL UNIQUE,
    original_filename VARCHAR(255),
    file_extension VARCHAR(20),
    mime_type VARCHAR(120),
    file_size_bytes BIGINT,
    sha256_checksum VARCHAR(64),
    artifact_status VARCHAR(30) NOT NULL DEFAULT 'active',
    retention_hold BOOLEAN NOT NULL DEFAULT FALSE,
    source_module VARCHAR(80),
    source_reference_id VARCHAR(120),
    related_run_id VARCHAR(64) REFERENCES dataops_runs(run_id) ON DELETE SET NULL,
    related_job_id VARCHAR(64) REFERENCES background_jobs(job_id) ON DELETE SET NULL,
    related_execution_id VARCHAR(64) REFERENCES remediation_executions(execution_id) ON DELETE SET NULL,
    created_by VARCHAR(120),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_accessed_at TIMESTAMPTZ,
    last_verified_at TIMESTAMPTZ,
    retention_policy_id VARCHAR(64) REFERENCES artifact_retention_policies(policy_id) ON DELETE SET NULL,
    retention_expires_at TIMESTAMPTZ,
    archived_at TIMESTAMPTZ,
    deleted_at TIMESTAMPTZ,
    integrity_status VARCHAR(30) NOT NULL DEFAULT 'unverified',
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    CONSTRAINT ck_artifact_registry_type
        CHECK (artifact_type IN ('raw_upload', 'processed_data', 'quarantine_data', 'job_input', 'remediation_staging', 'remediation_archive', 'temporary_artifact')),
    CONSTRAINT ck_artifact_registry_status
        CHECK (artifact_status IN ('active', 'retained', 'eligible_for_cleanup', 'archived', 'deleted', 'missing', 'corrupted', 'manual_review_required')),
    CONSTRAINT ck_artifact_registry_integrity
        CHECK (integrity_status IN ('verified', 'unverified', 'missing', 'corrupted', 'manual_review_required'))
);

CREATE INDEX IF NOT EXISTS ix_artifact_registry_artifact_id ON artifact_registry (artifact_id);
CREATE INDEX IF NOT EXISTS ix_artifact_registry_artifact_type ON artifact_registry (artifact_type);
CREATE INDEX IF NOT EXISTS ix_artifact_registry_artifact_status ON artifact_registry (artifact_status);
CREATE INDEX IF NOT EXISTS ix_artifact_registry_retention_hold ON artifact_registry (retention_hold);
CREATE INDEX IF NOT EXISTS ix_artifact_registry_related_run_id ON artifact_registry (related_run_id);
CREATE INDEX IF NOT EXISTS ix_artifact_registry_related_job_id ON artifact_registry (related_job_id);
CREATE INDEX IF NOT EXISTS ix_artifact_registry_related_execution_id ON artifact_registry (related_execution_id);
CREATE INDEX IF NOT EXISTS ix_artifact_registry_created_at ON artifact_registry (created_at);
CREATE INDEX IF NOT EXISTS ix_artifact_registry_retention_policy_id ON artifact_registry (retention_policy_id);
CREATE INDEX IF NOT EXISTS ix_artifact_registry_retention_expires_at ON artifact_registry (retention_expires_at);
CREATE INDEX IF NOT EXISTS ix_artifact_registry_integrity_status ON artifact_registry (integrity_status);
CREATE INDEX IF NOT EXISTS ix_artifact_registry_type_status ON artifact_registry (artifact_type, artifact_status);

CREATE TABLE IF NOT EXISTS artifact_storage_audit_logs (
    id SERIAL PRIMARY KEY,
    audit_id VARCHAR(64) NOT NULL UNIQUE,
    artifact_id VARCHAR(64) REFERENCES artifact_registry(artifact_id) ON DELETE SET NULL,
    policy_id VARCHAR(64) REFERENCES artifact_retention_policies(policy_id) ON DELETE SET NULL,
    action VARCHAR(60) NOT NULL,
    actor_id VARCHAR(120) NOT NULL,
    actor_role VARCHAR(50),
    previous_status VARCHAR(30),
    new_status VARCHAR(30),
    details TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_art_storage_audit_id ON artifact_storage_audit_logs (audit_id);
CREATE INDEX IF NOT EXISTS ix_art_storage_audit_artifact_id ON artifact_storage_audit_logs (artifact_id);
CREATE INDEX IF NOT EXISTS ix_art_storage_audit_policy_id ON artifact_storage_audit_logs (policy_id);
CREATE INDEX IF NOT EXISTS ix_art_storage_audit_created_at ON artifact_storage_audit_logs (created_at);
CREATE INDEX IF NOT EXISTS ix_art_storage_audit_art_created ON artifact_storage_audit_logs (artifact_id, created_at);

CREATE OR REPLACE FUNCTION prevent_artifact_storage_audit_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'artifact_storage_audit_logs is append-only; % operations are prohibited (audit_id=%)',
        TG_OP,
        OLD.audit_id;
END;
$$;

DROP TRIGGER IF EXISTS trg_artifact_storage_audit_logs_immutable ON artifact_storage_audit_logs;

CREATE TRIGGER trg_artifact_storage_audit_logs_immutable
BEFORE UPDATE OR DELETE ON artifact_storage_audit_logs
FOR EACH ROW
EXECUTE FUNCTION prevent_artifact_storage_audit_mutation();

COMMIT;
