-- Phase 9.3 Additive PostgreSQL Migration: Background Jobs, Worker Heartbeats & Scheduling Engine
-- Prerequisite: Baseline tables and 001..006 migrations applied.
-- Safe and additive: creates durable tables, constraints, foreign keys, and indexes without altering existing tables.

BEGIN;

CREATE TABLE IF NOT EXISTS scheduled_jobs (
    id SERIAL PRIMARY KEY,
    schedule_id VARCHAR(64) NOT NULL UNIQUE,
    schedule_name VARCHAR(120) NOT NULL UNIQUE,
    description TEXT,
    job_type VARCHAR(50) NOT NULL DEFAULT 'dataops_pipeline',
    schedule_type VARCHAR(20) NOT NULL,
    schedule_expression VARCHAR(120) NOT NULL,
    timezone_name VARCHAR(64) NOT NULL DEFAULT 'UTC',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    schedule_status VARCHAR(20) NOT NULL DEFAULT 'active',
    allow_overlap BOOLEAN NOT NULL DEFAULT FALSE,
    priority INTEGER NOT NULL DEFAULT 100,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    dataset_name VARCHAR(255) NOT NULL,
    original_filename VARCHAR(255) NOT NULL,
    input_artifact_path TEXT NOT NULL,
    input_artifact_sha256 VARCHAR(64) NOT NULL,
    owner_id VARCHAR(120) NOT NULL,
    owner_role VARCHAR(50),
    next_run_at TIMESTAMPTZ,
    last_run_at TIMESTAMPTZ,
    last_job_id VARCHAR(64),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_scheduled_jobs_type
        CHECK (schedule_type IN ('once', 'interval', 'cron')),
    CONSTRAINT ck_scheduled_jobs_status
        CHECK (schedule_status IN ('active', 'paused', 'completed', 'disabled')),
    CONSTRAINT ck_scheduled_jobs_priority
        CHECK (priority >= 1 AND priority <= 1000),
    CONSTRAINT ck_scheduled_jobs_max_attempts
        CHECK (max_attempts >= 1 AND max_attempts <= 20)
);

CREATE INDEX IF NOT EXISTS ix_scheduled_jobs_schedule_id ON scheduled_jobs (schedule_id);
CREATE INDEX IF NOT EXISTS ix_scheduled_jobs_enabled ON scheduled_jobs (enabled);
CREATE INDEX IF NOT EXISTS ix_scheduled_jobs_schedule_status ON scheduled_jobs (schedule_status);
CREATE INDEX IF NOT EXISTS ix_scheduled_jobs_owner_id ON scheduled_jobs (owner_id);
CREATE INDEX IF NOT EXISTS ix_scheduled_jobs_next_run_at ON scheduled_jobs (next_run_at);
CREATE INDEX IF NOT EXISTS ix_scheduled_jobs_due ON scheduled_jobs (enabled, schedule_status, next_run_at);

CREATE TABLE IF NOT EXISTS background_jobs (
    id SERIAL PRIMARY KEY,
    job_id VARCHAR(64) NOT NULL UNIQUE,
    job_type VARCHAR(50) NOT NULL DEFAULT 'dataops_pipeline',
    job_status VARCHAR(20) NOT NULL DEFAULT 'queued',
    priority INTEGER NOT NULL DEFAULT 100,
    dataset_name VARCHAR(255) NOT NULL,
    original_filename VARCHAR(255) NOT NULL,
    input_artifact_path TEXT NOT NULL,
    input_artifact_sha256 VARCHAR(64) NOT NULL,
    artifact_cleaned_at TIMESTAMPTZ,
    created_by VARCHAR(120) NOT NULL,
    created_role VARCHAR(50),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    scheduled_at TIMESTAMPTZ,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    duration_ms DOUBLE PRECISION,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    next_retry_at TIMESTAMPTZ,
    last_error_category VARCHAR(60),
    safe_error_summary TEXT,
    result_reference VARCHAR(64) REFERENCES dataops_runs(run_id) ON DELETE SET NULL,
    worker_id VARCHAR(120),
    lease_expires_at TIMESTAMPTZ,
    heartbeat_at TIMESTAMPTZ,
    idempotency_key VARCHAR(160) UNIQUE,
    schedule_id VARCHAR(64) REFERENCES scheduled_jobs(schedule_id) ON DELETE SET NULL,
    schedule_occurrence_key VARCHAR(120),
    cancelled_at TIMESTAMPTZ,
    cancelled_by VARCHAR(120),
    CONSTRAINT ck_background_jobs_status
        CHECK (job_status IN ('queued', 'scheduled', 'running', 'retry_wait', 'completed', 'failed', 'cancelled')),
    CONSTRAINT ck_background_jobs_priority
        CHECK (priority >= 1 AND priority <= 1000),
    CONSTRAINT ck_background_jobs_attempts
        CHECK (attempt_count >= 0),
    CONSTRAINT ck_background_jobs_max_attempts
        CHECK (max_attempts >= 1 AND max_attempts <= 20),
    CONSTRAINT uq_bg_jobs_schedule_occurrence
        UNIQUE (schedule_id, schedule_occurrence_key)
);

CREATE INDEX IF NOT EXISTS ix_background_jobs_job_id ON background_jobs (job_id);
CREATE INDEX IF NOT EXISTS ix_background_jobs_job_type ON background_jobs (job_type);
CREATE INDEX IF NOT EXISTS ix_background_jobs_job_status ON background_jobs (job_status);
CREATE INDEX IF NOT EXISTS ix_background_jobs_dataset_name ON background_jobs (dataset_name);
CREATE INDEX IF NOT EXISTS ix_background_jobs_created_by ON background_jobs (created_by);
CREATE INDEX IF NOT EXISTS ix_background_jobs_created_at ON background_jobs (created_at);
CREATE INDEX IF NOT EXISTS ix_background_jobs_scheduled_at ON background_jobs (scheduled_at);
CREATE INDEX IF NOT EXISTS ix_background_jobs_next_retry_at ON background_jobs (next_retry_at);
CREATE INDEX IF NOT EXISTS ix_background_jobs_result_reference ON background_jobs (result_reference);
CREATE INDEX IF NOT EXISTS ix_background_jobs_worker_id ON background_jobs (worker_id);
CREATE INDEX IF NOT EXISTS ix_background_jobs_lease_expires_at ON background_jobs (lease_expires_at);
CREATE INDEX IF NOT EXISTS ix_background_jobs_idempotency_key ON background_jobs (idempotency_key);
CREATE INDEX IF NOT EXISTS ix_background_jobs_schedule_id ON background_jobs (schedule_id);
CREATE INDEX IF NOT EXISTS ix_bg_jobs_claim_queue
    ON background_jobs (job_status, priority, scheduled_at, next_retry_at, created_at);
CREATE INDEX IF NOT EXISTS ix_bg_jobs_lease_expiry
    ON background_jobs (job_status, lease_expires_at);

CREATE TABLE IF NOT EXISTS background_job_events (
    id SERIAL PRIMARY KEY,
    event_id VARCHAR(64) NOT NULL UNIQUE,
    job_id VARCHAR(64) NOT NULL REFERENCES background_jobs(job_id) ON DELETE CASCADE,
    previous_status VARCHAR(20),
    new_status VARCHAR(20) NOT NULL,
    event_type VARCHAR(40) NOT NULL,
    attempt_number INTEGER NOT NULL DEFAULT 0,
    worker_id VARCHAR(120),
    actor_id VARCHAR(120),
    error_category VARCHAR(60),
    safe_details TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_bg_job_events_new_status
        CHECK (new_status IN ('queued', 'scheduled', 'running', 'retry_wait', 'completed', 'failed', 'cancelled'))
);

CREATE INDEX IF NOT EXISTS ix_bg_job_events_event_id ON background_job_events (event_id);
CREATE INDEX IF NOT EXISTS ix_bg_job_events_job_id ON background_job_events (job_id);
CREATE INDEX IF NOT EXISTS ix_bg_job_events_created_at ON background_job_events (created_at);
CREATE INDEX IF NOT EXISTS ix_bg_job_events_job_created ON background_job_events (job_id, created_at);

CREATE TABLE IF NOT EXISTS worker_heartbeats (
    worker_id VARCHAR(120) PRIMARY KEY,
    worker_type VARCHAR(30) NOT NULL DEFAULT 'job_worker',
    status VARCHAR(20) NOT NULL DEFAULT 'idle',
    active_job_id VARCHAR(64),
    last_heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_successful_at TIMESTAMPTZ,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    jobs_processed INTEGER NOT NULL DEFAULT 0,
    jobs_failed INTEGER NOT NULL DEFAULT 0,
    CONSTRAINT ck_worker_heartbeats_status
        CHECK (status IN ('starting', 'idle', 'busy', 'stopped', 'stale'))
);

CREATE INDEX IF NOT EXISTS ix_worker_heartbeats_last_heartbeat_at
    ON worker_heartbeats (last_heartbeat_at);

CREATE TABLE IF NOT EXISTS scheduler_leader_locks (
    lock_name VARCHAR(64) PRIMARY KEY,
    leader_id VARCHAR(120) NOT NULL,
    acquired_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    lease_expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_scheduler_leader_locks_lease_expires_at
    ON scheduler_leader_locks (lease_expires_at);

COMMIT;
