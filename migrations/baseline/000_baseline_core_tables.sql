-- DataPilot AI Phase 9.9.1: Idempotent PostgreSQL Baseline Core Tables Bootstrap
-- Prerequisite BEFORE applying migrations/001_phase7_4_approval_tables.sql through 009_*.sql
-- on a fresh/empty PostgreSQL database without using SQLAlchemy Base.metadata.create_all().
-- Safe & additive: preserves any existing quality_runs and dataops_runs tables and rows untouched.

BEGIN;

CREATE TABLE IF NOT EXISTS quality_runs (
    id SERIAL PRIMARY KEY,
    dataset VARCHAR(255) NOT NULL,
    total_records INTEGER NOT NULL,
    valid_records INTEGER NOT NULL,
    invalid_records INTEGER NOT NULL,
    quality_score DOUBLE PRECISION NOT NULL,
    issues JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_quality_runs_id
    ON quality_runs (id);

CREATE TABLE IF NOT EXISTS dataops_runs (
    id SERIAL PRIMARY KEY,
    run_id VARCHAR(64) NOT NULL,
    dataset VARCHAR(255) NOT NULL,
    status VARCHAR(30) NOT NULL,
    stages JSONB NOT NULL,
    result JSONB,
    error TEXT,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    duration_ms DOUBLE PRECISION
);

CREATE UNIQUE INDEX IF NOT EXISTS ix_dataops_runs_run_id
    ON dataops_runs (run_id);

CREATE INDEX IF NOT EXISTS ix_dataops_runs_id
    ON dataops_runs (id);

COMMIT;
