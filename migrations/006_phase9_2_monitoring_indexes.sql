-- Phase 9.2 Additive PostgreSQL Migration: Pipeline Monitoring & Observability Indexes
-- Prerequisite: Baseline tables and 001..005 migrations applied.
-- Safe and additive: creates query-support indexes on dataops_runs without altering columns or data.

BEGIN;

CREATE INDEX IF NOT EXISTS ix_dataops_runs_status_started_at
    ON dataops_runs (status, started_at DESC);

CREATE INDEX IF NOT EXISTS ix_dataops_runs_dataset_started_at
    ON dataops_runs (dataset, started_at DESC);

CREATE INDEX IF NOT EXISTS ix_dataops_runs_started_at
    ON dataops_runs (started_at DESC);

COMMIT;
