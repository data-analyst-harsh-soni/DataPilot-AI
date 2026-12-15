-- Phase 10 Additive PostgreSQL Migration: Database-Backed User Authentication
-- Prerequisite: Baseline tables and 001..009 migrations applied.
-- Safe and additive: creates users table, validation constraints, indexes, and single-bootstrap-admin partial unique index.
-- Rollback instructions: see docs/BACKUP_RESTORE.md / docs/OPERATIONS_RUNBOOK.md (DROP TABLE IF EXISTS users;).

BEGIN;

CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(64) NOT NULL UNIQUE,
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role VARCHAR(32) NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    is_bootstrap_admin BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_login_at TIMESTAMPTZ,
    CONSTRAINT ck_users_role
        CHECK (role IN ('admin', 'data_steward', 'reviewer', 'viewer')),
    CONSTRAINT ck_users_username_norm
        CHECK (username = lower(username) AND length(trim(username)) >= 3),
    CONSTRAINT ck_users_email_norm
        CHECK (email = lower(email) AND email LIKE '%_@%_._%')
);

CREATE INDEX IF NOT EXISTS ix_users_username ON users (username);
CREATE INDEX IF NOT EXISTS ix_users_email ON users (email);
CREATE INDEX IF NOT EXISTS ix_users_role ON users (role);
CREATE INDEX IF NOT EXISTS ix_users_is_active ON users (is_active);
CREATE INDEX IF NOT EXISTS ix_users_role_active ON users (role, is_active);

CREATE UNIQUE INDEX IF NOT EXISTS uq_users_single_bootstrap_admin
    ON users (is_bootstrap_admin)
    WHERE is_bootstrap_admin IS TRUE;

COMMIT;
