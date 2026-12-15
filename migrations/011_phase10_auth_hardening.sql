-- Phase 10 / Phase 2 Additive PostgreSQL Migration:
-- Stateful JWT revocation, token versioning, password-change tracking, and per-account login throttling.
-- Prerequisite: Baseline tables and 001..010 migrations applied.
-- Preserves 010_phase10_users_auth.sql byte-for-byte.
-- Rollback instructions: see docs/BACKUP_RESTORE.md / docs/OPERATIONS_RUNBOOK.md.

BEGIN;

-- 1. Extend users table for atomic token invalidation and password-change auditability
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS token_version INTEGER NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS password_changed_at TIMESTAMPTZ;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM information_schema.table_constraints
        WHERE constraint_schema = 'public'
          AND table_name = 'users'
          AND constraint_name = 'ck_users_token_version_positive'
    ) THEN
        ALTER TABLE users
            ADD CONSTRAINT ck_users_token_version_positive CHECK (token_version >= 1);
    END IF;
END $$;

-- 2. Revoked JWT identifier table (SHA-256 hex hashes only; never raw JWTs or raw JTIs)
CREATE TABLE IF NOT EXISTS revoked_tokens (
    id SERIAL PRIMARY KEY,
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    reason VARCHAR(32) NOT NULL DEFAULT 'logout',
    token_expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_revoked_tokens_hash_len
        CHECK (length(token_hash) = 64),
    CONSTRAINT ck_revoked_tokens_hash_hex
        CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT ck_revoked_tokens_reason
        CHECK (reason IN ('logout', 'admin_revoke', 'deactivated', 'role_changed', 'password_changed'))
);

CREATE INDEX IF NOT EXISTS ix_revoked_tokens_expires_at ON revoked_tokens (token_expires_at);
CREATE INDEX IF NOT EXISTS ix_revoked_tokens_user_id ON revoked_tokens (user_id);

-- 3. Authoritative fixed-window per-account login throttling table (HMAC-SHA256 hashes only)
CREATE TABLE IF NOT EXISTS login_throttle_states (
    account_hash VARCHAR(64) PRIMARY KEY,
    failure_count INTEGER NOT NULL DEFAULT 0,
    window_started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    locked_until TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_login_throttle_hash_len
        CHECK (length(account_hash) = 64),
    CONSTRAINT ck_login_throttle_hash_hex
        CHECK (account_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT ck_login_throttle_failure_count_nonneg
        CHECK (failure_count >= 0)
);

CREATE INDEX IF NOT EXISTS ix_login_throttle_states_locked_until
    ON login_throttle_states (locked_until);

COMMIT;
