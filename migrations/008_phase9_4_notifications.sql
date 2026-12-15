-- Phase 9.4 Additive PostgreSQL Migration: Intelligent Notifications, Alert Rules, Durable Delivery Outbox & Immutable Audit
-- Prerequisite: Baseline tables and 001..007 migrations applied.
-- Safe and additive: creates new notification tables, constraints, indexes, and append-only audit trigger.

BEGIN;

CREATE TABLE IF NOT EXISTS alert_rules (
    id SERIAL PRIMARY KEY,
    rule_id VARCHAR(64) NOT NULL UNIQUE,
    rule_name VARCHAR(120) NOT NULL UNIQUE,
    event_type VARCHAR(60) NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    severity VARCHAR(20) NOT NULL DEFAULT 'high',
    threshold_configuration JSONB NOT NULL DEFAULT '{}'::jsonb,
    channel_configuration JSONB NOT NULL DEFAULT '{}'::jsonb,
    cooldown_seconds INTEGER NOT NULL DEFAULT 300,
    created_by VARCHAR(120) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_alert_rules_severity
        CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    CONSTRAINT ck_alert_rules_cooldown
        CHECK (cooldown_seconds >= 0)
);

CREATE INDEX IF NOT EXISTS ix_alert_rules_rule_id ON alert_rules (rule_id);
CREATE INDEX IF NOT EXISTS ix_alert_rules_event_type ON alert_rules (event_type);
CREATE INDEX IF NOT EXISTS ix_alert_rules_enabled ON alert_rules (enabled);
CREATE INDEX IF NOT EXISTS ix_alert_rules_event_enabled ON alert_rules (event_type, enabled);

CREATE TABLE IF NOT EXISTS notifications (
    id SERIAL PRIMARY KEY,
    notification_id VARCHAR(64) NOT NULL UNIQUE,
    rule_id VARCHAR(64) REFERENCES alert_rules(rule_id) ON DELETE SET NULL,
    event_type VARCHAR(60) NOT NULL,
    title VARCHAR(255) NOT NULL,
    message TEXT NOT NULL,
    severity VARCHAR(20) NOT NULL DEFAULT 'high',
    source_type VARCHAR(60) NOT NULL,
    source_id VARCHAR(120) NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'unread',
    dedup_key VARCHAR(200) UNIQUE,
    occurrence_count INTEGER NOT NULL DEFAULT 1,
    owner_id VARCHAR(120),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    read_at TIMESTAMPTZ,
    read_by VARCHAR(120),
    acknowledged_at TIMESTAMPTZ,
    acknowledged_by VARCHAR(120),
    resolved_at TIMESTAMPTZ,
    resolved_by VARCHAR(120),
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    CONSTRAINT ck_notifications_severity
        CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    CONSTRAINT ck_notifications_status
        CHECK (status IN ('unread', 'read', 'acknowledged', 'resolved')),
    CONSTRAINT ck_notifications_occ_count
        CHECK (occurrence_count >= 1)
);

CREATE INDEX IF NOT EXISTS ix_notifications_notification_id ON notifications (notification_id);
CREATE INDEX IF NOT EXISTS ix_notifications_rule_id ON notifications (rule_id);
CREATE INDEX IF NOT EXISTS ix_notifications_event_type ON notifications (event_type);
CREATE INDEX IF NOT EXISTS ix_notifications_severity ON notifications (severity);
CREATE INDEX IF NOT EXISTS ix_notifications_status ON notifications (status);
CREATE INDEX IF NOT EXISTS ix_notifications_dedup_key ON notifications (dedup_key);
CREATE INDEX IF NOT EXISTS ix_notifications_owner_id ON notifications (owner_id);
CREATE INDEX IF NOT EXISTS ix_notifications_created_at ON notifications (created_at);
CREATE INDEX IF NOT EXISTS ix_notifications_status_sev_created
    ON notifications (status, severity, created_at);
CREATE INDEX IF NOT EXISTS ix_notifications_source ON notifications (source_type, source_id);

CREATE TABLE IF NOT EXISTS notification_deliveries (
    id SERIAL PRIMARY KEY,
    delivery_id VARCHAR(64) NOT NULL UNIQUE,
    notification_id VARCHAR(64) NOT NULL REFERENCES notifications(notification_id) ON DELETE CASCADE,
    channel VARCHAR(30) NOT NULL,
    recipient_reference VARCHAR(255) NOT NULL,
    delivery_status VARCHAR(30) NOT NULL DEFAULT 'pending',
    idempotency_key VARCHAR(200) NOT NULL UNIQUE,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    next_retry_at TIMESTAMPTZ,
    sent_at TIMESTAMPTZ,
    worker_id VARCHAR(120),
    lease_expires_at TIMESTAMPTZ,
    last_error_category VARCHAR(60),
    safe_error_summary TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_notification_deliveries_channel
        CHECK (channel IN ('in_app', 'webhook', 'email', 'slack')),
    CONSTRAINT ck_notification_deliveries_status
        CHECK (delivery_status IN ('pending', 'processing', 'delivered', 'retry_wait', 'failed', 'skipped_unconfigured')),
    CONSTRAINT ck_notification_deliveries_attempts
        CHECK (attempt_count >= 0),
    CONSTRAINT ck_notification_deliveries_max_attempts
        CHECK (max_attempts >= 1 AND max_attempts <= 20)
);

CREATE INDEX IF NOT EXISTS ix_notification_deliveries_delivery_id ON notification_deliveries (delivery_id);
CREATE INDEX IF NOT EXISTS ix_notification_deliveries_notification_id ON notification_deliveries (notification_id);
CREATE INDEX IF NOT EXISTS ix_notification_deliveries_channel ON notification_deliveries (channel);
CREATE INDEX IF NOT EXISTS ix_notification_deliveries_status ON notification_deliveries (delivery_status);
CREATE INDEX IF NOT EXISTS ix_notification_deliveries_idempotency_key ON notification_deliveries (idempotency_key);
CREATE INDEX IF NOT EXISTS ix_notification_deliveries_next_retry_at ON notification_deliveries (next_retry_at);
CREATE INDEX IF NOT EXISTS ix_notification_deliveries_worker_id ON notification_deliveries (worker_id);
CREATE INDEX IF NOT EXISTS ix_notification_deliveries_lease_expires_at ON notification_deliveries (lease_expires_at);
CREATE INDEX IF NOT EXISTS ix_notif_deliv_claim_queue
    ON notification_deliveries (delivery_status, next_retry_at, created_at);
CREATE INDEX IF NOT EXISTS ix_notif_deliv_lease
    ON notification_deliveries (delivery_status, lease_expires_at);

CREATE TABLE IF NOT EXISTS notification_audit_logs (
    id SERIAL PRIMARY KEY,
    audit_id VARCHAR(64) NOT NULL UNIQUE,
    notification_id VARCHAR(64) REFERENCES notifications(notification_id) ON DELETE SET NULL,
    rule_id VARCHAR(64) REFERENCES alert_rules(rule_id) ON DELETE SET NULL,
    delivery_id VARCHAR(64),
    action VARCHAR(60) NOT NULL,
    actor_id VARCHAR(120) NOT NULL,
    actor_role VARCHAR(50),
    previous_status VARCHAR(30),
    new_status VARCHAR(30),
    safe_details TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_notif_audit_audit_id ON notification_audit_logs (audit_id);
CREATE INDEX IF NOT EXISTS ix_notif_audit_notification_id ON notification_audit_logs (notification_id);
CREATE INDEX IF NOT EXISTS ix_notif_audit_rule_id ON notification_audit_logs (rule_id);
CREATE INDEX IF NOT EXISTS ix_notif_audit_delivery_id ON notification_audit_logs (delivery_id);
CREATE INDEX IF NOT EXISTS ix_notif_audit_created_at ON notification_audit_logs (created_at);
CREATE INDEX IF NOT EXISTS ix_notif_audit_notif_created
    ON notification_audit_logs (notification_id, created_at);

CREATE OR REPLACE FUNCTION prevent_notification_audit_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'notification_audit_logs is append-only; % operations are prohibited (audit_id=%)',
        TG_OP,
        OLD.audit_id;
END;
$$;

DROP TRIGGER IF EXISTS trg_notification_audit_logs_immutable ON notification_audit_logs;

CREATE TRIGGER trg_notification_audit_logs_immutable
BEFORE UPDATE OR DELETE ON notification_audit_logs
FOR EACH ROW
EXECUTE FUNCTION prevent_notification_audit_mutation();

COMMIT;
