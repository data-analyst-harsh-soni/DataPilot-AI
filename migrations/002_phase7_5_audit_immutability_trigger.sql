-- Phase 7.5 Additive PostgreSQL Migration: Immutable Audit Log Trigger
-- Prerequisite: Run 001_phase7_4_approval_tables.sql first.
-- Rollback (if ever required by DBA):
--   DROP TRIGGER IF EXISTS trg_approval_audit_logs_immutable ON approval_audit_logs;
--   DROP FUNCTION IF EXISTS prevent_approval_audit_mutation();
-- Note: Database superusers or table owners can still disable triggers or alter
-- session_replication_role; restrict production app DB roles accordingly.

BEGIN;

CREATE OR REPLACE FUNCTION prevent_approval_audit_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION
        'approval_audit_logs is append-only; % operations are prohibited (audit_id=%)',
        TG_OP,
        OLD.audit_id;
END;
$$;

DROP TRIGGER IF EXISTS trg_approval_audit_logs_immutable ON approval_audit_logs;

CREATE TRIGGER trg_approval_audit_logs_immutable
BEFORE UPDATE OR DELETE ON approval_audit_logs
FOR EACH ROW
EXECUTE FUNCTION prevent_approval_audit_mutation();

COMMIT;
