-- =============================================================================
-- Migration 015: DataPilot AI Phase 12 (Phase 6 Analytics, Canonical Charts,
--                Concurrency Epochs, Safe Snapshots, Tracking Uniqueness & Sync)
-- Offline static additive migration (do NOT execute automatically at import).
-- =============================================================================

-- -----------------------------------------------------------------------------
-- 1. SavedChartConfig Dual-Source Extension (uploaded_dataset + canonical_ecom)
-- -----------------------------------------------------------------------------
DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'saved_chart_configs'
          AND column_name = 'dataset_id'
          AND is_nullable = 'NO'
    ) THEN
        ALTER TABLE saved_chart_configs ALTER COLUMN dataset_id DROP NOT NULL;
    END IF;
END $$;

ALTER TABLE saved_chart_configs
    ADD COLUMN IF NOT EXISTS source_kind VARCHAR(32) NOT NULL DEFAULT 'uploaded_dataset',
    ADD COLUMN IF NOT EXISTS canonical_metric_id VARCHAR(64) NULL,
    ADD COLUMN IF NOT EXISTS default_currency VARCHAR(8) NULL,
    ADD COLUMN IF NOT EXISTS query_options JSONB NOT NULL DEFAULT '{}'::jsonb;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.table_constraints
        WHERE constraint_schema = current_schema()
          AND table_name = 'saved_chart_configs'
          AND constraint_name = 'ck_saved_charts_source_kind'
    ) THEN
        ALTER TABLE saved_chart_configs
            ADD CONSTRAINT ck_saved_charts_source_kind
            CHECK (source_kind IN ('uploaded_dataset', 'canonical_ecom'));
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM information_schema.table_constraints
        WHERE constraint_schema = current_schema()
          AND table_name = 'saved_chart_configs'
          AND constraint_name = 'ck_saved_charts_source_binding'
    ) THEN
        ALTER TABLE saved_chart_configs
            ADD CONSTRAINT ck_saved_charts_source_binding
            CHECK (
                (source_kind = 'uploaded_dataset' AND dataset_id IS NOT NULL AND canonical_metric_id IS NULL)
                OR (source_kind = 'canonical_ecom' AND canonical_metric_id IS NOT NULL AND dataset_id IS NULL)
            );
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM information_schema.table_constraints
        WHERE constraint_schema = current_schema()
          AND table_name = 'saved_chart_configs'
          AND constraint_name = 'ck_saved_charts_currency_len'
    ) THEN
        ALTER TABLE saved_chart_configs
            ADD CONSTRAINT ck_saved_charts_currency_len
            CHECK (default_currency IS NULL OR length(default_currency) = 3);
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM information_schema.table_constraints
        WHERE constraint_schema = current_schema()
          AND table_name = 'saved_chart_configs'
          AND constraint_name = 'ck_saved_charts_currency_iso'
    ) THEN
        ALTER TABLE saved_chart_configs
            ADD CONSTRAINT ck_saved_charts_currency_iso
            CHECK (default_currency IS NULL OR default_currency ~ '^[A-Z]{3}$');
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS ix_saved_chart_configs_source_kind
    ON saved_chart_configs (source_kind);

-- -----------------------------------------------------------------------------
-- 2. Migration Quarantine & Safe Normalized Shipment Tracking Uniqueness
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ecom_migration_quarantine (
    quarantine_id VARCHAR(64) PRIMARY KEY,
    source_migration VARCHAR(64) NOT NULL,
    source_table VARCHAR(64) NOT NULL,
    original_record_id VARCHAR(120) NOT NULL,
    reason_code VARCHAR(80) NOT NULL,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    quarantined_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_ecom_mig_quar_table_ts
    ON ecom_migration_quarantine (source_table, quarantined_at);

DO $$
DECLARE
    v_conflict_groups INTEGER := 0;
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_indexes
        WHERE schemaname = current_schema()
          AND tablename = 'shipments'
          AND indexname = 'ux_ecom_shipments_order_tracking_norm'
    ) THEN
        SELECT COUNT(*) INTO v_conflict_groups
        FROM (
            SELECT
                order_id,
                lower(trim(tracking_number)) AS norm_trk
            FROM shipments
            WHERE tracking_number IS NOT NULL
              AND length(trim(tracking_number)) > 0
            GROUP BY order_id, lower(trim(tracking_number))
            HAVING COUNT(
                DISTINCT (
                    COALESCE(shipment_status, ''),
                    COALESCE(carrier, ''),
                    COALESCE(warehouse_code, ''),
                    COALESCE(currency, ''),
                    COALESCE(shipping_cost::text, ''),
                    COALESCE(shipped_at::text, ''),
                    COALESCE(estimated_delivery_at::text, ''),
                    COALESCE(delivered_at::text, '')
                )
            ) > 1
        ) conflict_pairs;

        IF v_conflict_groups > 0 THEN
            RAISE EXCEPTION
                'Migration 015 aborted: % conflicting duplicate (order_id, normalized tracking_number) groups exist in shipments; resolve conflicts before adding ux_ecom_shipments_order_tracking_norm.',
                v_conflict_groups;
        END IF;

        WITH ranked_dups AS (
            SELECT
                s.*,
                ROW_NUMBER() OVER (
                    PARTITION BY s.order_id, lower(trim(s.tracking_number))
                    ORDER BY s.created_at ASC, s.shipment_id ASC
                ) AS rn
            FROM shipments s
            WHERE s.tracking_number IS NOT NULL
              AND length(trim(s.tracking_number)) > 0
        ),
        archived AS (
            INSERT INTO ecom_migration_quarantine (
                quarantine_id,
                source_migration,
                source_table,
                original_record_id,
                reason_code,
                payload
            )
            SELECT
                'mig015-' || md5(rd.shipment_id),
                '015_phase12_phase6_analytics_and_charts.sql',
                'shipments',
                rd.shipment_id,
                'identical_duplicate_tracking_normalized',
                to_jsonb(rd) - 'rn'
            FROM ranked_dups rd
            WHERE rd.rn > 1
            ON CONFLICT (quarantine_id) DO NOTHING
            RETURNING original_record_id
        )
        DELETE FROM shipments s
        USING archived a
        WHERE s.shipment_id = a.original_record_id;
    END IF;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS ux_ecom_shipments_order_tracking_norm
    ON shipments (order_id, lower(trim(tracking_number)))
    WHERE tracking_number IS NOT NULL AND length(trim(tracking_number)) > 0;

-- -----------------------------------------------------------------------------
-- 3. Authoritative Canonical Mutation Epochs (per-currency concurrency guard)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ecom_canonical_epochs (
    currency VARCHAR(8) PRIMARY KEY,
    mutation_epoch BIGINT NOT NULL DEFAULT 1,
    recalculated_epoch BIGINT NOT NULL DEFAULT 0,
    last_mutated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_recalculated_at TIMESTAMPTZ NULL,
    last_sync_run_id VARCHAR(64) NULL,
    CONSTRAINT ck_ecom_epochs_currency_len CHECK (length(currency) = 3),
    CONSTRAINT ck_ecom_epochs_currency_iso CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT ck_ecom_epochs_mut_pos CHECK (mutation_epoch >= 1),
    CONSTRAINT ck_ecom_epochs_recalc_nonneg CHECK (recalculated_epoch >= 0)
);

-- -----------------------------------------------------------------------------
-- 4. Non-Destructive Dataset Snapshots (Full-Refresh Activation & Rollback)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ecom_dataset_snapshots (
    snapshot_id VARCHAR(64) PRIMARY KEY,
    sync_run_id VARCHAR(64) NULL REFERENCES ecom_sync_runs(sync_run_id) ON DELETE SET NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'staging',
    is_active BOOLEAN NOT NULL DEFAULT FALSE,
    currency_scope VARCHAR(16) NULL,
    epoch_watermark JSONB NOT NULL DEFAULT '{}'::jsonb,
    active_entity_counts JSONB NOT NULL DEFAULT '{}'::jsonb,
    validation_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    backup_manifest JSONB NOT NULL DEFAULT '{}'::jsonb,
    confirmation_token_hash VARCHAR(64) NULL,
    created_by_user_id INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
    activated_by_user_id INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
    rolled_back_by_user_id INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    activated_at TIMESTAMPTZ NULL,
    rolled_back_at TIMESTAMPTZ NULL,
    CONSTRAINT ck_ecom_snapshots_status
        CHECK (status IN ('staging', 'validated', 'active', 'rolled_back', 'superseded', 'failed')),
    CONSTRAINT ck_ecom_snapshots_conf_len
        CHECK (confirmation_token_hash IS NULL OR length(confirmation_token_hash) = 64),
    CONSTRAINT ck_ecom_snapshots_conf_hex
        CHECK (confirmation_token_hash IS NULL OR confirmation_token_hash ~ '^[0-9a-f]{64}$')
);

CREATE UNIQUE INDEX IF NOT EXISTS ux_ecom_dataset_snapshots_single_active
    ON ecom_dataset_snapshots (is_active)
    WHERE is_active IS TRUE;

CREATE INDEX IF NOT EXISTS ix_ecom_dataset_snapshots_status_created
    ON ecom_dataset_snapshots (status, created_at);

-- -----------------------------------------------------------------------------
-- 5. Scheduled Folder-Watch Sync File Lifecycle Tracking
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS scheduled_sync_files (
    sync_file_id VARCHAR(64) PRIMARY KEY,
    schedule_id VARCHAR(64) NULL REFERENCES scheduled_jobs(schedule_id) ON DELETE SET NULL,
    source_path VARCHAR(512) NOT NULL,
    filename VARCHAR(255) NOT NULL,
    file_sha256 VARCHAR(64) NOT NULL,
    file_size_bytes BIGINT NOT NULL DEFAULT 0,
    status VARCHAR(32) NOT NULL DEFAULT 'DISCOVERED',
    sync_run_id VARCHAR(64) NULL REFERENCES ecom_sync_runs(sync_run_id) ON DELETE SET NULL,
    job_id VARCHAR(64) NULL,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NULL,
    archived_path VARCHAR(512) NULL,
    discovered_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    processed_at TIMESTAMPTZ NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_scheduled_sync_files_path_hash UNIQUE (source_path, file_sha256),
    CONSTRAINT ck_sched_sync_files_sha_len CHECK (length(file_sha256) = 64),
    CONSTRAINT ck_sched_sync_files_sha_hex CHECK (file_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT ck_sched_sync_files_size_nonneg CHECK (file_size_bytes >= 0),
    CONSTRAINT ck_sched_sync_files_status CHECK (
        status IN ('DISCOVERED', 'PROCESSING', 'COMMITTED', 'QUARANTINED', 'FAILED', 'ARCHIVED', 'RETRYABLE')
    ),
    CONSTRAINT ck_sched_sync_files_att_nonneg CHECK (attempt_count >= 0)
);

CREATE INDEX IF NOT EXISTS ix_scheduled_sync_files_status_disc
    ON scheduled_sync_files (status, discovered_at);

CREATE INDEX IF NOT EXISTS ix_scheduled_sync_files_schedule
    ON scheduled_sync_files (schedule_id, discovered_at);

-- -----------------------------------------------------------------------------
-- 6. Analytics & Operational SLA Composite Read Indexes
-- -----------------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS ix_ecom_orders_cur_date_status
    ON orders (currency, order_date, order_status);

CREATE INDEX IF NOT EXISTS ix_ecom_orders_cust_cur_date
    ON orders (customer_id, currency, order_date);

CREATE INDEX IF NOT EXISTS ix_ecom_returns_cur_status_res
    ON returns (currency, return_status, resolved_at);

CREATE INDEX IF NOT EXISTS ix_ecom_shipments_order_status
    ON shipments (order_id, shipment_status);
