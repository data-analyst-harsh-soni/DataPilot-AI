-- Phase 11 Additive PostgreSQL Migration:
-- Autonomous Data Ingestion, Configurable Cleaning, Quarantine, Daily Insights,
-- Database Overview Datasets, and Saved Interactive Chart Configs.
-- Prerequisite: Migrations 000..011 applied cleanly.
-- Safe and additive: idempotent DDL only; preserves migrations 010 and 011 untouched.
-- DO NOT EXECUTE WITHOUT EXPLICIT OPERATOR AUTHORIZATION.

BEGIN;

CREATE TABLE IF NOT EXISTS datasets (
    id SERIAL PRIMARY KEY,
    dataset_id VARCHAR(64) NOT NULL UNIQUE,
    name VARCHAR(255) NOT NULL,
    source_type VARCHAR(40) NOT NULL DEFAULT 'csv',
    source_name VARCHAR(255),
    detected_schema VARCHAR(100) NOT NULL DEFAULT 'generic',
    row_count INTEGER NOT NULL DEFAULT 0,
    column_count INTEGER NOT NULL DEFAULT 0,
    columns_meta JSONB NOT NULL DEFAULT '[]'::jsonb,
    latest_batch_id VARCHAR(64),
    latest_quality_score DOUBLE PRECISION,
    owner_id VARCHAR(120) NOT NULL DEFAULT 'system',
    allowed_roles JSONB NOT NULL DEFAULT '["viewer", "reviewer", "data_steward", "admin"]'::jsonb,
    is_archived BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_datasets_row_count_nonneg CHECK (row_count >= 0),
    CONSTRAINT ck_datasets_col_count_nonneg CHECK (column_count >= 0)
);

CREATE INDEX IF NOT EXISTS ix_datasets_name ON datasets (name);
CREATE INDEX IF NOT EXISTS ix_datasets_owner_id ON datasets (owner_id);
CREATE INDEX IF NOT EXISTS ix_datasets_updated_at ON datasets (updated_at);

CREATE TABLE IF NOT EXISTS ingestion_batches (
    id SERIAL PRIMARY KEY,
    batch_id VARCHAR(64) NOT NULL UNIQUE,
    dataset_id VARCHAR(64) NOT NULL REFERENCES datasets(dataset_id) ON DELETE CASCADE,
    source_type VARCHAR(40) NOT NULL DEFAULT 'csv',
    source_name VARCHAR(255),
    original_filename VARCHAR(255) NOT NULL,
    content_sha256 VARCHAR(64) NOT NULL,
    idempotency_key VARCHAR(160) UNIQUE,
    status VARCHAR(30) NOT NULL DEFAULT 'queued',
    raw_artifact_path TEXT,
    cleaned_artifact_path TEXT,
    quarantine_artifact_path TEXT,
    raw_sha256 VARCHAR(64),
    cleaned_sha256 VARCHAR(64),
    quarantine_sha256 VARCHAR(64),
    total_rows INTEGER NOT NULL DEFAULT 0,
    clean_rows INTEGER NOT NULL DEFAULT 0,
    quarantined_rows INTEGER NOT NULL DEFAULT 0,
    duplicate_rows INTEGER NOT NULL DEFAULT 0,
    missing_cell_count INTEGER NOT NULL DEFAULT 0,
    quality_score DOUBLE PRECISION,
    schema_name VARCHAR(100),
    schema_meta JSONB NOT NULL DEFAULT '{}'::jsonb,
    quality_breakdown JSONB NOT NULL DEFAULT '{}'::jsonb,
    cleaning_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    summary_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    dataops_run_id VARCHAR(64) REFERENCES dataops_runs(run_id) ON DELETE SET NULL,
    error_summary TEXT,
    created_by VARCHAR(120) NOT NULL DEFAULT 'system',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    CONSTRAINT ck_ingestion_batches_status CHECK (
        status IN ('queued', 'running', 'completed', 'failed', 'awaiting_approval', 'duplicate_skipped')
    ),
    CONSTRAINT ck_ingestion_batches_sha_len CHECK (length(content_sha256) = 64),
    CONSTRAINT ck_ingestion_batches_sha_hex CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT ck_ingestion_batches_total_rows CHECK (total_rows >= 0),
    CONSTRAINT ck_ingestion_batches_clean_rows CHECK (clean_rows >= 0),
    CONSTRAINT ck_ingestion_batches_quarantine_rows CHECK (quarantined_rows >= 0),
    CONSTRAINT ck_ingestion_batches_dup_rows CHECK (duplicate_rows >= 0),
    CONSTRAINT ck_ingestion_batches_missing_cells CHECK (missing_cell_count >= 0)
);

CREATE INDEX IF NOT EXISTS ix_ingestion_batches_dataset_id ON ingestion_batches (dataset_id);
CREATE INDEX IF NOT EXISTS ix_ingestion_batches_status ON ingestion_batches (status);
CREATE INDEX IF NOT EXISTS ix_ingestion_batches_ds_sha256 ON ingestion_batches (dataset_id, content_sha256);
CREATE INDEX IF NOT EXISTS ix_ingestion_batches_created_at ON ingestion_batches (created_at);

CREATE TABLE IF NOT EXISTS dataset_records (
    id SERIAL PRIMARY KEY,
    dataset_id VARCHAR(64) NOT NULL REFERENCES datasets(dataset_id) ON DELETE CASCADE,
    batch_id VARCHAR(64) NOT NULL REFERENCES ingestion_batches(batch_id) ON DELETE CASCADE,
    row_index INTEGER NOT NULL,
    record_date TIMESTAMPTZ,
    row_data JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_dataset_records_row_index_nonneg CHECK (row_index >= 0)
);

CREATE INDEX IF NOT EXISTS ix_dataset_records_ds_date ON dataset_records (dataset_id, record_date);
CREATE INDEX IF NOT EXISTS ix_dataset_records_batch_row ON dataset_records (batch_id, row_index);

CREATE TABLE IF NOT EXISTS quarantined_records (
    id SERIAL PRIMARY KEY,
    dataset_id VARCHAR(64) NOT NULL REFERENCES datasets(dataset_id) ON DELETE CASCADE,
    batch_id VARCHAR(64) NOT NULL REFERENCES ingestion_batches(batch_id) ON DELETE CASCADE,
    row_index INTEGER NOT NULL,
    raw_data JSONB NOT NULL,
    quarantine_reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
    severity VARCHAR(20) NOT NULL DEFAULT 'high',
    resolved BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_quarantined_records_row_index_nonneg CHECK (row_index >= 0),
    CONSTRAINT ck_quarantined_records_severity CHECK (severity IN ('critical', 'high', 'medium', 'low'))
);

CREATE INDEX IF NOT EXISTS ix_quarantined_records_dataset_id ON quarantined_records (dataset_id);
CREATE INDEX IF NOT EXISTS ix_quarantined_records_batch_id ON quarantined_records (batch_id);

CREATE TABLE IF NOT EXISTS cleaning_rules (
    id SERIAL PRIMARY KEY,
    rule_id VARCHAR(64) NOT NULL UNIQUE,
    dataset_id VARCHAR(64) REFERENCES datasets(dataset_id) ON DELETE CASCADE,
    name VARCHAR(120) NOT NULL,
    rule_type VARCHAR(40) NOT NULL,
    target_column VARCHAR(120),
    config JSONB NOT NULL DEFAULT '{}'::jsonb,
    mode VARCHAR(30) NOT NULL DEFAULT 'deterministic',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    approved BOOLEAN NOT NULL DEFAULT TRUE,
    approved_by VARCHAR(120),
    approved_at TIMESTAMPTZ,
    created_by VARCHAR(120) NOT NULL DEFAULT 'system',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_cleaning_rules_type CHECK (
        rule_type IN (
            'missing_value',
            'duplicate',
            'type_cast',
            'date_normalize',
            'numeric_normalize',
            'whitespace_text',
            'invalid_category',
            'outlier',
            'schema_mismatch',
            'format_check',
            'referential_integrity'
        )
    ),
    CONSTRAINT ck_cleaning_rules_mode CHECK (mode IN ('deterministic', 'approval_required'))
);

CREATE INDEX IF NOT EXISTS ix_cleaning_rules_dataset_id ON cleaning_rules (dataset_id);
CREATE INDEX IF NOT EXISTS ix_cleaning_rules_enabled_mode ON cleaning_rules (enabled, mode);

CREATE TABLE IF NOT EXISTS cleaning_logs (
    id SERIAL PRIMARY KEY,
    log_id VARCHAR(64) NOT NULL UNIQUE,
    batch_id VARCHAR(64) NOT NULL REFERENCES ingestion_batches(batch_id) ON DELETE CASCADE,
    dataset_id VARCHAR(64) NOT NULL REFERENCES datasets(dataset_id) ON DELETE CASCADE,
    rule_id VARCHAR(64) REFERENCES cleaning_rules(rule_id) ON DELETE SET NULL,
    rule_name VARCHAR(120) NOT NULL,
    rule_type VARCHAR(40) NOT NULL,
    action_status VARCHAR(30) NOT NULL,
    target_column VARCHAR(120),
    before_count INTEGER NOT NULL DEFAULT 0,
    after_count INTEGER NOT NULL DEFAULT 0,
    records_changed INTEGER NOT NULL DEFAULT 0,
    records_retained INTEGER NOT NULL DEFAULT 0,
    records_quarantined INTEGER NOT NULL DEFAULT 0,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_by VARCHAR(120) NOT NULL DEFAULT 'system',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_cleaning_logs_action_status CHECK (
        action_status IN ('previewed', 'applied', 'skipped', 'awaiting_approval', 'rejected')
    ),
    CONSTRAINT ck_cleaning_logs_before_count CHECK (before_count >= 0),
    CONSTRAINT ck_cleaning_logs_after_count CHECK (after_count >= 0),
    CONSTRAINT ck_cleaning_logs_changed CHECK (records_changed >= 0),
    CONSTRAINT ck_cleaning_logs_retained CHECK (records_retained >= 0),
    CONSTRAINT ck_cleaning_logs_quarantined CHECK (records_quarantined >= 0)
);

CREATE INDEX IF NOT EXISTS ix_cleaning_logs_batch_id ON cleaning_logs (batch_id);
CREATE INDEX IF NOT EXISTS ix_cleaning_logs_dataset_id ON cleaning_logs (dataset_id);

CREATE TABLE IF NOT EXISTS daily_insights (
    id SERIAL PRIMARY KEY,
    insight_id VARCHAR(64) NOT NULL UNIQUE,
    batch_id VARCHAR(64) NOT NULL REFERENCES ingestion_batches(batch_id) ON DELETE CASCADE,
    dataset_id VARCHAR(64) NOT NULL REFERENCES datasets(dataset_id) ON DELETE CASCADE,
    report_date TIMESTAMPTZ NOT NULL,
    title VARCHAR(255) NOT NULL,
    explanation TEXT NOT NULL,
    supporting_metric VARCHAR(120) NOT NULL,
    metric_value DOUBLE PRECISION,
    comparison_period VARCHAR(120),
    severity VARCHAR(20) NOT NULL DEFAULT 'info',
    insight_type VARCHAR(50) NOT NULL DEFAULT 'summary',
    relevant_columns JSONB NOT NULL DEFAULT '[]'::jsonb,
    suggested_action TEXT NOT NULL,
    kpi_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_daily_insights_severity CHECK (
        severity IN ('critical', 'high', 'medium', 'low', 'info')
    )
);

CREATE INDEX IF NOT EXISTS ix_daily_insights_ds_report_date ON daily_insights (dataset_id, report_date);
CREATE INDEX IF NOT EXISTS ix_daily_insights_batch_id ON daily_insights (batch_id);

CREATE TABLE IF NOT EXISTS saved_chart_configs (
    id SERIAL PRIMARY KEY,
    chart_id VARCHAR(64) NOT NULL UNIQUE,
    dataset_id VARCHAR(64) NOT NULL REFERENCES datasets(dataset_id) ON DELETE CASCADE,
    title VARCHAR(160) NOT NULL,
    description TEXT,
    chart_type VARCHAR(30) NOT NULL,
    x_field VARCHAR(120) NOT NULL,
    y_field VARCHAR(120),
    aggregation VARCHAR(20) NOT NULL DEFAULT 'COUNT',
    group_by_field VARCHAR(120),
    filters JSONB NOT NULL DEFAULT '[]'::jsonb,
    date_field VARCHAR(120),
    date_from TIMESTAMPTZ,
    date_to TIMESTAMPTZ,
    limit_rows INTEGER NOT NULL DEFAULT 50,
    is_pinned_to_dashboard BOOLEAN NOT NULL DEFAULT TRUE,
    display_order INTEGER NOT NULL DEFAULT 0,
    owner_id VARCHAR(120) NOT NULL,
    allowed_roles JSONB NOT NULL DEFAULT '["viewer", "reviewer", "data_steward", "admin"]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_saved_charts_chart_type CHECK (
        chart_type IN ('bar', 'line', 'area', 'pie', 'donut', 'scatter', 'histogram', 'kpi', 'table')
    ),
    CONSTRAINT ck_saved_charts_aggregation CHECK (
        aggregation IN ('SUM', 'COUNT', 'AVG', 'MIN', 'MAX')
    ),
    CONSTRAINT ck_saved_charts_limit_rows CHECK (limit_rows >= 1 AND limit_rows <= 2000)
);

CREATE INDEX IF NOT EXISTS ix_saved_chart_configs_dataset_id ON saved_chart_configs (dataset_id);
CREATE INDEX IF NOT EXISTS ix_saved_chart_configs_owner_id ON saved_chart_configs (owner_id);
CREATE INDEX IF NOT EXISTS ix_saved_chart_configs_pinned ON saved_chart_configs (is_pinned_to_dashboard);

COMMIT;
