-- Phase 12 Additive PostgreSQL Migration:
-- Amazon-Style Canonical E-Commerce Relational Schema, Multi-File / ZIP Sync Orchestration,
-- Row-Level Quarantine, Quality Results, Configurable Mapping Profiles,
-- Currency-Safe Daily / Weekly / Monthly Summaries, and Report History.
--
-- Boundary with Migration 012:
--   Migration 012 (datasets, ingestion_batches, dataset_records, quarantined_records,
--   cleaning_rules, cleaning_logs, daily_insights, saved_chart_configs) remains untouched for
--   generic JSONB BI uploads. This migration introduces the strongly typed relational
--   e-commerce canonical layer and links optionally via ingestion_file_history.legacy_batch_id.
--
-- Canonical Currency-Safe Revenue & Profit Formulas (computed per (period, currency)):
--   * gross_revenue             = SUM(subtotal_amount) for qualifying non-cancelled orders
--                                 (pre-discount merchandise total; line_gross = unit_price * quantity)
--   * total_discounts           = SUM(discount_amount) for qualifying orders
--   * net_revenue               = gross_revenue - total_discounts  (post-discount, pre-refund sales)
--   * tax_amount / shipping     = tracked explicitly so pass-through charges never inflate sales
--   * refund_amount             = SUM(returns.refund_amount) in matching currency
--   * net_revenue_after_refunds = net_revenue - refund_amount
--   * gross_profit              = net_revenue - total_cost
--   * net_profit                = net_revenue_after_refunds - total_cost
--
-- Late-Arriving Transactions & Idempotent Upsert Rules:
--   * Every canonical entity row stores row_hash (SHA-256) + extra_attributes (JSONB) + lineage.
--   * Never infer payments.transaction_reference from payments.payment_method.
--   * Summary tables key uniquely by (period, currency) with recalculation_version, is_stale,
--     source_max_updated_at, and last_recalculated_at to support late-arriving orders/returns.
--
-- Prerequisite: Migrations 000..012 applied cleanly.
-- Safe and additive: idempotent DDL only; preserves migrations 010, 011, and 012 untouched.
-- DO NOT EXECUTE WITHOUT EXPLICIT OPERATOR AUTHORIZATION.

BEGIN;

-- 1. Schema Mapping Profiles (references users)
CREATE TABLE IF NOT EXISTS schema_mapping_profiles (
    id SERIAL PRIMARY KEY,
    profile_id VARCHAR(64) NOT NULL UNIQUE,
    profile_name VARCHAR(120) NOT NULL UNIQUE,
    entity_type VARCHAR(40) NOT NULL,
    header_signature_hash VARCHAR(64),
    column_mappings JSONB NOT NULL DEFAULT '{}'::jsonb,
    transform_rules JSONB NOT NULL DEFAULT '{}'::jsonb,
    hydrate_parent_entities BOOLEAN NOT NULL DEFAULT FALSE,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_schema_mapping_profiles_entity CHECK (
        entity_type IN (
            'categories', 'customers', 'products', 'orders', 'order_items',
            'payments', 'shipments', 'returns', 'inventory', 'product_reviews'
        )
    ),
    CONSTRAINT ck_schema_mapping_profiles_sig_len CHECK (
        header_signature_hash IS NULL OR length(header_signature_hash) = 64
    ),
    CONSTRAINT ck_schema_mapping_profiles_sig_hex CHECK (
        header_signature_hash IS NULL OR header_signature_hash ~ '^[0-9a-f]{64}$'
    )
);

CREATE INDEX IF NOT EXISTS ix_schema_mapping_profiles_entity ON schema_mapping_profiles (entity_type);
CREATE INDEX IF NOT EXISTS ix_schema_mapping_profiles_sig ON schema_mapping_profiles (header_signature_hash);

-- 2. E-Commerce Sync Runs (multi-file / ZIP / scheduled orchestration; nullable triggered_by_user_id)
CREATE TABLE IF NOT EXISTS ecom_sync_runs (
    id SERIAL PRIMARY KEY,
    sync_run_id VARCHAR(64) NOT NULL UNIQUE,
    source_type VARCHAR(30) NOT NULL DEFAULT 'single_csv',
    ingest_mode VARCHAR(30) NOT NULL DEFAULT 'upsert',
    status VARCHAR(30) NOT NULL DEFAULT 'queued',
    triggered_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    triggered_by_actor VARCHAR(120) NOT NULL DEFAULT 'scheduler',
    background_job_id VARCHAR(64) REFERENCES background_jobs(job_id) ON DELETE SET NULL,
    upload_filename VARCHAR(255),
    bundle_sha256 VARCHAR(64),
    hydrate_parent_entities BOOLEAN NOT NULL DEFAULT FALSE,
    total_files INTEGER NOT NULL DEFAULT 0,
    processed_files INTEGER NOT NULL DEFAULT 0,
    total_rows INTEGER NOT NULL DEFAULT 0,
    inserted_rows INTEGER NOT NULL DEFAULT 0,
    updated_rows INTEGER NOT NULL DEFAULT 0,
    unchanged_rows INTEGER NOT NULL DEFAULT 0,
    quarantined_rows INTEGER NOT NULL DEFAULT 0,
    error_summary TEXT,
    summary_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_ecom_sync_runs_source_type CHECK (
        source_type IN ('single_csv', 'multi_csv', 'zip_bundle', 'scheduled')
    ),
    CONSTRAINT ck_ecom_sync_runs_ingest_mode CHECK (
        ingest_mode IN ('append', 'upsert', 'validation_only', 'full_refresh')
    ),
    CONSTRAINT ck_ecom_sync_runs_status CHECK (
        status IN (
            'queued', 'mapping_required', 'validating', 'running',
            'completed', 'completed_with_errors', 'failed'
        )
    ),
    CONSTRAINT ck_ecom_sync_runs_sha_len CHECK (
        bundle_sha256 IS NULL OR length(bundle_sha256) = 64
    ),
    CONSTRAINT ck_ecom_sync_runs_sha_hex CHECK (
        bundle_sha256 IS NULL OR bundle_sha256 ~ '^[0-9a-f]{64}$'
    ),
    CONSTRAINT ck_ecom_sync_runs_total_files CHECK (total_files >= 0),
    CONSTRAINT ck_ecom_sync_runs_processed_files CHECK (processed_files >= 0),
    CONSTRAINT ck_ecom_sync_runs_total_rows CHECK (total_rows >= 0),
    CONSTRAINT ck_ecom_sync_runs_inserted_rows CHECK (inserted_rows >= 0),
    CONSTRAINT ck_ecom_sync_runs_updated_rows CHECK (updated_rows >= 0),
    CONSTRAINT ck_ecom_sync_runs_unchanged_rows CHECK (unchanged_rows >= 0),
    CONSTRAINT ck_ecom_sync_runs_quarantined_rows CHECK (quarantined_rows >= 0)
);

CREATE INDEX IF NOT EXISTS ix_ecom_sync_runs_status ON ecom_sync_runs (status);
CREATE INDEX IF NOT EXISTS ix_ecom_sync_runs_created_at ON ecom_sync_runs (created_at);
CREATE INDEX IF NOT EXISTS ix_ecom_sync_runs_user_id ON ecom_sync_runs (triggered_by_user_id);
CREATE INDEX IF NOT EXISTS ix_ecom_sync_runs_bundle_sha ON ecom_sync_runs (bundle_sha256);

-- 3. Ingestion File History (per-CSV file audit, mapping, unknown columns, and upsert deltas)
CREATE TABLE IF NOT EXISTS ingestion_file_history (
    id SERIAL PRIMARY KEY,
    file_history_id VARCHAR(64) NOT NULL UNIQUE,
    sync_run_id VARCHAR(64) NOT NULL REFERENCES ecom_sync_runs(sync_run_id) ON DELETE CASCADE,
    legacy_batch_id VARCHAR(64) REFERENCES ingestion_batches(batch_id) ON DELETE SET NULL,
    entity_type VARCHAR(40) NOT NULL,
    source_filename VARCHAR(255) NOT NULL,
    file_sha256 VARCHAR(64) NOT NULL,
    idempotency_key VARCHAR(180) UNIQUE,
    file_size_bytes BIGINT NOT NULL DEFAULT 0,
    detection_confidence DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    mapping_profile_id VARCHAR(64) REFERENCES schema_mapping_profiles(profile_id) ON DELETE SET NULL,
    column_mapping JSONB NOT NULL DEFAULT '{}'::jsonb,
    unknown_columns JSONB NOT NULL DEFAULT '[]'::jsonb,
    original_row_count INTEGER NOT NULL DEFAULT 0,
    inserted_rows INTEGER NOT NULL DEFAULT 0,
    updated_rows INTEGER NOT NULL DEFAULT 0,
    unchanged_duplicate_rows INTEGER NOT NULL DEFAULT 0,
    quarantined_rows INTEGER NOT NULL DEFAULT 0,
    status VARCHAR(30) NOT NULL DEFAULT 'queued',
    raw_artifact_path TEXT,
    error_summary TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    CONSTRAINT ck_ingest_file_hist_entity CHECK (
        entity_type IN (
            'categories', 'customers', 'products', 'orders', 'order_items',
            'payments', 'shipments', 'returns', 'inventory', 'product_reviews', 'unknown'
        )
    ),
    CONSTRAINT ck_ingest_file_hist_sha_len CHECK (length(file_sha256) = 64),
    CONSTRAINT ck_ingest_file_hist_sha_hex CHECK (file_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT ck_ingest_file_hist_size CHECK (file_size_bytes >= 0),
    CONSTRAINT ck_ingest_file_hist_confidence CHECK (
        detection_confidence >= 0.0 AND detection_confidence <= 1.0
    ),
    CONSTRAINT ck_ingest_file_hist_orig_rows CHECK (original_row_count >= 0),
    CONSTRAINT ck_ingest_file_hist_ins_rows CHECK (inserted_rows >= 0),
    CONSTRAINT ck_ingest_file_hist_upd_rows CHECK (updated_rows >= 0),
    CONSTRAINT ck_ingest_file_hist_dup_rows CHECK (unchanged_duplicate_rows >= 0),
    CONSTRAINT ck_ingest_file_hist_quar_rows CHECK (quarantined_rows >= 0),
    CONSTRAINT ck_ingest_file_hist_status CHECK (
        status IN (
            'queued', 'mapping_required', 'validated', 'running',
            'completed', 'duplicate_skipped', 'failed'
        )
    )
);

CREATE INDEX IF NOT EXISTS ix_ingest_file_hist_sync_run ON ingestion_file_history (sync_run_id);
CREATE INDEX IF NOT EXISTS ix_ingest_file_hist_entity_sha ON ingestion_file_history (entity_type, file_sha256);
CREATE INDEX IF NOT EXISTS ix_ingest_file_hist_status ON ingestion_file_history (status);
CREATE INDEX IF NOT EXISTS ix_ingest_file_hist_created_at ON ingestion_file_history (created_at);

-- 4. Ingestion Row Errors (row-level quarantine for invalid types, duplicates, and FK violations)
CREATE TABLE IF NOT EXISTS ingestion_row_errors (
    id SERIAL PRIMARY KEY,
    row_error_id VARCHAR(64) NOT NULL UNIQUE,
    file_history_id VARCHAR(64) NOT NULL REFERENCES ingestion_file_history(file_history_id) ON DELETE CASCADE,
    sync_run_id VARCHAR(64) NOT NULL REFERENCES ecom_sync_runs(sync_run_id) ON DELETE CASCADE,
    entity_type VARCHAR(40) NOT NULL,
    row_number INTEGER NOT NULL,
    business_key VARCHAR(200),
    error_stage VARCHAR(30) NOT NULL,
    error_code VARCHAR(64) NOT NULL,
    error_message TEXT NOT NULL,
    raw_row JSONB NOT NULL DEFAULT '{}'::jsonb,
    resolved BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_ingest_row_err_row_nonneg CHECK (row_number >= 0),
    CONSTRAINT ck_ingest_row_err_stage CHECK (
        error_stage IN ('schema', 'type_cast', 'cleaning', 'fk_referential', 'duplicate', 'business_rule')
    )
);

CREATE INDEX IF NOT EXISTS ix_ingest_row_err_file_row ON ingestion_row_errors (file_history_id, row_number);
CREATE INDEX IF NOT EXISTS ix_ingest_row_err_sync_run ON ingestion_row_errors (sync_run_id);
CREATE INDEX IF NOT EXISTS ix_ingest_row_err_entity_code ON ingestion_row_errors (entity_type, error_code);

-- 5. Data Quality Results (explainable completeness, validity, uniqueness & RI scoring)
CREATE TABLE IF NOT EXISTS data_quality_results (
    id SERIAL PRIMARY KEY,
    dq_result_id VARCHAR(64) NOT NULL UNIQUE,
    sync_run_id VARCHAR(64) NOT NULL REFERENCES ecom_sync_runs(sync_run_id) ON DELETE CASCADE,
    file_history_id VARCHAR(64) REFERENCES ingestion_file_history(file_history_id) ON DELETE CASCADE,
    entity_type VARCHAR(40) NOT NULL,
    completeness_score DOUBLE PRECISION NOT NULL DEFAULT 100.0,
    validity_score DOUBLE PRECISION NOT NULL DEFAULT 100.0,
    uniqueness_score DOUBLE PRECISION NOT NULL DEFAULT 100.0,
    referential_integrity_score DOUBLE PRECISION NOT NULL DEFAULT 100.0,
    overall_quality_score DOUBLE PRECISION NOT NULL DEFAULT 100.0,
    missing_cell_count INTEGER NOT NULL DEFAULT 0,
    total_cell_count INTEGER NOT NULL DEFAULT 0,
    duplicate_row_count INTEGER NOT NULL DEFAULT 0,
    fk_violation_count INTEGER NOT NULL DEFAULT 0,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    computed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_dq_results_completeness CHECK (completeness_score >= 0.0 AND completeness_score <= 100.0),
    CONSTRAINT ck_dq_results_validity CHECK (validity_score >= 0.0 AND validity_score <= 100.0),
    CONSTRAINT ck_dq_results_uniqueness CHECK (uniqueness_score >= 0.0 AND uniqueness_score <= 100.0),
    CONSTRAINT ck_dq_results_ri CHECK (referential_integrity_score >= 0.0 AND referential_integrity_score <= 100.0),
    CONSTRAINT ck_dq_results_overall CHECK (overall_quality_score >= 0.0 AND overall_quality_score <= 100.0),
    CONSTRAINT ck_dq_results_missing_cells CHECK (missing_cell_count >= 0),
    CONSTRAINT ck_dq_results_total_cells CHECK (total_cell_count >= 0),
    CONSTRAINT ck_dq_results_dup_rows CHECK (duplicate_row_count >= 0),
    CONSTRAINT ck_dq_results_fk_violations CHECK (fk_violation_count >= 0)
);

CREATE INDEX IF NOT EXISTS ix_dq_results_sync_run ON data_quality_results (sync_run_id);
CREATE INDEX IF NOT EXISTS ix_dq_results_file_history ON data_quality_results (file_history_id);
CREATE INDEX IF NOT EXISTS ix_dq_results_entity ON data_quality_results (entity_type);

-- ============================================================================
-- CANONICAL E-COMMERCE ENTITY LAYER (Tier 1 -> Tier 5 DAG Creation Order)
-- ============================================================================

-- 6. Categories (Tier 1)
CREATE TABLE IF NOT EXISTS categories (
    category_id VARCHAR(128) PRIMARY KEY,
    category_name VARCHAR(180) NOT NULL,
    parent_category_id VARCHAR(128) REFERENCES categories(category_id) ON DELETE SET NULL,
    department VARCHAR(120),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    row_hash VARCHAR(64) NOT NULL,
    extra_attributes JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_sync_run_id VARCHAR(64) REFERENCES ecom_sync_runs(sync_run_id) ON DELETE SET NULL,
    last_file_history_id VARCHAR(64) REFERENCES ingestion_file_history(file_history_id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_ecom_categories_hash_len CHECK (length(row_hash) = 64),
    CONSTRAINT ck_ecom_categories_hash_hex CHECK (row_hash ~ '^[0-9a-f]{64}$')
);

CREATE INDEX IF NOT EXISTS ix_ecom_categories_name ON categories (category_name);
CREATE INDEX IF NOT EXISTS ix_ecom_categories_parent ON categories (parent_category_id);

-- 7. Customers (Tier 1)
CREATE TABLE IF NOT EXISTS customers (
    customer_id VARCHAR(128) PRIMARY KEY,
    customer_name VARCHAR(255),
    customer_email VARCHAR(255),
    customer_age INTEGER,
    gender VARCHAR(32),
    city VARCHAR(120),
    state VARCHAR(120),
    region VARCHAR(120),
    country VARCHAR(120) NOT NULL DEFAULT 'India',
    segment VARCHAR(80),
    registered_at TIMESTAMPTZ,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    row_hash VARCHAR(64) NOT NULL,
    extra_attributes JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_sync_run_id VARCHAR(64) REFERENCES ecom_sync_runs(sync_run_id) ON DELETE SET NULL,
    last_file_history_id VARCHAR(64) REFERENCES ingestion_file_history(file_history_id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_ecom_customers_age CHECK (customer_age IS NULL OR (customer_age >= 0 AND customer_age <= 130)),
    CONSTRAINT ck_ecom_customers_hash_len CHECK (length(row_hash) = 64),
    CONSTRAINT ck_ecom_customers_hash_hex CHECK (row_hash ~ '^[0-9a-f]{64}$')
);

CREATE INDEX IF NOT EXISTS ix_ecom_customers_email ON customers (customer_email);
CREATE INDEX IF NOT EXISTS ix_ecom_customers_region_state ON customers (region, state);
CREATE INDEX IF NOT EXISTS ix_ecom_customers_updated_at ON customers (updated_at);

-- 8. Products (Tier 2; references categories)
CREATE TABLE IF NOT EXISTS products (
    product_id VARCHAR(128) PRIMARY KEY,
    sku VARCHAR(128) UNIQUE,
    product_name VARCHAR(255) NOT NULL,
    category_id VARCHAR(128) REFERENCES categories(category_id) ON DELETE SET NULL,
    brand VARCHAR(120),
    unit_cost NUMERIC(14, 2),
    list_price NUMERIC(14, 2),
    currency VARCHAR(3) NOT NULL DEFAULT 'INR',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    row_hash VARCHAR(64) NOT NULL,
    extra_attributes JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_sync_run_id VARCHAR(64) REFERENCES ecom_sync_runs(sync_run_id) ON DELETE SET NULL,
    last_file_history_id VARCHAR(64) REFERENCES ingestion_file_history(file_history_id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_ecom_products_unit_cost CHECK (unit_cost IS NULL OR unit_cost >= 0),
    CONSTRAINT ck_ecom_products_list_price CHECK (list_price IS NULL OR list_price >= 0),
    CONSTRAINT ck_ecom_products_currency_len CHECK (length(currency) = 3),
    CONSTRAINT ck_ecom_products_currency_iso CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT ck_ecom_products_hash_len CHECK (length(row_hash) = 64),
    CONSTRAINT ck_ecom_products_hash_hex CHECK (row_hash ~ '^[0-9a-f]{64}$')
);

CREATE INDEX IF NOT EXISTS ix_ecom_products_category_id ON products (category_id);
CREATE INDEX IF NOT EXISTS ix_ecom_products_name ON products (product_name);
CREATE INDEX IF NOT EXISTS ix_ecom_products_updated_at ON products (updated_at);

-- 9. Orders (Tier 3; references customers)
CREATE TABLE IF NOT EXISTS orders (
    order_id VARCHAR(128) PRIMARY KEY,
    customer_id VARCHAR(128) NOT NULL REFERENCES customers(customer_id) ON DELETE RESTRICT,
    order_date DATE NOT NULL,
    order_timestamp TIMESTAMPTZ,
    sales_channel VARCHAR(64),
    order_status VARCHAR(40) NOT NULL DEFAULT 'placed',
    currency VARCHAR(3) NOT NULL DEFAULT 'INR',
    subtotal_amount NUMERIC(14, 2) NOT NULL DEFAULT 0,
    discount_amount NUMERIC(14, 2) NOT NULL DEFAULT 0,
    net_revenue NUMERIC(14, 2) NOT NULL DEFAULT 0,
    tax_amount NUMERIC(14, 2) NOT NULL DEFAULT 0,
    shipping_amount NUMERIC(14, 2) NOT NULL DEFAULT 0,
    total_amount NUMERIC(14, 2) NOT NULL DEFAULT 0,
    cost_amount NUMERIC(14, 2),
    profit_amount NUMERIC(14, 2),
    shipping_city VARCHAR(120),
    shipping_state VARCHAR(120),
    shipping_region VARCHAR(120),
    row_hash VARCHAR(64) NOT NULL,
    extra_attributes JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_sync_run_id VARCHAR(64) REFERENCES ecom_sync_runs(sync_run_id) ON DELETE SET NULL,
    last_file_history_id VARCHAR(64) REFERENCES ingestion_file_history(file_history_id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_ecom_orders_currency_len CHECK (length(currency) = 3),
    CONSTRAINT ck_ecom_orders_currency_iso CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT ck_ecom_orders_subtotal_nonneg CHECK (subtotal_amount >= 0),
    CONSTRAINT ck_ecom_orders_discount_nonneg CHECK (discount_amount >= 0),
    CONSTRAINT ck_ecom_orders_net_rev_nonneg CHECK (net_revenue >= 0),
    CONSTRAINT ck_ecom_orders_tax_nonneg CHECK (tax_amount >= 0),
    CONSTRAINT ck_ecom_orders_shipping_nonneg CHECK (shipping_amount >= 0),
    CONSTRAINT ck_ecom_orders_total_nonneg CHECK (total_amount >= 0),
    CONSTRAINT ck_ecom_orders_cost_nonneg CHECK (cost_amount IS NULL OR cost_amount >= 0),
    CONSTRAINT ck_ecom_orders_hash_len CHECK (length(row_hash) = 64),
    CONSTRAINT ck_ecom_orders_hash_hex CHECK (row_hash ~ '^[0-9a-f]{64}$')
);

CREATE INDEX IF NOT EXISTS ix_ecom_orders_customer_id ON orders (customer_id);
CREATE INDEX IF NOT EXISTS ix_ecom_orders_date_currency ON orders (order_date, currency);
CREATE INDEX IF NOT EXISTS ix_ecom_orders_status_date ON orders (order_status, order_date);
CREATE INDEX IF NOT EXISTS ix_ecom_orders_updated_at ON orders (updated_at);

-- 10. Inventory (Tier 3; references products)
CREATE TABLE IF NOT EXISTS inventory (
    inventory_id VARCHAR(180) PRIMARY KEY,
    product_id VARCHAR(128) NOT NULL REFERENCES products(product_id) ON DELETE CASCADE,
    warehouse_code VARCHAR(64) NOT NULL DEFAULT 'DEFAULT',
    stock_on_hand INTEGER NOT NULL DEFAULT 0,
    reserved_qty INTEGER NOT NULL DEFAULT 0,
    reorder_level INTEGER NOT NULL DEFAULT 0,
    unit_valuation NUMERIC(14, 2),
    currency VARCHAR(3) NOT NULL DEFAULT 'INR',
    snapshot_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    row_hash VARCHAR(64) NOT NULL,
    extra_attributes JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_sync_run_id VARCHAR(64) REFERENCES ecom_sync_runs(sync_run_id) ON DELETE SET NULL,
    last_file_history_id VARCHAR(64) REFERENCES ingestion_file_history(file_history_id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_inventory_product_warehouse UNIQUE (product_id, warehouse_code),
    CONSTRAINT ck_ecom_inventory_stock_nonneg CHECK (stock_on_hand >= 0),
    CONSTRAINT ck_ecom_inventory_reserved_nonneg CHECK (reserved_qty >= 0),
    CONSTRAINT ck_ecom_inventory_reorder_nonneg CHECK (reorder_level >= 0),
    CONSTRAINT ck_ecom_inventory_val_nonneg CHECK (unit_valuation IS NULL OR unit_valuation >= 0),
    CONSTRAINT ck_ecom_inventory_currency_len CHECK (length(currency) = 3),
    CONSTRAINT ck_ecom_inventory_currency_iso CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT ck_ecom_inventory_hash_len CHECK (length(row_hash) = 64),
    CONSTRAINT ck_ecom_inventory_hash_hex CHECK (row_hash ~ '^[0-9a-f]{64}$')
);

CREATE INDEX IF NOT EXISTS ix_ecom_inventory_product_id ON inventory (product_id);
CREATE INDEX IF NOT EXISTS ix_ecom_inventory_warehouse ON inventory (warehouse_code);

-- 11. Product Reviews (Tier 3; references products, customers, orders)
CREATE TABLE IF NOT EXISTS product_reviews (
    review_id VARCHAR(128) PRIMARY KEY,
    product_id VARCHAR(128) NOT NULL REFERENCES products(product_id) ON DELETE CASCADE,
    customer_id VARCHAR(128) REFERENCES customers(customer_id) ON DELETE SET NULL,
    order_id VARCHAR(128) REFERENCES orders(order_id) ON DELETE SET NULL,
    rating NUMERIC(3, 2) NOT NULL,
    review_title VARCHAR(255),
    review_body TEXT,
    verified_purchase BOOLEAN NOT NULL DEFAULT FALSE,
    helpful_votes INTEGER NOT NULL DEFAULT 0,
    reviewed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    row_hash VARCHAR(64) NOT NULL,
    extra_attributes JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_sync_run_id VARCHAR(64) REFERENCES ecom_sync_runs(sync_run_id) ON DELETE SET NULL,
    last_file_history_id VARCHAR(64) REFERENCES ingestion_file_history(file_history_id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_ecom_reviews_rating_range CHECK (rating >= 1.0 AND rating <= 5.0),
    CONSTRAINT ck_ecom_reviews_votes_nonneg CHECK (helpful_votes >= 0),
    CONSTRAINT ck_ecom_reviews_hash_len CHECK (length(row_hash) = 64),
    CONSTRAINT ck_ecom_reviews_hash_hex CHECK (row_hash ~ '^[0-9a-f]{64}$')
);

CREATE INDEX IF NOT EXISTS ix_ecom_reviews_product_id ON product_reviews (product_id);
CREATE INDEX IF NOT EXISTS ix_ecom_reviews_customer_id ON product_reviews (customer_id);
CREATE INDEX IF NOT EXISTS ix_ecom_reviews_reviewed_at ON product_reviews (reviewed_at);

-- 12. Order Items (Tier 4; references orders, products; supports deterministic order_id+product_id+line_number key)
CREATE TABLE IF NOT EXISTS order_items (
    order_item_id VARCHAR(180) PRIMARY KEY,
    order_id VARCHAR(128) NOT NULL REFERENCES orders(order_id) ON DELETE CASCADE,
    product_id VARCHAR(128) NOT NULL REFERENCES products(product_id) ON DELETE RESTRICT,
    line_number INTEGER NOT NULL DEFAULT 1,
    quantity INTEGER NOT NULL,
    unit_price NUMERIC(14, 2) NOT NULL,
    discount_pct NUMERIC(6, 4) NOT NULL DEFAULT 0,
    discount_amount NUMERIC(14, 2) NOT NULL DEFAULT 0,
    line_gross_amount NUMERIC(14, 2) NOT NULL DEFAULT 0,
    line_sales_amount NUMERIC(14, 2) NOT NULL DEFAULT 0,
    line_cost_amount NUMERIC(14, 2),
    line_profit_amount NUMERIC(14, 2),
    currency VARCHAR(3) NOT NULL DEFAULT 'INR',
    row_hash VARCHAR(64) NOT NULL,
    extra_attributes JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_sync_run_id VARCHAR(64) REFERENCES ecom_sync_runs(sync_run_id) ON DELETE SET NULL,
    last_file_history_id VARCHAR(64) REFERENCES ingestion_file_history(file_history_id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_order_items_order_product_line UNIQUE (order_id, product_id, line_number),
    CONSTRAINT ck_ecom_order_items_line_pos CHECK (line_number >= 1),
    CONSTRAINT ck_ecom_order_items_qty_pos CHECK (quantity > 0),
    CONSTRAINT ck_ecom_order_items_unit_price CHECK (unit_price >= 0),
    CONSTRAINT ck_ecom_order_items_disc_pct CHECK (discount_pct >= 0 AND discount_pct <= 1),
    CONSTRAINT ck_ecom_order_items_disc_amt CHECK (discount_amount >= 0),
    CONSTRAINT ck_ecom_order_items_gross_amt CHECK (line_gross_amount >= 0),
    CONSTRAINT ck_ecom_order_items_sales_amt CHECK (line_sales_amount >= 0),
    CONSTRAINT ck_ecom_order_items_cost_amt CHECK (line_cost_amount IS NULL OR line_cost_amount >= 0),
    CONSTRAINT ck_ecom_order_items_currency_len CHECK (length(currency) = 3),
    CONSTRAINT ck_ecom_order_items_currency_iso CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT ck_ecom_order_items_hash_len CHECK (length(row_hash) = 64),
    CONSTRAINT ck_ecom_order_items_hash_hex CHECK (row_hash ~ '^[0-9a-f]{64}$')
);

CREATE INDEX IF NOT EXISTS ix_ecom_order_items_order_id ON order_items (order_id);
CREATE INDEX IF NOT EXISTS ix_ecom_order_items_product_id ON order_items (product_id);

-- 13. Payments (Tier 4; references orders; NEVER infer transaction_reference from payment_method)
CREATE TABLE IF NOT EXISTS payments (
    payment_id VARCHAR(128) PRIMARY KEY,
    order_id VARCHAR(128) NOT NULL REFERENCES orders(order_id) ON DELETE CASCADE,
    payment_method VARCHAR(64) NOT NULL,
    payment_status VARCHAR(40) NOT NULL DEFAULT 'completed',
    paid_amount NUMERIC(14, 2) NOT NULL DEFAULT 0,
    currency VARCHAR(3) NOT NULL DEFAULT 'INR',
    transaction_reference VARCHAR(128),
    paid_at TIMESTAMPTZ,
    row_hash VARCHAR(64) NOT NULL,
    extra_attributes JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_sync_run_id VARCHAR(64) REFERENCES ecom_sync_runs(sync_run_id) ON DELETE SET NULL,
    last_file_history_id VARCHAR(64) REFERENCES ingestion_file_history(file_history_id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_ecom_payments_paid_nonneg CHECK (paid_amount >= 0),
    CONSTRAINT ck_ecom_payments_currency_len CHECK (length(currency) = 3),
    CONSTRAINT ck_ecom_payments_currency_iso CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT ck_ecom_payments_txn_ref_valid CHECK (
        transaction_reference IS NULL OR (
            length(trim(transaction_reference)) > 0
            AND lower(trim(transaction_reference)) <> lower(trim(payment_method))
        )
    ),
    CONSTRAINT ck_ecom_payments_hash_len CHECK (length(row_hash) = 64),
    CONSTRAINT ck_ecom_payments_hash_hex CHECK (row_hash ~ '^[0-9a-f]{64}$')
);

CREATE INDEX IF NOT EXISTS ix_ecom_payments_order_id ON payments (order_id);
CREATE INDEX IF NOT EXISTS ix_ecom_payments_method_status ON payments (payment_method, payment_status);
CREATE INDEX IF NOT EXISTS ix_ecom_payments_paid_at ON payments (paid_at);

-- 14. Shipments (Tier 4; references orders)
CREATE TABLE IF NOT EXISTS shipments (
    shipment_id VARCHAR(128) PRIMARY KEY,
    order_id VARCHAR(128) NOT NULL REFERENCES orders(order_id) ON DELETE CASCADE,
    carrier VARCHAR(80),
    tracking_number VARCHAR(128),
    shipment_status VARCHAR(40) NOT NULL DEFAULT 'pending',
    warehouse_code VARCHAR(64),
    shipping_cost NUMERIC(14, 2),
    currency VARCHAR(3) NOT NULL DEFAULT 'INR',
    shipped_at TIMESTAMPTZ,
    estimated_delivery_at TIMESTAMPTZ,
    delivered_at TIMESTAMPTZ,
    row_hash VARCHAR(64) NOT NULL,
    extra_attributes JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_sync_run_id VARCHAR(64) REFERENCES ecom_sync_runs(sync_run_id) ON DELETE SET NULL,
    last_file_history_id VARCHAR(64) REFERENCES ingestion_file_history(file_history_id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_ecom_shipments_cost_nonneg CHECK (shipping_cost IS NULL OR shipping_cost >= 0),
    CONSTRAINT ck_ecom_shipments_currency_len CHECK (length(currency) = 3),
    CONSTRAINT ck_ecom_shipments_currency_iso CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT ck_ecom_shipments_hash_len CHECK (length(row_hash) = 64),
    CONSTRAINT ck_ecom_shipments_hash_hex CHECK (row_hash ~ '^[0-9a-f]{64}$')
);

CREATE INDEX IF NOT EXISTS ix_ecom_shipments_order_id ON shipments (order_id);
CREATE INDEX IF NOT EXISTS ix_ecom_shipments_status ON shipments (shipment_status);
CREATE INDEX IF NOT EXISTS ix_ecom_shipments_tracking ON shipments (tracking_number);

-- 15. Returns (Tier 5; references orders, optional order_items & products)
CREATE TABLE IF NOT EXISTS returns (
    return_id VARCHAR(128) PRIMARY KEY,
    order_id VARCHAR(128) NOT NULL REFERENCES orders(order_id) ON DELETE CASCADE,
    order_item_id VARCHAR(180) REFERENCES order_items(order_item_id) ON DELETE SET NULL,
    product_id VARCHAR(128) REFERENCES products(product_id) ON DELETE SET NULL,
    return_reason VARCHAR(255),
    return_status VARCHAR(40) NOT NULL DEFAULT 'requested',
    quantity_returned INTEGER NOT NULL DEFAULT 1,
    refund_amount NUMERIC(14, 2) NOT NULL DEFAULT 0,
    currency VARCHAR(3) NOT NULL DEFAULT 'INR',
    requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at TIMESTAMPTZ,
    row_hash VARCHAR(64) NOT NULL,
    extra_attributes JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_sync_run_id VARCHAR(64) REFERENCES ecom_sync_runs(sync_run_id) ON DELETE SET NULL,
    last_file_history_id VARCHAR(64) REFERENCES ingestion_file_history(file_history_id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_ecom_returns_qty_pos CHECK (quantity_returned >= 1),
    CONSTRAINT ck_ecom_returns_refund_nonneg CHECK (refund_amount >= 0),
    CONSTRAINT ck_ecom_returns_currency_len CHECK (length(currency) = 3),
    CONSTRAINT ck_ecom_returns_currency_iso CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT ck_ecom_returns_hash_len CHECK (length(row_hash) = 64),
    CONSTRAINT ck_ecom_returns_hash_hex CHECK (row_hash ~ '^[0-9a-f]{64}$')
);

CREATE INDEX IF NOT EXISTS ix_ecom_returns_order_id ON returns (order_id);
CREATE INDEX IF NOT EXISTS ix_ecom_returns_product_id ON returns (product_id);
CREATE INDEX IF NOT EXISTS ix_ecom_returns_req_res ON returns (requested_at, resolved_at);
CREATE INDEX IF NOT EXISTS ix_ecom_returns_updated_at ON returns (updated_at);

-- ============================================================================
-- CURRENCY-SAFE PERIOD SUMMARIES & VERSIONED REPORT HISTORY
-- ============================================================================

-- 16. Daily Sales Summary
CREATE TABLE IF NOT EXISTS daily_sales_summary (
    id SERIAL PRIMARY KEY,
    summary_id VARCHAR(64) NOT NULL UNIQUE,
    summary_date DATE NOT NULL,
    currency VARCHAR(3) NOT NULL DEFAULT 'INR',
    timezone_name VARCHAR(64) NOT NULL DEFAULT 'Asia/Kolkata',
    total_orders INTEGER NOT NULL DEFAULT 0,
    unique_customers INTEGER NOT NULL DEFAULT 0,
    total_units_sold INTEGER NOT NULL DEFAULT 0,
    gross_revenue NUMERIC(16, 2) NOT NULL DEFAULT 0,
    total_discounts NUMERIC(16, 2) NOT NULL DEFAULT 0,
    net_revenue NUMERIC(16, 2) NOT NULL DEFAULT 0,
    tax_amount NUMERIC(16, 2) NOT NULL DEFAULT 0,
    shipping_amount NUMERIC(16, 2) NOT NULL DEFAULT 0,
    refund_amount NUMERIC(16, 2) NOT NULL DEFAULT 0,
    net_revenue_after_refunds NUMERIC(16, 2) NOT NULL DEFAULT 0,
    return_count INTEGER NOT NULL DEFAULT 0,
    total_cost NUMERIC(16, 2) NOT NULL DEFAULT 0,
    gross_profit NUMERIC(16, 2) NOT NULL DEFAULT 0,
    net_profit NUMERIC(16, 2) NOT NULL DEFAULT 0,
    avg_order_value NUMERIC(14, 2) NOT NULL DEFAULT 0,
    cancellation_rate DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    top_category VARCHAR(180),
    top_channel VARCHAR(64),
    metrics_breakdown JSONB NOT NULL DEFAULT '{}'::jsonb,
    recalculation_version INTEGER NOT NULL DEFAULT 1,
    is_stale BOOLEAN NOT NULL DEFAULT FALSE,
    last_sync_run_id VARCHAR(64) REFERENCES ecom_sync_runs(sync_run_id) ON DELETE SET NULL,
    source_max_updated_at TIMESTAMPTZ,
    computed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_recalculated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_daily_sales_summary_date_cur UNIQUE (summary_date, currency),
    CONSTRAINT ck_daily_sum_currency_len CHECK (length(currency) = 3),
    CONSTRAINT ck_daily_sum_currency_iso CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT ck_daily_sum_orders_nonneg CHECK (total_orders >= 0),
    CONSTRAINT ck_daily_sum_cust_nonneg CHECK (unique_customers >= 0),
    CONSTRAINT ck_daily_sum_units_nonneg CHECK (total_units_sold >= 0),
    CONSTRAINT ck_daily_sum_gross_nonneg CHECK (gross_revenue >= 0),
    CONSTRAINT ck_daily_sum_disc_nonneg CHECK (total_discounts >= 0),
    CONSTRAINT ck_daily_sum_net_nonneg CHECK (net_revenue >= 0),
    CONSTRAINT ck_daily_sum_tax_nonneg CHECK (tax_amount >= 0),
    CONSTRAINT ck_daily_sum_ship_nonneg CHECK (shipping_amount >= 0),
    CONSTRAINT ck_daily_sum_refund_nonneg CHECK (refund_amount >= 0),
    CONSTRAINT ck_daily_sum_returns_nonneg CHECK (return_count >= 0),
    CONSTRAINT ck_daily_sum_cost_nonneg CHECK (total_cost >= 0),
    CONSTRAINT ck_daily_sum_aov_nonneg CHECK (avg_order_value >= 0),
    CONSTRAINT ck_daily_sum_cancel_rate CHECK (cancellation_rate >= 0.0 AND cancellation_rate <= 1.0),
    CONSTRAINT ck_daily_sum_recalc_ver CHECK (recalculation_version >= 1)
);

CREATE INDEX IF NOT EXISTS ix_daily_sales_summary_date ON daily_sales_summary (summary_date);
CREATE INDEX IF NOT EXISTS ix_daily_sales_summary_stale ON daily_sales_summary (is_stale);

-- 17. Weekly Sales Summary (Monday-Sunday ISO weeks in Asia/Kolkata)
CREATE TABLE IF NOT EXISTS weekly_sales_summary (
    id SERIAL PRIMARY KEY,
    summary_id VARCHAR(64) NOT NULL UNIQUE,
    week_start_date DATE NOT NULL,
    week_end_date DATE NOT NULL,
    iso_year_week VARCHAR(10) NOT NULL,
    currency VARCHAR(3) NOT NULL DEFAULT 'INR',
    timezone_name VARCHAR(64) NOT NULL DEFAULT 'Asia/Kolkata',
    total_orders INTEGER NOT NULL DEFAULT 0,
    unique_customers INTEGER NOT NULL DEFAULT 0,
    total_units_sold INTEGER NOT NULL DEFAULT 0,
    gross_revenue NUMERIC(16, 2) NOT NULL DEFAULT 0,
    total_discounts NUMERIC(16, 2) NOT NULL DEFAULT 0,
    net_revenue NUMERIC(16, 2) NOT NULL DEFAULT 0,
    tax_amount NUMERIC(16, 2) NOT NULL DEFAULT 0,
    shipping_amount NUMERIC(16, 2) NOT NULL DEFAULT 0,
    refund_amount NUMERIC(16, 2) NOT NULL DEFAULT 0,
    net_revenue_after_refunds NUMERIC(16, 2) NOT NULL DEFAULT 0,
    return_count INTEGER NOT NULL DEFAULT 0,
    total_cost NUMERIC(16, 2) NOT NULL DEFAULT 0,
    gross_profit NUMERIC(16, 2) NOT NULL DEFAULT 0,
    net_profit NUMERIC(16, 2) NOT NULL DEFAULT 0,
    avg_order_value NUMERIC(14, 2) NOT NULL DEFAULT 0,
    cancellation_rate DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    wow_revenue_delta_pct DOUBLE PRECISION,
    wow_profit_delta_pct DOUBLE PRECISION,
    top_category VARCHAR(180),
    top_channel VARCHAR(64),
    metrics_breakdown JSONB NOT NULL DEFAULT '{}'::jsonb,
    recalculation_version INTEGER NOT NULL DEFAULT 1,
    is_stale BOOLEAN NOT NULL DEFAULT FALSE,
    last_sync_run_id VARCHAR(64) REFERENCES ecom_sync_runs(sync_run_id) ON DELETE SET NULL,
    source_max_updated_at TIMESTAMPTZ,
    computed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_recalculated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_weekly_sales_summary_week_cur UNIQUE (week_start_date, currency),
    CONSTRAINT ck_weekly_sum_monday CHECK (EXTRACT(ISODOW FROM week_start_date) = 1),
    CONSTRAINT ck_weekly_sum_date_order CHECK (week_end_date >= week_start_date),
    CONSTRAINT ck_weekly_sum_currency_len CHECK (length(currency) = 3),
    CONSTRAINT ck_weekly_sum_currency_iso CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT ck_weekly_sum_orders_nonneg CHECK (total_orders >= 0),
    CONSTRAINT ck_weekly_sum_cust_nonneg CHECK (unique_customers >= 0),
    CONSTRAINT ck_weekly_sum_units_nonneg CHECK (total_units_sold >= 0),
    CONSTRAINT ck_weekly_sum_gross_nonneg CHECK (gross_revenue >= 0),
    CONSTRAINT ck_weekly_sum_disc_nonneg CHECK (total_discounts >= 0),
    CONSTRAINT ck_weekly_sum_net_nonneg CHECK (net_revenue >= 0),
    CONSTRAINT ck_weekly_sum_tax_nonneg CHECK (tax_amount >= 0),
    CONSTRAINT ck_weekly_sum_ship_nonneg CHECK (shipping_amount >= 0),
    CONSTRAINT ck_weekly_sum_refund_nonneg CHECK (refund_amount >= 0),
    CONSTRAINT ck_weekly_sum_returns_nonneg CHECK (return_count >= 0),
    CONSTRAINT ck_weekly_sum_cost_nonneg CHECK (total_cost >= 0),
    CONSTRAINT ck_weekly_sum_aov_nonneg CHECK (avg_order_value >= 0),
    CONSTRAINT ck_weekly_sum_cancel_rate CHECK (cancellation_rate >= 0.0 AND cancellation_rate <= 1.0),
    CONSTRAINT ck_weekly_sum_recalc_ver CHECK (recalculation_version >= 1)
);

CREATE INDEX IF NOT EXISTS ix_weekly_sales_summary_week_start ON weekly_sales_summary (week_start_date);
CREATE INDEX IF NOT EXISTS ix_weekly_sales_summary_iso_week ON weekly_sales_summary (iso_year_week);
CREATE INDEX IF NOT EXISTS ix_weekly_sales_summary_stale ON weekly_sales_summary (is_stale);

-- 18. Monthly Sales Summary (Calendar Month YYYY-MM in Asia/Kolkata)
CREATE TABLE IF NOT EXISTS monthly_sales_summary (
    id SERIAL PRIMARY KEY,
    summary_id VARCHAR(64) NOT NULL UNIQUE,
    month_key VARCHAR(7) NOT NULL,
    month_start_date DATE NOT NULL,
    month_end_date DATE NOT NULL,
    currency VARCHAR(3) NOT NULL DEFAULT 'INR',
    timezone_name VARCHAR(64) NOT NULL DEFAULT 'Asia/Kolkata',
    total_orders INTEGER NOT NULL DEFAULT 0,
    unique_customers INTEGER NOT NULL DEFAULT 0,
    total_units_sold INTEGER NOT NULL DEFAULT 0,
    gross_revenue NUMERIC(16, 2) NOT NULL DEFAULT 0,
    total_discounts NUMERIC(16, 2) NOT NULL DEFAULT 0,
    net_revenue NUMERIC(16, 2) NOT NULL DEFAULT 0,
    tax_amount NUMERIC(16, 2) NOT NULL DEFAULT 0,
    shipping_amount NUMERIC(16, 2) NOT NULL DEFAULT 0,
    refund_amount NUMERIC(16, 2) NOT NULL DEFAULT 0,
    net_revenue_after_refunds NUMERIC(16, 2) NOT NULL DEFAULT 0,
    return_count INTEGER NOT NULL DEFAULT 0,
    total_cost NUMERIC(16, 2) NOT NULL DEFAULT 0,
    gross_profit NUMERIC(16, 2) NOT NULL DEFAULT 0,
    net_profit NUMERIC(16, 2) NOT NULL DEFAULT 0,
    avg_order_value NUMERIC(14, 2) NOT NULL DEFAULT 0,
    cancellation_rate DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    mom_revenue_delta_pct DOUBLE PRECISION,
    mom_profit_delta_pct DOUBLE PRECISION,
    top_category VARCHAR(180),
    top_channel VARCHAR(64),
    metrics_breakdown JSONB NOT NULL DEFAULT '{}'::jsonb,
    recalculation_version INTEGER NOT NULL DEFAULT 1,
    is_stale BOOLEAN NOT NULL DEFAULT FALSE,
    last_sync_run_id VARCHAR(64) REFERENCES ecom_sync_runs(sync_run_id) ON DELETE SET NULL,
    source_max_updated_at TIMESTAMPTZ,
    computed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_recalculated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_monthly_sales_summary_mon_cur UNIQUE (month_key, currency),
    CONSTRAINT ck_monthly_sum_key_len CHECK (length(month_key) = 7),
    CONSTRAINT ck_monthly_sum_key_fmt CHECK (month_key ~ '^[0-9]{4}-(0[1-9]|1[0-2])$'),
    CONSTRAINT ck_monthly_sum_date_order CHECK (month_end_date >= month_start_date),
    CONSTRAINT ck_monthly_sum_currency_len CHECK (length(currency) = 3),
    CONSTRAINT ck_monthly_sum_currency_iso CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT ck_monthly_sum_orders_nonneg CHECK (total_orders >= 0),
    CONSTRAINT ck_monthly_sum_cust_nonneg CHECK (unique_customers >= 0),
    CONSTRAINT ck_monthly_sum_units_nonneg CHECK (total_units_sold >= 0),
    CONSTRAINT ck_monthly_sum_gross_nonneg CHECK (gross_revenue >= 0),
    CONSTRAINT ck_monthly_sum_disc_nonneg CHECK (total_discounts >= 0),
    CONSTRAINT ck_monthly_sum_net_nonneg CHECK (net_revenue >= 0),
    CONSTRAINT ck_monthly_sum_tax_nonneg CHECK (tax_amount >= 0),
    CONSTRAINT ck_monthly_sum_ship_nonneg CHECK (shipping_amount >= 0),
    CONSTRAINT ck_monthly_sum_refund_nonneg CHECK (refund_amount >= 0),
    CONSTRAINT ck_monthly_sum_returns_nonneg CHECK (return_count >= 0),
    CONSTRAINT ck_monthly_sum_cost_nonneg CHECK (total_cost >= 0),
    CONSTRAINT ck_monthly_sum_aov_nonneg CHECK (avg_order_value >= 0),
    CONSTRAINT ck_monthly_sum_cancel_rate CHECK (cancellation_rate >= 0.0 AND cancellation_rate <= 1.0),
    CONSTRAINT ck_monthly_sum_recalc_ver CHECK (recalculation_version >= 1)
);

CREATE INDEX IF NOT EXISTS ix_monthly_sales_summary_month_key ON monthly_sales_summary (month_key);
CREATE INDEX IF NOT EXISTS ix_monthly_sales_summary_stale ON monthly_sales_summary (is_stale);

-- 19. Report History (Versioned Daily / Weekly / Monthly Intelligence & Export Artifacts)
CREATE TABLE IF NOT EXISTS report_history (
    id SERIAL PRIMARY KEY,
    report_id VARCHAR(64) NOT NULL UNIQUE,
    report_type VARCHAR(20) NOT NULL,
    period_key VARCHAR(20) NOT NULL,
    currency VARCHAR(3) NOT NULL DEFAULT 'INR',
    period_start DATE NOT NULL,
    period_end DATE NOT NULL,
    timezone_name VARCHAR(64) NOT NULL DEFAULT 'Asia/Kolkata',
    generation_trigger VARCHAR(30) NOT NULL DEFAULT 'scheduled',
    version_number INTEGER NOT NULL DEFAULT 1,
    is_latest BOOLEAN NOT NULL DEFAULT TRUE,
    supersedes_report_id VARCHAR(64) REFERENCES report_history(report_id) ON DELETE SET NULL,
    status VARCHAR(30) NOT NULL DEFAULT 'completed',
    kpi_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
    comparison_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
    insights_snapshot JSONB NOT NULL DEFAULT '[]'::jsonb,
    artifact_keys JSONB NOT NULL DEFAULT '{}'::jsonb,
    generated_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    error_summary TEXT,
    generated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_report_hist_type_per_cur_ver UNIQUE (report_type, period_key, currency, version_number),
    CONSTRAINT ck_report_hist_type CHECK (report_type IN ('daily', 'weekly', 'monthly')),
    CONSTRAINT ck_report_hist_currency_len CHECK (length(currency) = 3),
    CONSTRAINT ck_report_hist_currency_iso CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT ck_report_hist_date_order CHECK (period_end >= period_start),
    CONSTRAINT ck_report_hist_trigger CHECK (
        generation_trigger IN ('scheduled', 'manual_admin', 'post_ingest', 'recalculation')
    ),
    CONSTRAINT ck_report_hist_ver_pos CHECK (version_number >= 1),
    CONSTRAINT ck_report_hist_status CHECK (status IN ('generating', 'completed', 'failed'))
);

CREATE INDEX IF NOT EXISTS ix_report_history_type_period ON report_history (report_type, period_key);
CREATE INDEX IF NOT EXISTS ix_report_history_generated_at ON report_history (generated_at);
CREATE INDEX IF NOT EXISTS ix_report_history_latest ON report_history (is_latest);

COMMIT;
