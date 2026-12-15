-- Phase 12 / Phase 5 Additive PostgreSQL Migration:
-- 1. Distinguishable three-state financial provenance ('source', 'derived', 'missing') and
--    true SQL NULL semantics on orders, order_items, payments, returns, and period summaries
--    (never coercing unknown financial values to 0.00, while preserving signed negative values).
-- 2. Historical summary backfill columns (qualifying_orders, cancelled_orders nullable NULL)
--    with safe staleness flagging for pre-014 summary rows without overwriting existing amounts.
-- 3. Auditable returns_feed_coverages ledger distinguishing observed event dates vs explicit
--    declared continuous coverage windows and empty-period attestations.
-- 4. Report versioning lifecycle ('pending', 'generating', 'completed', 'failed'), explicit
--    idempotency_key + input_fingerprint, and partial unique indexes preventing race corruption.
--
-- Prerequisite: Migrations 000..013 applied cleanly.
-- Safe and additive: zero destructive deletes or value-erasing updates; preserves 010..013 untouched.
-- DO NOT EXECUTE AGAINST REAL DATABASES WITHOUT EXPLICIT OPERATOR AUTHORIZATION.

BEGIN;

-- ----------------------------------------------------------------------------
-- 1. Auditable Returns-Feed Coverage Ledger (Rule 1..4)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS returns_feed_coverages (
    id SERIAL PRIMARY KEY,
    coverage_id VARCHAR(64) NOT NULL UNIQUE,
    sync_run_id VARCHAR(64) REFERENCES ecom_sync_runs(sync_run_id) ON DELETE CASCADE,
    file_history_id VARCHAR(64) REFERENCES ingestion_file_history(file_history_id) ON DELETE CASCADE,
    currency VARCHAR(3) NOT NULL DEFAULT 'INR',
    coverage_start_date DATE NOT NULL,
    coverage_end_date DATE NOT NULL,
    attestation_type VARCHAR(40) NOT NULL,
    is_authoritative BOOLEAN NOT NULL DEFAULT FALSE,
    declared_by_actor VARCHAR(120) NOT NULL DEFAULT 'scheduler',
    declared_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    notes TEXT,
    provenance_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT ck_rfc_currency_len CHECK (length(currency) = 3),
    CONSTRAINT ck_rfc_currency_iso CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT ck_rfc_date_order CHECK (coverage_end_date >= coverage_start_date),
    CONSTRAINT ck_rfc_attestation_type CHECK (
        attestation_type IN ('declared_upload_window', 'empty_period_attestation', 'observed_event_bounds_only')
    ),
    CONSTRAINT ck_rfc_authoritative_match CHECK (
        (attestation_type = 'observed_event_bounds_only' AND is_authoritative = FALSE)
        OR (attestation_type IN ('declared_upload_window', 'empty_period_attestation') AND is_authoritative = TRUE)
    )
);

CREATE INDEX IF NOT EXISTS ix_returns_feed_cov_cur_dates
    ON returns_feed_coverages (currency, coverage_start_date, coverage_end_date);
CREATE INDEX IF NOT EXISTS ix_returns_feed_cov_sync_run
    ON returns_feed_coverages (sync_run_id);
CREATE INDEX IF NOT EXISTS ix_returns_feed_cov_auth
    ON returns_feed_coverages (currency, is_authoritative, coverage_end_date);

-- ----------------------------------------------------------------------------
-- 2. Orders & Order Items: NULL-safe Financials + Financial Provenance
-- ----------------------------------------------------------------------------
ALTER TABLE orders ADD COLUMN IF NOT EXISTS financial_provenance JSONB NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE orders
    ALTER COLUMN subtotal_amount DROP NOT NULL,
    ALTER COLUMN subtotal_amount DROP DEFAULT,
    ALTER COLUMN discount_amount DROP NOT NULL,
    ALTER COLUMN discount_amount DROP DEFAULT,
    ALTER COLUMN net_revenue DROP NOT NULL,
    ALTER COLUMN net_revenue DROP DEFAULT,
    ALTER COLUMN tax_amount DROP NOT NULL,
    ALTER COLUMN tax_amount DROP DEFAULT,
    ALTER COLUMN shipping_amount DROP NOT NULL,
    ALTER COLUMN shipping_amount DROP DEFAULT,
    ALTER COLUMN total_amount DROP NOT NULL,
    ALTER COLUMN total_amount DROP DEFAULT;

ALTER TABLE orders DROP CONSTRAINT IF EXISTS ck_ecom_orders_subtotal_nonneg;
ALTER TABLE orders ADD CONSTRAINT ck_ecom_orders_subtotal_nonneg CHECK (subtotal_amount IS NULL OR subtotal_amount >= 0);

ALTER TABLE orders DROP CONSTRAINT IF EXISTS ck_ecom_orders_discount_nonneg;
ALTER TABLE orders ADD CONSTRAINT ck_ecom_orders_discount_nonneg CHECK (discount_amount IS NULL OR discount_amount >= 0);

ALTER TABLE orders DROP CONSTRAINT IF EXISTS ck_ecom_orders_net_rev_nonneg;
ALTER TABLE orders ADD CONSTRAINT ck_ecom_orders_net_rev_nonneg CHECK (net_revenue IS NULL OR net_revenue >= 0);

ALTER TABLE orders DROP CONSTRAINT IF EXISTS ck_ecom_orders_tax_nonneg;
ALTER TABLE orders ADD CONSTRAINT ck_ecom_orders_tax_nonneg CHECK (tax_amount IS NULL OR tax_amount >= 0);

ALTER TABLE orders DROP CONSTRAINT IF EXISTS ck_ecom_orders_shipping_nonneg;
ALTER TABLE orders ADD CONSTRAINT ck_ecom_orders_shipping_nonneg CHECK (shipping_amount IS NULL OR shipping_amount >= 0);

ALTER TABLE orders DROP CONSTRAINT IF EXISTS ck_ecom_orders_total_nonneg;
ALTER TABLE orders ADD CONSTRAINT ck_ecom_orders_total_nonneg CHECK (total_amount IS NULL OR total_amount >= 0);

ALTER TABLE order_items ADD COLUMN IF NOT EXISTS financial_provenance JSONB NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE order_items
    ALTER COLUMN discount_pct DROP NOT NULL,
    ALTER COLUMN discount_pct DROP DEFAULT,
    ALTER COLUMN discount_amount DROP NOT NULL,
    ALTER COLUMN discount_amount DROP DEFAULT,
    ALTER COLUMN line_gross_amount DROP NOT NULL,
    ALTER COLUMN line_gross_amount DROP DEFAULT,
    ALTER COLUMN line_sales_amount DROP NOT NULL,
    ALTER COLUMN line_sales_amount DROP DEFAULT;

ALTER TABLE order_items DROP CONSTRAINT IF EXISTS ck_ecom_order_items_disc_pct;
ALTER TABLE order_items ADD CONSTRAINT ck_ecom_order_items_disc_pct CHECK (
    discount_pct IS NULL OR (discount_pct >= 0 AND discount_pct <= 1)
);

ALTER TABLE order_items DROP CONSTRAINT IF EXISTS ck_ecom_order_items_disc_amt;
ALTER TABLE order_items ADD CONSTRAINT ck_ecom_order_items_disc_amt CHECK (discount_amount IS NULL OR discount_amount >= 0);

ALTER TABLE order_items DROP CONSTRAINT IF EXISTS ck_ecom_order_items_gross_amt;
ALTER TABLE order_items ADD CONSTRAINT ck_ecom_order_items_gross_amt CHECK (line_gross_amount IS NULL OR line_gross_amount >= 0);

ALTER TABLE order_items DROP CONSTRAINT IF EXISTS ck_ecom_order_items_sales_amt;
ALTER TABLE order_items ADD CONSTRAINT ck_ecom_order_items_sales_amt CHECK (line_sales_amount IS NULL OR line_sales_amount >= 0);

-- Payments & Returns: remove implicit 0 DEFAULT on required monetary columns
ALTER TABLE payments ALTER COLUMN paid_amount DROP DEFAULT;
ALTER TABLE returns ALTER COLUMN refund_amount DROP DEFAULT;

-- ----------------------------------------------------------------------------
-- 3. Summary Tables: Qualifying/Cancelled Order Counts + Nullable Financials
--    + Non-Destructive Historical Backfill Staleness Marking
-- ----------------------------------------------------------------------------

-- 3A. daily_sales_summary
ALTER TABLE daily_sales_summary ADD COLUMN IF NOT EXISTS qualifying_orders INTEGER;
ALTER TABLE daily_sales_summary ADD COLUMN IF NOT EXISTS cancelled_orders INTEGER;

ALTER TABLE daily_sales_summary DROP CONSTRAINT IF EXISTS ck_daily_sum_qual_orders_nonneg;
ALTER TABLE daily_sales_summary ADD CONSTRAINT ck_daily_sum_qual_orders_nonneg CHECK (qualifying_orders IS NULL OR qualifying_orders >= 0);

ALTER TABLE daily_sales_summary DROP CONSTRAINT IF EXISTS ck_daily_sum_canc_orders_nonneg;
ALTER TABLE daily_sales_summary ADD CONSTRAINT ck_daily_sum_canc_orders_nonneg CHECK (cancelled_orders IS NULL OR cancelled_orders >= 0);

ALTER TABLE daily_sales_summary
    ALTER COLUMN gross_revenue DROP NOT NULL,
    ALTER COLUMN gross_revenue DROP DEFAULT,
    ALTER COLUMN total_discounts DROP NOT NULL,
    ALTER COLUMN total_discounts DROP DEFAULT,
    ALTER COLUMN net_revenue DROP NOT NULL,
    ALTER COLUMN net_revenue DROP DEFAULT,
    ALTER COLUMN tax_amount DROP NOT NULL,
    ALTER COLUMN tax_amount DROP DEFAULT,
    ALTER COLUMN shipping_amount DROP NOT NULL,
    ALTER COLUMN shipping_amount DROP DEFAULT,
    ALTER COLUMN refund_amount DROP NOT NULL,
    ALTER COLUMN refund_amount DROP DEFAULT,
    ALTER COLUMN net_revenue_after_refunds DROP NOT NULL,
    ALTER COLUMN net_revenue_after_refunds DROP DEFAULT,
    ALTER COLUMN total_cost DROP NOT NULL,
    ALTER COLUMN total_cost DROP DEFAULT,
    ALTER COLUMN gross_profit DROP NOT NULL,
    ALTER COLUMN gross_profit DROP DEFAULT,
    ALTER COLUMN net_profit DROP NOT NULL,
    ALTER COLUMN net_profit DROP DEFAULT,
    ALTER COLUMN avg_order_value DROP NOT NULL,
    ALTER COLUMN avg_order_value DROP DEFAULT;

ALTER TABLE daily_sales_summary DROP CONSTRAINT IF EXISTS ck_daily_sum_gross_nonneg;
ALTER TABLE daily_sales_summary ADD CONSTRAINT ck_daily_sum_gross_nonneg CHECK (gross_revenue IS NULL OR gross_revenue >= 0);

ALTER TABLE daily_sales_summary DROP CONSTRAINT IF EXISTS ck_daily_sum_disc_nonneg;
ALTER TABLE daily_sales_summary ADD CONSTRAINT ck_daily_sum_disc_nonneg CHECK (total_discounts IS NULL OR total_discounts >= 0);

ALTER TABLE daily_sales_summary DROP CONSTRAINT IF EXISTS ck_daily_sum_net_nonneg;
ALTER TABLE daily_sales_summary ADD CONSTRAINT ck_daily_sum_net_nonneg CHECK (net_revenue IS NULL OR net_revenue >= 0);

ALTER TABLE daily_sales_summary DROP CONSTRAINT IF EXISTS ck_daily_sum_tax_nonneg;
ALTER TABLE daily_sales_summary ADD CONSTRAINT ck_daily_sum_tax_nonneg CHECK (tax_amount IS NULL OR tax_amount >= 0);

ALTER TABLE daily_sales_summary DROP CONSTRAINT IF EXISTS ck_daily_sum_ship_nonneg;
ALTER TABLE daily_sales_summary ADD CONSTRAINT ck_daily_sum_ship_nonneg CHECK (shipping_amount IS NULL OR shipping_amount >= 0);

ALTER TABLE daily_sales_summary DROP CONSTRAINT IF EXISTS ck_daily_sum_refund_nonneg;
ALTER TABLE daily_sales_summary ADD CONSTRAINT ck_daily_sum_refund_nonneg CHECK (refund_amount IS NULL OR refund_amount >= 0);

ALTER TABLE daily_sales_summary DROP CONSTRAINT IF EXISTS ck_daily_sum_cost_nonneg;
ALTER TABLE daily_sales_summary ADD CONSTRAINT ck_daily_sum_cost_nonneg CHECK (total_cost IS NULL OR total_cost >= 0);

ALTER TABLE daily_sales_summary DROP CONSTRAINT IF EXISTS ck_daily_sum_aov_nonneg;
ALTER TABLE daily_sales_summary ADD CONSTRAINT ck_daily_sum_aov_nonneg CHECK (avg_order_value IS NULL OR avg_order_value >= 0);

-- 3B. weekly_sales_summary
ALTER TABLE weekly_sales_summary ADD COLUMN IF NOT EXISTS qualifying_orders INTEGER;
ALTER TABLE weekly_sales_summary ADD COLUMN IF NOT EXISTS cancelled_orders INTEGER;

ALTER TABLE weekly_sales_summary DROP CONSTRAINT IF EXISTS ck_weekly_sum_qual_orders_nonneg;
ALTER TABLE weekly_sales_summary ADD CONSTRAINT ck_weekly_sum_qual_orders_nonneg CHECK (qualifying_orders IS NULL OR qualifying_orders >= 0);

ALTER TABLE weekly_sales_summary DROP CONSTRAINT IF EXISTS ck_weekly_sum_canc_orders_nonneg;
ALTER TABLE weekly_sales_summary ADD CONSTRAINT ck_weekly_sum_canc_orders_nonneg CHECK (cancelled_orders IS NULL OR cancelled_orders >= 0);

ALTER TABLE weekly_sales_summary
    ALTER COLUMN gross_revenue DROP NOT NULL,
    ALTER COLUMN gross_revenue DROP DEFAULT,
    ALTER COLUMN total_discounts DROP NOT NULL,
    ALTER COLUMN total_discounts DROP DEFAULT,
    ALTER COLUMN net_revenue DROP NOT NULL,
    ALTER COLUMN net_revenue DROP DEFAULT,
    ALTER COLUMN tax_amount DROP NOT NULL,
    ALTER COLUMN tax_amount DROP DEFAULT,
    ALTER COLUMN shipping_amount DROP NOT NULL,
    ALTER COLUMN shipping_amount DROP DEFAULT,
    ALTER COLUMN refund_amount DROP NOT NULL,
    ALTER COLUMN refund_amount DROP DEFAULT,
    ALTER COLUMN net_revenue_after_refunds DROP NOT NULL,
    ALTER COLUMN net_revenue_after_refunds DROP DEFAULT,
    ALTER COLUMN total_cost DROP NOT NULL,
    ALTER COLUMN total_cost DROP DEFAULT,
    ALTER COLUMN gross_profit DROP NOT NULL,
    ALTER COLUMN gross_profit DROP DEFAULT,
    ALTER COLUMN net_profit DROP NOT NULL,
    ALTER COLUMN net_profit DROP DEFAULT,
    ALTER COLUMN avg_order_value DROP NOT NULL,
    ALTER COLUMN avg_order_value DROP DEFAULT;

ALTER TABLE weekly_sales_summary DROP CONSTRAINT IF EXISTS ck_weekly_sum_gross_nonneg;
ALTER TABLE weekly_sales_summary ADD CONSTRAINT ck_weekly_sum_gross_nonneg CHECK (gross_revenue IS NULL OR gross_revenue >= 0);

ALTER TABLE weekly_sales_summary DROP CONSTRAINT IF EXISTS ck_weekly_sum_disc_nonneg;
ALTER TABLE weekly_sales_summary ADD CONSTRAINT ck_weekly_sum_disc_nonneg CHECK (total_discounts IS NULL OR total_discounts >= 0);

ALTER TABLE weekly_sales_summary DROP CONSTRAINT IF EXISTS ck_weekly_sum_net_nonneg;
ALTER TABLE weekly_sales_summary ADD CONSTRAINT ck_weekly_sum_net_nonneg CHECK (net_revenue IS NULL OR net_revenue >= 0);

ALTER TABLE weekly_sales_summary DROP CONSTRAINT IF EXISTS ck_weekly_sum_tax_nonneg;
ALTER TABLE weekly_sales_summary ADD CONSTRAINT ck_weekly_sum_tax_nonneg CHECK (tax_amount IS NULL OR tax_amount >= 0);

ALTER TABLE weekly_sales_summary DROP CONSTRAINT IF EXISTS ck_weekly_sum_ship_nonneg;
ALTER TABLE weekly_sales_summary ADD CONSTRAINT ck_weekly_sum_ship_nonneg CHECK (shipping_amount IS NULL OR shipping_amount >= 0);

ALTER TABLE weekly_sales_summary DROP CONSTRAINT IF EXISTS ck_weekly_sum_refund_nonneg;
ALTER TABLE weekly_sales_summary ADD CONSTRAINT ck_weekly_sum_refund_nonneg CHECK (refund_amount IS NULL OR refund_amount >= 0);

ALTER TABLE weekly_sales_summary DROP CONSTRAINT IF EXISTS ck_weekly_sum_cost_nonneg;
ALTER TABLE weekly_sales_summary ADD CONSTRAINT ck_weekly_sum_cost_nonneg CHECK (total_cost IS NULL OR total_cost >= 0);

ALTER TABLE weekly_sales_summary DROP CONSTRAINT IF EXISTS ck_weekly_sum_aov_nonneg;
ALTER TABLE weekly_sales_summary ADD CONSTRAINT ck_weekly_sum_aov_nonneg CHECK (avg_order_value IS NULL OR avg_order_value >= 0);

-- 3C. monthly_sales_summary
ALTER TABLE monthly_sales_summary ADD COLUMN IF NOT EXISTS qualifying_orders INTEGER;
ALTER TABLE monthly_sales_summary ADD COLUMN IF NOT EXISTS cancelled_orders INTEGER;

ALTER TABLE monthly_sales_summary DROP CONSTRAINT IF EXISTS ck_monthly_sum_qual_orders_nonneg;
ALTER TABLE monthly_sales_summary ADD CONSTRAINT ck_monthly_sum_qual_orders_nonneg CHECK (qualifying_orders IS NULL OR qualifying_orders >= 0);

ALTER TABLE monthly_sales_summary DROP CONSTRAINT IF EXISTS ck_monthly_sum_canc_orders_nonneg;
ALTER TABLE monthly_sales_summary ADD CONSTRAINT ck_monthly_sum_canc_orders_nonneg CHECK (cancelled_orders IS NULL OR cancelled_orders >= 0);

ALTER TABLE monthly_sales_summary
    ALTER COLUMN gross_revenue DROP NOT NULL,
    ALTER COLUMN gross_revenue DROP DEFAULT,
    ALTER COLUMN total_discounts DROP NOT NULL,
    ALTER COLUMN total_discounts DROP DEFAULT,
    ALTER COLUMN net_revenue DROP NOT NULL,
    ALTER COLUMN net_revenue DROP DEFAULT,
    ALTER COLUMN tax_amount DROP NOT NULL,
    ALTER COLUMN tax_amount DROP DEFAULT,
    ALTER COLUMN shipping_amount DROP NOT NULL,
    ALTER COLUMN shipping_amount DROP DEFAULT,
    ALTER COLUMN refund_amount DROP NOT NULL,
    ALTER COLUMN refund_amount DROP DEFAULT,
    ALTER COLUMN net_revenue_after_refunds DROP NOT NULL,
    ALTER COLUMN net_revenue_after_refunds DROP DEFAULT,
    ALTER COLUMN total_cost DROP NOT NULL,
    ALTER COLUMN total_cost DROP DEFAULT,
    ALTER COLUMN gross_profit DROP NOT NULL,
    ALTER COLUMN gross_profit DROP DEFAULT,
    ALTER COLUMN net_profit DROP NOT NULL,
    ALTER COLUMN net_profit DROP DEFAULT,
    ALTER COLUMN avg_order_value DROP NOT NULL,
    ALTER COLUMN avg_order_value DROP DEFAULT;

ALTER TABLE monthly_sales_summary DROP CONSTRAINT IF EXISTS ck_monthly_sum_gross_nonneg;
ALTER TABLE monthly_sales_summary ADD CONSTRAINT ck_monthly_sum_gross_nonneg CHECK (gross_revenue IS NULL OR gross_revenue >= 0);

ALTER TABLE monthly_sales_summary DROP CONSTRAINT IF EXISTS ck_monthly_sum_disc_nonneg;
ALTER TABLE monthly_sales_summary ADD CONSTRAINT ck_monthly_sum_disc_nonneg CHECK (total_discounts IS NULL OR total_discounts >= 0);

ALTER TABLE monthly_sales_summary DROP CONSTRAINT IF EXISTS ck_monthly_sum_net_nonneg;
ALTER TABLE monthly_sales_summary ADD CONSTRAINT ck_monthly_sum_net_nonneg CHECK (net_revenue IS NULL OR net_revenue >= 0);

ALTER TABLE monthly_sales_summary DROP CONSTRAINT IF EXISTS ck_monthly_sum_tax_nonneg;
ALTER TABLE monthly_sales_summary ADD CONSTRAINT ck_monthly_sum_tax_nonneg CHECK (tax_amount IS NULL OR tax_amount >= 0);

ALTER TABLE monthly_sales_summary DROP CONSTRAINT IF EXISTS ck_monthly_sum_ship_nonneg;
ALTER TABLE monthly_sales_summary ADD CONSTRAINT ck_monthly_sum_ship_nonneg CHECK (shipping_amount IS NULL OR shipping_amount >= 0);

ALTER TABLE monthly_sales_summary DROP CONSTRAINT IF EXISTS ck_monthly_sum_refund_nonneg;
ALTER TABLE monthly_sales_summary ADD CONSTRAINT ck_monthly_sum_refund_nonneg CHECK (refund_amount IS NULL OR refund_amount >= 0);

ALTER TABLE monthly_sales_summary DROP CONSTRAINT IF EXISTS ck_monthly_sum_cost_nonneg;
ALTER TABLE monthly_sales_summary ADD CONSTRAINT ck_monthly_sum_cost_nonneg CHECK (total_cost IS NULL OR total_cost >= 0);

ALTER TABLE monthly_sales_summary DROP CONSTRAINT IF EXISTS ck_monthly_sum_aov_nonneg;
ALTER TABLE monthly_sales_summary ADD CONSTRAINT ck_monthly_sum_aov_nonneg CHECK (avg_order_value IS NULL OR avg_order_value >= 0);

-- Non-destructive staleness flag on un-backfilled pre-014 summary rows
UPDATE daily_sales_summary SET is_stale = TRUE WHERE qualifying_orders IS NULL;
UPDATE weekly_sales_summary SET is_stale = TRUE WHERE qualifying_orders IS NULL;
UPDATE monthly_sales_summary SET is_stale = TRUE WHERE qualifying_orders IS NULL;

-- ----------------------------------------------------------------------------
-- 4. Report History: Lifecycle State Machine, Fingerprint & Concurrency Guards
-- ----------------------------------------------------------------------------
ALTER TABLE report_history ADD COLUMN IF NOT EXISTS idempotency_key VARCHAR(180);
ALTER TABLE report_history ADD COLUMN IF NOT EXISTS input_fingerprint VARCHAR(64);
ALTER TABLE report_history ADD COLUMN IF NOT EXISTS source_recalculation_version INTEGER;

ALTER TABLE report_history DROP CONSTRAINT IF EXISTS uq_report_hist_idempotency_key;
ALTER TABLE report_history ADD CONSTRAINT uq_report_hist_idempotency_key UNIQUE (idempotency_key);

ALTER TABLE report_history DROP CONSTRAINT IF EXISTS ck_report_hist_status;
ALTER TABLE report_history ADD CONSTRAINT ck_report_hist_status CHECK (
    status IN ('pending', 'generating', 'completed', 'failed')
);

ALTER TABLE report_history DROP CONSTRAINT IF EXISTS ck_report_hist_fingerprint_len;
ALTER TABLE report_history ADD CONSTRAINT ck_report_hist_fingerprint_len CHECK (
    input_fingerprint IS NULL OR length(input_fingerprint) = 64
);

ALTER TABLE report_history DROP CONSTRAINT IF EXISTS ck_report_hist_fingerprint_hex;
ALTER TABLE report_history ADD CONSTRAINT ck_report_hist_fingerprint_hex CHECK (
    input_fingerprint IS NULL OR input_fingerprint ~ '^[0-9a-f]{64}$'
);

ALTER TABLE report_history DROP CONSTRAINT IF EXISTS ck_report_hist_src_recalc_pos;
ALTER TABLE report_history ADD CONSTRAINT ck_report_hist_src_recalc_pos CHECK (
    source_recalculation_version IS NULL OR source_recalculation_version >= 1
);

CREATE UNIQUE INDEX IF NOT EXISTS ux_report_hist_one_latest_completed
    ON report_history (report_type, period_key, currency)
    WHERE is_latest = TRUE AND status = 'completed';

CREATE UNIQUE INDEX IF NOT EXISTS ux_report_hist_one_inflight
    ON report_history (report_type, period_key, currency)
    WHERE status IN ('pending', 'generating');

COMMIT;
