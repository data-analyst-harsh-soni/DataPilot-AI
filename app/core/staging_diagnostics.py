from __future__ import annotations

import json
import os
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlparse

from dotenv import dotenv_values
import psycopg
from psycopg import sql


_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_EXPECTED_STAGING_DB = "neondb"

_EXPECTED_TABLES_BY_MIGRATION: dict[str, set[str]] = {
    "000_baseline_core_tables.sql": {"quality_runs", "dataops_runs"},
    "001_phase7_4_approval_tables.sql": {
        "recommendation_approvals",
        "approval_audit_logs",
    },
    "002_phase7_5_audit_immutability_trigger.sql": set(),
    "003_phase8_4_remediation_plan_approvals.sql": {
        "remediation_plan_approvals",
        "remediation_plan_approval_audit_logs",
    },
    "004_phase8_5_remediation_execution.sql": {
        "remediation_executions",
        "remediation_execution_audit_logs",
    },
    "005_phase8_6_remediation_recovery.sql": {
        "remediation_artifact_lifecycle_audit_logs",
    },
    "006_phase9_2_monitoring_indexes.sql": set(),
    "007_phase9_3_background_jobs.sql": {
        "scheduled_jobs",
        "background_jobs",
        "background_job_events",
        "worker_heartbeats",
        "scheduler_leader_locks",
    },
    "008_phase9_4_notifications.sql": {
        "alert_rules",
        "notifications",
        "notification_deliveries",
        "notification_audit_logs",
    },
    "009_phase9_5_artifact_storage.sql": {
        "artifact_retention_policies",
        "artifact_registry",
        "artifact_storage_audit_logs",
    },
    "010_phase10_users_auth.sql": {
        "users",
    },
    "011_phase10_auth_hardening.sql": {
        "revoked_tokens",
        "login_throttle_states",
    },
    "012_phase11_data_platform_bi.sql": {
        "datasets",
        "ingestion_batches",
        "dataset_records",
        "quarantined_records",
        "cleaning_rules",
        "cleaning_logs",
        "daily_insights",
        "saved_chart_configs",
    },
    "013_phase12_ecommerce_canonical.sql": {
        "schema_mapping_profiles",
        "ecom_sync_runs",
        "ingestion_file_history",
        "ingestion_row_errors",
        "data_quality_results",
        "categories",
        "customers",
        "products",
        "orders",
        "inventory",
        "product_reviews",
        "order_items",
        "payments",
        "shipments",
        "returns",
        "daily_sales_summary",
        "weekly_sales_summary",
        "monthly_sales_summary",
        "report_history",
    },
    "014_phase12_phase5_analytics_hardening.sql": {
        "returns_feed_coverages",
    },
    "015_phase12_phase6_analytics_and_charts.sql": {
        "ecom_migration_quarantine",
        "ecom_canonical_epochs",
        "ecom_dataset_snapshots",
        "scheduled_sync_files",
    },
}

_EXPECTED_POST_011_SCHEMA: dict[str, int] = {
    "public_table_count": 24,
    "index_count": 208,
    "constraint_count": 365,
    "foreign_key_count": 28,
    "audit_triggers": 12,
}

_EXPECTED_POST_012_SCHEMA: dict[str, int] = {
    "public_table_count": 32,
    "index_count": 243,
    "constraint_count": 519,
    "foreign_key_count": 41,
    "audit_triggers": 12,
}

_EXPECTED_POST_013_SCHEMA: dict[str, int] = {
    "public_table_count": 51,
    "index_count": 335,
    "constraint_count": 1037,
    "foreign_key_count": 90,
    "audit_triggers": 12,
}

_EXPECTED_POST_014_SCHEMA: dict[str, int] = {
    "public_table_count": 52,
    "index_count": 343,
    "constraint_count": 1026,
    "foreign_key_count": 93,
    "audit_triggers": 12,
}

_EXPECTED_POST_015_SCHEMA: dict[str, int] = {
    "public_table_count": 56,
    "index_count": 359,
    "constraint_count": 1082,
    "foreign_key_count": 99,
    "audit_triggers": 12,
}

_EXPECTED_USERS_010_COLUMNS = {
    "id",
    "username",
    "email",
    "password_hash",
    "role",
    "is_active",
    "is_bootstrap_admin",
    "created_at",
    "updated_at",
}

_EXPECTED_USERS_011_COLUMNS = {
    "token_version",
    "password_changed_at",
}

_EXPECTED_011_CONSTRAINTS: dict[str, set[str]] = {
    "users": {"ck_users_token_version_positive"},
    "revoked_tokens": {
        "ck_revoked_tokens_hash_len",
        "ck_revoked_tokens_hash_hex",
        "ck_revoked_tokens_reason",
    },
    "login_throttle_states": {
        "ck_login_throttle_hash_len",
        "ck_login_throttle_hash_hex",
        "ck_login_throttle_failure_count_nonneg",
    },
}

_EXPECTED_011_INDEXES = {
    "revoked_tokens_token_hash_key",
    "ix_revoked_tokens_expires_at",
    "ix_revoked_tokens_user_id",
    "ix_login_throttle_states_locked_until",
}

_EXPECTED_012_CONSTRAINTS: dict[str, set[str]] = {
    "datasets": {"ck_datasets_row_count_nonneg", "ck_datasets_col_count_nonneg"},
    "ingestion_batches": {
        "ck_ingestion_batches_status",
        "ck_ingestion_batches_sha_len",
        "ck_ingestion_batches_sha_hex",
    },
    "dataset_records": {"ck_dataset_records_row_index_nonneg"},
    "quarantined_records": {"ck_quarantined_records_row_index_nonneg", "ck_quarantined_records_severity"},
    "cleaning_rules": {"ck_cleaning_rules_type", "ck_cleaning_rules_mode"},
    "cleaning_logs": {"ck_cleaning_logs_action_status"},
    "daily_insights": {"ck_daily_insights_severity"},
    "saved_chart_configs": {
        "ck_saved_charts_chart_type",
        "ck_saved_charts_aggregation",
        "ck_saved_charts_limit_rows",
    },
}

_EXPECTED_012_INDEXES = {
    "ix_datasets_name",
    "ix_ingestion_batches_ds_sha256",
    "ix_dataset_records_ds_date",
    "ix_quarantined_records_batch_id",
    "ix_cleaning_rules_enabled_mode",
    "ix_cleaning_logs_batch_id",
    "ix_daily_insights_ds_report_date",
    "ix_saved_chart_configs_pinned",
}

_EXPECTED_013_CONSTRAINTS: dict[str, set[str]] = {
    "schema_mapping_profiles": {
        "ck_schema_mapping_profiles_entity",
        "ck_schema_mapping_profiles_sig_len",
        "ck_schema_mapping_profiles_sig_hex",
    },
    "ecom_sync_runs": {
        "ck_ecom_sync_runs_source_type",
        "ck_ecom_sync_runs_ingest_mode",
        "ck_ecom_sync_runs_status",
        "ck_ecom_sync_runs_sha_hex",
    },
    "ingestion_file_history": {
        "ck_ingest_file_hist_entity",
        "ck_ingest_file_hist_sha_len",
        "ck_ingest_file_hist_sha_hex",
        "ck_ingest_file_hist_status",
    },
    "ingestion_row_errors": {"ck_ingest_row_err_row_nonneg", "ck_ingest_row_err_stage"},
    "data_quality_results": {"ck_dq_results_completeness", "ck_dq_results_overall"},
    "categories": {"ck_ecom_categories_hash_hex"},
    "customers": {"ck_ecom_customers_age", "ck_ecom_customers_hash_hex"},
    "products": {"ck_ecom_products_currency_iso", "ck_ecom_products_hash_hex"},
    "orders": {"ck_ecom_orders_currency_iso", "ck_ecom_orders_subtotal_nonneg", "ck_ecom_orders_hash_hex"},
    "inventory": {"uq_inventory_product_warehouse", "ck_ecom_inventory_currency_iso", "ck_ecom_inventory_hash_hex"},
    "product_reviews": {"ck_ecom_reviews_rating_range", "ck_ecom_reviews_hash_hex"},
    "order_items": {
        "uq_order_items_order_product_line",
        "ck_ecom_order_items_qty_pos",
        "ck_ecom_order_items_disc_pct",
        "ck_ecom_order_items_currency_iso",
        "ck_ecom_order_items_hash_hex",
    },
    "payments": {"ck_ecom_payments_txn_ref_valid", "ck_ecom_payments_currency_iso", "ck_ecom_payments_hash_hex"},
    "shipments": {"ck_ecom_shipments_currency_iso", "ck_ecom_shipments_hash_hex"},
    "returns": {"ck_ecom_returns_qty_pos", "ck_ecom_returns_currency_iso", "ck_ecom_returns_hash_hex"},
    "daily_sales_summary": {"uq_daily_sales_summary_date_cur", "ck_daily_sum_currency_iso"},
    "weekly_sales_summary": {
        "uq_weekly_sales_summary_week_cur",
        "ck_weekly_sum_monday",
        "ck_weekly_sum_currency_iso",
    },
    "monthly_sales_summary": {
        "uq_monthly_sales_summary_mon_cur",
        "ck_monthly_sum_key_fmt",
        "ck_monthly_sum_currency_iso",
    },
    "report_history": {"uq_report_hist_type_per_cur_ver", "ck_report_hist_type", "ck_report_hist_currency_iso"},
}

_EXPECTED_014_CONSTRAINTS: dict[str, set[str]] = {
    "returns_feed_coverages": {
        "ck_rfc_currency_len",
        "ck_rfc_currency_iso",
        "ck_rfc_date_order",
        "ck_rfc_attestation_type",
        "ck_rfc_authoritative_match",
    },
    "report_history": {
        "uq_report_hist_idempotency_key",
        "ck_report_hist_fingerprint_len",
        "ck_report_hist_fingerprint_hex",
        "ck_report_hist_src_recalc_pos",
    },
    "daily_sales_summary": {"ck_daily_sum_qual_orders_nonneg", "ck_daily_sum_canc_orders_nonneg"},
    "weekly_sales_summary": {"ck_weekly_sum_qual_orders_nonneg", "ck_weekly_sum_canc_orders_nonneg"},
    "monthly_sales_summary": {"ck_monthly_sum_qual_orders_nonneg", "ck_monthly_sum_canc_orders_nonneg"},
}

_EXPECTED_015_CONSTRAINTS: dict[str, set[str]] = {
    "saved_chart_configs": {
        "ck_saved_charts_source_kind",
        "ck_saved_charts_source_binding",
        "ck_saved_charts_currency_len",
        "ck_saved_charts_currency_iso",
    },
    "ecom_canonical_epochs": {
        "ck_ecom_epochs_currency_len",
        "ck_ecom_epochs_currency_iso",
        "ck_ecom_epochs_mut_pos",
        "ck_ecom_epochs_recalc_nonneg",
    },
    "ecom_dataset_snapshots": {
        "ck_ecom_snapshots_status",
        "ck_ecom_snapshots_conf_len",
        "ck_ecom_snapshots_conf_hex",
    },
    "scheduled_sync_files": {
        "uq_scheduled_sync_files_path_hash",
        "ck_sched_sync_files_sha_len",
        "ck_sched_sync_files_sha_hex",
        "ck_sched_sync_files_size_nonneg",
        "ck_sched_sync_files_status",
        "ck_sched_sync_files_att_nonneg",
    },
}

_EXPECTED_015_INDEXES = {
    "ix_saved_chart_configs_source_kind",
    "ix_ecom_mig_quar_table_ts",
    "ux_ecom_shipments_order_tracking_norm",
    "ux_ecom_dataset_snapshots_single_active",
    "ix_ecom_dataset_snapshots_status_created",
    "uq_scheduled_sync_files_path_hash",
    "ix_scheduled_sync_files_status_disc",
    "ix_scheduled_sync_files_schedule",
    "ix_ecom_orders_cur_date_status",
    "ix_ecom_orders_cust_cur_date",
    "ix_ecom_returns_cur_status_res",
    "ix_ecom_shipments_order_status",
}

_EXPECTED_SAVED_CHART_015_COLUMNS = {
    "source_kind",
    "canonical_metric_id",
    "default_currency",
    "query_options",
}

_EXPECTED_014_INDEXES = {
    "ix_returns_feed_cov_cur_dates",
    "ix_returns_feed_cov_sync_run",
    "ix_returns_feed_cov_auth",
    "ux_report_hist_one_latest_completed",
    "ux_report_hist_one_inflight",
}

_EXPECTED_013_INDEXES = {
    "ix_schema_mapping_profiles_entity",
    "ix_ecom_sync_runs_status",
    "ix_ingest_file_hist_entity_sha",
    "ix_ingest_row_err_file_row",
    "ix_dq_results_sync_run",
    "ix_ecom_categories_name",
    "ix_ecom_customers_region_state",
    "ix_ecom_products_category_id",
    "ix_ecom_orders_date_currency",
    "ix_ecom_inventory_product_id",
    "ix_ecom_reviews_product_id",
    "ix_ecom_order_items_order_id",
    "ix_ecom_payments_order_id",
    "ix_ecom_shipments_order_id",
    "ix_ecom_returns_order_id",
    "ix_daily_sales_summary_date",
    "ix_weekly_sales_summary_week_start",
    "ix_monthly_sales_summary_month_key",
    "ix_report_history_type_period",
}

_EXPECTED_IMMUTABLE_AUDIT_TABLES = (
    "approval_audit_logs",
    "remediation_plan_approval_audit_logs",
    "remediation_execution_audit_logs",
    "remediation_artifact_lifecycle_audit_logs",
    "notification_audit_logs",
    "artifact_storage_audit_logs",
)


def sanitize_target_identity(url_str: str | None) -> dict[str, Any]:
    """Extract only safe host/port/database fields; never expose username, password, query, or full URL."""
    if not url_str or not str(url_str).strip():
        return {"present": False, "host": None, "port": None, "database": None}
    normalized = str(url_str).strip().replace("postgresql+psycopg://", "postgresql://", 1)
    parsed = urlparse(normalized)
    return {
        "present": True,
        "host": parsed.hostname,
        "port": parsed.port or 5432,
        "database": parsed.path.lstrip("/") or None,
    }


def _sanitize_error_message(exc: Exception) -> tuple[str, str]:
    raw = str(exc)
    cleaned = re.sub(r"postgresql(?:\+\w+)?://[^\s'\"]+", "[REDACTED_URL]", raw)
    cleaned = re.sub(r"user\s+'[^']+'", "user '[REDACTED_USER]'", cleaned)
    low = raw.lower()
    lines = [ln.strip() for ln in cleaned.splitlines() if ln.strip()]
    summary = " | ".join(lines[:3])[:300]
    if "password authentication failed" in low or "authentication failed" in low:
        auth_lines = [ln for ln in lines if "authentication failed" in ln.lower()]
        summary = (auth_lines[0] if auth_lines else summary)[:300]
        return "authentication_failed", summary
    if "timeout" in low or "timed out" in low:
        return "network_timeout", summary
    if "getaddrinfo failed" in low or "could not translate host name" in low:
        return "network_or_dns_error", summary
    return "connection_error", summary


def diagnose_staging_configuration(*, env_path: Path | None = None, connect: bool = True) -> dict[str, Any]:
    """Read-only diagnostic of STAGING_DATABASE_URL presence, distinctness, connectivity, and 000..011 schema."""
    dotenv_file = env_path or (_PROJECT_ROOT / ".env")
    env_map = dotenv_values(dotenv_file) if dotenv_file.exists() else {}

    # Resolve staging strictly from STAGING_DATABASE_URL (never fall back to or connect to DATABASE_URL).
    # Parse production host/db identity in memory strictly to guard against accidental target equality.
    staging_url = (os.getenv("STAGING_DATABASE_URL") or env_map.get("STAGING_DATABASE_URL") or "").strip()
    _prod_url_host_guard = (env_map.get("DATABASE_URL") or os.getenv("DATABASE_URL") or "").strip()

    staging_id = sanitize_target_identity(staging_url)
    prod_id = sanitize_target_identity(_prod_url_host_guard)
    del _prod_url_host_guard

    distinct_from_prod = (
        bool(staging_id["present"])
        and (
            not prod_id["present"]
            or staging_id.get("host") != prod_id.get("host")
            or staging_id.get("database") != prod_id.get("database")
        )
    )

    result: dict[str, Any] = {
        "variable": "STAGING_DATABASE_URL",
        "present": staging_id["present"],
        "sanitized_host": staging_id["host"],
        "port": staging_id["port"],
        "expected_database": _EXPECTED_STAGING_DB,
        "configured_database": staging_id["database"],
        "distinct_from_production": distinct_from_prod,
        "connection_attempted": False,
        "connection_succeeded": False,
        "error_category": None,
        "error_summary": None,
        "postgres_version": None,
        "connected_database": None,
        "schema": None,
        "ssl_in_use": None,
        "migration_status": {},
        "public_table_count": 0,
        "index_count": 0,
        "constraint_count": 0,
        "foreign_key_count": 0,
        "audit_triggers": [],
        "users_phase2_columns": [],
        "expected_post_011_schema": dict(_EXPECTED_POST_011_SCHEMA),
        "expected_post_012_schema": dict(_EXPECTED_POST_012_SCHEMA),
        "expected_post_013_schema": dict(_EXPECTED_POST_013_SCHEMA),
        "expected_post_014_schema": dict(_EXPECTED_POST_014_SCHEMA),
        "expected_post_015_schema": dict(_EXPECTED_POST_015_SCHEMA),
        "table_row_counts": {},
    }

    if not staging_id["present"]:
        result["error_category"] = "missing_env_var"
        result["error_summary"] = "STAGING_DATABASE_URL is not set."
        return result

    if not distinct_from_prod:
        result["error_category"] = "target_mismatch"
        result["error_summary"] = (
            "Safety abort: STAGING_DATABASE_URL host/database matches DATABASE_URL."
        )
        return result

    if staging_id["database"] != _EXPECTED_STAGING_DB:
        result["error_category"] = "target_mismatch"
        result["error_summary"] = (
            f"Safety abort: expected database {_EXPECTED_STAGING_DB!r}, got {staging_id['database']!r}."
        )
        return result

    if not connect:
        return result

    conn_str = staging_url.replace("postgresql+psycopg://", "postgresql://", 1)
    result["connection_attempted"] = True
    try:
        with psycopg.connect(conn_str, connect_timeout=30) as conn:
            conn.autocommit = False
            conn.execute("BEGIN TRANSACTION READ ONLY")
            try:
                ver_row = conn.execute(
                    "SELECT version(), current_database(), current_schema()"
                ).fetchone()
                connected_db = ver_row[1] if ver_row else None
                if connected_db != _EXPECTED_STAGING_DB:
                    conn.rollback()
                    result["error_category"] = "target_mismatch"
                    result["error_summary"] = (
                        f"Connected database {connected_db!r} != {_EXPECTED_STAGING_DB!r}."
                    )
                    return result

                tables = [
                    r[0]
                    for r in conn.execute(
                        "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename"
                    ).fetchall()
                ]
                indexes = [
                    {"table": r[0], "index": r[1]}
                    for r in conn.execute(
                        "SELECT tablename, indexname FROM pg_indexes WHERE schemaname = 'public' ORDER BY tablename, indexname"
                    ).fetchall()
                ]
                triggers = [
                    {"table": r[0], "trigger": r[1], "timing": r[2], "event": r[3]}
                    for r in conn.execute(
                        "SELECT event_object_table, trigger_name, action_timing, event_manipulation "
                        "FROM information_schema.triggers WHERE trigger_schema = 'public' "
                        "ORDER BY event_object_table, trigger_name"
                    ).fetchall()
                ]
                constraints = [
                    {"table": r[0], "name": r[1], "type": r[2]}
                    for r in conn.execute(
                        "SELECT table_name, constraint_name, constraint_type "
                        "FROM information_schema.table_constraints "
                        "WHERE constraint_schema = 'public' "
                        "ORDER BY table_name, constraint_name"
                    ).fetchall()
                ]
                user_columns = {
                    r[0]
                    for r in conn.execute(
                        "SELECT column_name FROM information_schema.columns "
                        "WHERE table_schema = 'public' AND table_name = 'users'"
                    ).fetchall()
                }
                saved_chart_cols = {
                    r[0]: r[1]
                    for r in conn.execute(
                        "SELECT column_name, is_nullable FROM information_schema.columns "
                        "WHERE table_schema = 'public' AND table_name = 'saved_chart_configs'"
                    ).fetchall()
                }
                row_counts = {}
                for tbl in tables:
                    cnt = conn.execute(
                        sql.SQL("SELECT COUNT(*) FROM {}.{}").format(
                            sql.Identifier("public"),
                            sql.Identifier(tbl),
                        )
                    ).fetchone()[0]
                    row_counts[tbl] = int(cnt)
            finally:
                conn.rollback()

            result["connection_succeeded"] = True
            result["postgres_version"] = ver_row[0] if ver_row else None
            result["connected_database"] = connected_db
            result["schema"] = ver_row[2] if ver_row else None
            result["ssl_in_use"] = bool(conn.pgconn.ssl_in_use)
    except Exception as exc:
        err_cat, err_msg = _sanitize_error_message(exc)
        result["error_category"] = err_cat
        result["error_summary"] = err_msg
        return result

    table_set = set(tables)
    trigger_names = {t["trigger"] for t in triggers}
    index_names = {i["index"] for i in indexes}
    constraints_by_table: dict[str, set[str]] = {}
    for con in constraints:
        constraints_by_table.setdefault(con["table"], set()).add(con["name"])
    fk_count = sum(1 for c in constraints if c["type"] == "FOREIGN KEY")

    mig_status: dict[str, str] = {}
    for mig, req_tables in _EXPECTED_TABLES_BY_MIGRATION.items():
        if mig == "002_phase7_5_audit_immutability_trigger.sql":
            ok = "trg_approval_audit_logs_immutable" in trigger_names
        elif mig == "006_phase9_2_monitoring_indexes.sql":
            ok = {
                "ix_dataops_runs_status_started_at",
                "ix_dataops_runs_dataset_started_at",
                "ix_dataops_runs_started_at",
            }.issubset(index_names)
        elif mig == "005_phase8_6_remediation_recovery.sql":
            ok = req_tables.issubset(table_set) and "trg_rem_lifecycle_audit_logs_immutable" in trigger_names
        elif mig == "010_phase10_users_auth.sql":
            ok = (
                req_tables.issubset(table_set)
                and _EXPECTED_USERS_010_COLUMNS.issubset(user_columns)
                and "uq_users_single_bootstrap_admin" in index_names
            )
        elif mig == "011_phase10_auth_hardening.sql":
            has_revoked_fk = any(
                c["table"] == "revoked_tokens" and c["type"] == "FOREIGN KEY"
                for c in constraints
            )
            has_checks = all(
                req_cons.issubset(constraints_by_table.get(tbl_name, set()))
                for tbl_name, req_cons in _EXPECTED_011_CONSTRAINTS.items()
            )
            ok = (
                req_tables.issubset(table_set)
                and _EXPECTED_USERS_011_COLUMNS.issubset(user_columns)
                and _EXPECTED_011_INDEXES.issubset(index_names)
                and has_checks
                and has_revoked_fk
            )
        elif mig == "012_phase11_data_platform_bi.sql":
            has_checks = all(
                req_cons.issubset(constraints_by_table.get(tbl_name, set()))
                for tbl_name, req_cons in _EXPECTED_012_CONSTRAINTS.items()
            )
            ok = (
                req_tables.issubset(table_set)
                and _EXPECTED_012_INDEXES.issubset(index_names)
                and has_checks
                and sum(1 for c in constraints if c["type"] == "FOREIGN KEY" and c["table"] in req_tables) >= 13
            )
        elif mig == "013_phase12_ecommerce_canonical.sql":
            has_checks = all(
                req_cons.issubset(constraints_by_table.get(tbl_name, set()))
                for tbl_name, req_cons in _EXPECTED_013_CONSTRAINTS.items()
            )
            ok = (
                req_tables.issubset(table_set)
                and _EXPECTED_013_INDEXES.issubset(index_names)
                and has_checks
                and sum(1 for c in constraints if c["type"] == "FOREIGN KEY" and c["table"] in req_tables) >= 49
            )
        elif mig == "014_phase12_phase5_analytics_hardening.sql":
            has_checks = all(
                req_cons.issubset(constraints_by_table.get(tbl_name, set()))
                for tbl_name, req_cons in _EXPECTED_014_CONSTRAINTS.items()
            )
            ok = (
                req_tables.issubset(table_set)
                and _EXPECTED_014_INDEXES.issubset(index_names)
                and has_checks
                and sum(1 for c in constraints if c["type"] == "FOREIGN KEY" and c["table"] in req_tables) >= 3
            )
        elif mig == "015_phase12_phase6_analytics_and_charts.sql":
            has_checks = all(
                req_cons.issubset(constraints_by_table.get(tbl_name, set()))
                for tbl_name, req_cons in _EXPECTED_015_CONSTRAINTS.items()
            )
            ok = (
                req_tables.issubset(table_set)
                and _EXPECTED_SAVED_CHART_015_COLUMNS.issubset(saved_chart_cols.keys())
                and saved_chart_cols.get("dataset_id") == "YES"
                and _EXPECTED_015_INDEXES.issubset(index_names)
                and has_checks
                and sum(1 for c in constraints if c["type"] == "FOREIGN KEY" and c["table"] in req_tables) >= 6
            )
        else:
            ok = req_tables.issubset(table_set)
        mig_status[mig] = "APPLIED" if ok else "PENDING"

    audit_trgs = [t for t in triggers if t["table"] in _EXPECTED_IMMUTABLE_AUDIT_TABLES]

    result.update(
        {
            "migration_status": mig_status,
            "public_table_count": len(tables),
            "public_tables": tables,
            "index_count": len(indexes),
            "constraint_count": len(constraints),
            "foreign_key_count": fk_count,
            "audit_triggers": audit_trgs,
            "users_phase2_columns": sorted(c for c in _EXPECTED_USERS_011_COLUMNS if c in user_columns),
            "table_row_counts": row_counts,
        }
    )
    return result


def main() -> int:
    diag = diagnose_staging_configuration(connect=True)
    print(json.dumps(diag, indent=2))
    return 0 if diag["connection_succeeded"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
