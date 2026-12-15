from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
import os
import sys

from sqlalchemy import create_engine, func, select, table, text
from sqlalchemy.engine import Connection, Engine


BASELINE_SQL_PATH = (
    Path(__file__).resolve().parents[2]
    / "migrations"
    / "baseline"
    / "000_baseline_core_tables.sql"
)


class BaselineBootstrapError(RuntimeError):
    """Raised when existing database tables are incompatible with DataPilot AI baseline schema."""


_EXPECTED_SCHEMA: dict[str, dict[str, dict[str, Any]]] = {
    "quality_runs": {
        "id": {"types": {"integer", "bigint"}, "nullable": False},
        "dataset": {"types": {"character varying", "text"}, "nullable": False},
        "total_records": {"types": {"integer", "bigint"}, "nullable": False},
        "valid_records": {"types": {"integer", "bigint"}, "nullable": False},
        "invalid_records": {"types": {"integer", "bigint"}, "nullable": False},
        "quality_score": {"types": {"double precision", "real", "numeric"}, "nullable": False},
        "issues": {"types": {"jsonb", "json"}, "nullable": False},
        "created_at": {"types": {"timestamp with time zone"}, "nullable": False},
    },
    "dataops_runs": {
        "id": {"types": {"integer", "bigint"}, "nullable": False},
        "run_id": {"types": {"character varying", "text"}, "nullable": False},
        "dataset": {"types": {"character varying", "text"}, "nullable": False},
        "status": {"types": {"character varying", "text"}, "nullable": False},
        "stages": {"types": {"jsonb", "json"}, "nullable": False},
        "result": {"types": {"jsonb", "json"}, "nullable": True},
        "error": {"types": {"text", "character varying"}, "nullable": True},
        "started_at": {"types": {"timestamp with time zone"}, "nullable": False},
        "completed_at": {"types": {"timestamp with time zone"}, "nullable": True},
        "duration_ms": {"types": {"double precision", "real", "numeric"}, "nullable": True},
    },
}


def _fetch_table_metadata(conn: Connection, schema: str = "public") -> dict[str, Any]:
    tables_rows = conn.execute(
        text(
            """
            SELECT table_name
            FROM information_schema.tables
            WHERE table_schema = :schema
              AND table_name IN ('quality_runs', 'dataops_runs')
            """
        ),
        {"schema": schema},
    ).fetchall()
    existing_tables = sorted(row[0] for row in tables_rows)

    columns_by_table: dict[str, dict[str, dict[str, Any]]] = {}
    col_rows = conn.execute(
        text(
            """
            SELECT table_name, column_name, data_type, is_nullable, character_maximum_length
            FROM information_schema.columns
            WHERE table_schema = :schema
              AND table_name IN ('quality_runs', 'dataops_runs')
            ORDER BY table_name, ordinal_position
            """
        ),
        {"schema": schema},
    ).fetchall()
    for tbl, col, dtype, nullable_raw, max_len in col_rows:
        columns_by_table.setdefault(tbl, {})[col] = {
            "data_type": str(dtype).lower(),
            "nullable": str(nullable_raw).upper() == "YES",
            "max_length": max_len,
        }

    pk_rows = conn.execute(
        text(
            """
            SELECT tc.table_name, kcu.column_name
            FROM information_schema.table_constraints tc
            JOIN information_schema.key_column_usage kcu
              ON tc.constraint_name = kcu.constraint_name
             AND tc.table_schema = kcu.table_schema
            WHERE tc.table_schema = :schema
              AND tc.table_name IN ('quality_runs', 'dataops_runs')
              AND tc.constraint_type = 'PRIMARY KEY'
            """
        ),
        {"schema": schema},
    ).fetchall()
    pks: dict[str, list[str]] = {}
    for tbl, col in pk_rows:
        pks.setdefault(tbl, []).append(col)

    uniq_run_id = False
    if "dataops_runs" in existing_tables:
        # Either a UNIQUE/PRIMARY constraint directly on (run_id) OR a non-partial UNIQUE INDEX on (run_id)
        idx_rows = conn.execute(
            text(
                """
                SELECT idx.indisunique, array_agg(att.attname ORDER BY ord.pos) AS cols
                FROM pg_class tbl
                JOIN pg_namespace ns ON ns.oid = tbl.relnamespace
                JOIN pg_index idx ON idx.indrelid = tbl.oid
                JOIN unnest(idx.indkey) WITH ORDINALITY AS ord(attnum, pos) ON true
                JOIN pg_attribute att ON att.attrelid = tbl.oid AND att.attnum = ord.attnum
                WHERE ns.nspname = :schema
                  AND tbl.relname = 'dataops_runs'
                  AND idx.indisvalid = true
                  AND idx.indpred IS NULL
                GROUP BY idx.indexrelid, idx.indisunique
                """
            ),
            {"schema": schema},
        ).fetchall()
        for is_unique, cols in idx_rows:
            if bool(is_unique) and list(cols) == ["run_id"]:
                uniq_run_id = True
                break

    return {
        "existing_tables": existing_tables,
        "columns": columns_by_table,
        "primary_keys": pks,
        "dataops_runs_run_id_unique": uniq_run_id,
    }


def validate_baseline_compatibility(meta: dict[str, Any]) -> list[str]:
    issues: list[str] = []
    existing = set(meta["existing_tables"])

    if not existing:
        return []

    if existing != {"quality_runs", "dataops_runs"}:
        missing = sorted({"quality_runs", "dataops_runs"} - existing)
        issues.append(
            f"Partial baseline state detected: found {sorted(existing)}, missing {missing}."
        )

    for tbl, expected_cols in _EXPECTED_SCHEMA.items():
        if tbl not in existing:
            continue
        actual_cols = meta["columns"].get(tbl, {})
        for col_name, spec in expected_cols.items():
            if col_name not in actual_cols:
                issues.append(f"{tbl}.{col_name}: missing required column.")
                continue
            actual = actual_cols[col_name]
            if actual["data_type"] not in spec["types"]:
                issues.append(
                    f"{tbl}.{col_name}: incompatible type {actual['data_type']!r}, expected one of {sorted(spec['types'])}."
                )
            if not spec["nullable"] and actual["nullable"]:
                issues.append(f"{tbl}.{col_name}: expected NOT NULL constraint.")

        if meta["primary_keys"].get(tbl) != ["id"]:
            issues.append(
                f"{tbl}: expected PRIMARY KEY on ['id'], found {meta['primary_keys'].get(tbl)}."
            )

    if "dataops_runs" in existing and not meta.get("dataops_runs_run_id_unique"):
        issues.append(
            "dataops_runs.run_id: missing UNIQUE constraint or UNIQUE index required by 001 foreign keys."
        )

    return issues


def bootstrap_baseline_tables(
    engine: Engine,
    *,
    dry_run: bool = False,
    schema: str = "public",
) -> dict[str, Any]:
    """Inspect PostgreSQL schema and safely bootstrap quality_runs & dataops_runs if empty."""
    if engine.dialect.name != "postgresql":
        raise BaselineBootstrapError(
            f"Baseline SQL bootstrap targets PostgreSQL, got dialect={engine.dialect.name!r}."
        )
    if not BASELINE_SQL_PATH.exists():
        raise BaselineBootstrapError(f"Baseline SQL file missing: {BASELINE_SQL_PATH}")

    with engine.connect() as conn:
        meta = _fetch_table_metadata(conn, schema=schema)
        existing = set(meta["existing_tables"])

        if existing:
            issues = validate_baseline_compatibility(meta)
            if issues:
                raise BaselineBootstrapError(
                    "Existing schema is incompatible with DataPilot AI baseline: "
                    + "; ".join(issues)
                )
            q_cnt = int(
                conn.execute(
                    select(func.count()).select_from(table("quality_runs", schema=schema))
                ).scalar()
                or 0
            )
            d_cnt = int(
                conn.execute(
                    select(func.count()).select_from(table("dataops_runs", schema=schema))
                ).scalar()
                or 0
            )
            return {
                "status": "already_compatible",
                "action_taken": "none_preserved_existing",
                "tables_created": [],
                "existing_tables": sorted(existing),
                "existing_row_counts": {"quality_runs": q_cnt, "dataops_runs": d_cnt},
                "dry_run": dry_run,
            }

        if dry_run:
            return {
                "status": "would_bootstrap",
                "action_taken": "dry_run_no_changes",
                "tables_created": [],
                "existing_tables": [],
                "sql_path": str(BASELINE_SQL_PATH),
                "dry_run": True,
            }

        sql_script = BASELINE_SQL_PATH.read_text(encoding="utf-8")
        raw_conn = conn.connection
        with raw_conn.cursor() as cur:
            cur.execute(sql_script)
        raw_conn.commit()

        after_meta = _fetch_table_metadata(conn, schema=schema)
        after_issues = validate_baseline_compatibility(after_meta)
        if after_issues or set(after_meta["existing_tables"]) != {"quality_runs", "dataops_runs"}:
            raise BaselineBootstrapError(
                "Post-bootstrap schema verification failed: " + "; ".join(after_issues)
            )
        return {
            "status": "bootstrapped",
            "action_taken": "applied_000_baseline_core_tables",
            "tables_created": ["dataops_runs", "quality_runs"],
            "existing_tables": sorted(after_meta["existing_tables"]),
            "existing_row_counts": {"quality_runs": 0, "dataops_runs": 0},
            "dry_run": False,
        }


def _redacted_target_summary(url: str) -> str:
    parsed = urlparse(url.replace("postgresql+psycopg://", "postgresql://"))
    return f"host={parsed.hostname or 'unknown'} db={(parsed.path or '/').lstrip('/')}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="DataPilot AI PostgreSQL baseline schema bootstrap (quality_runs & dataops_runs)."
    )
    parser.add_argument(
        "--url-env",
        default="TARGET_DATABASE_URL",
        help="Environment variable containing target PostgreSQL URL (default: TARGET_DATABASE_URL).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Inspect schema compatibility without applying changes.",
    )
    args = parser.parse_args(argv)

    db_url = os.getenv(args.url_env, "").strip()
    if not db_url:
        print(f"ERROR: Environment variable {args.url_env} is not set.", file=sys.stderr)
        return 2

    print(f"Inspecting baseline compatibility ({_redacted_target_summary(db_url)})...")
    eng = create_engine(db_url, pool_pre_ping=True)
    try:
        result = bootstrap_baseline_tables(eng, dry_run=args.dry_run)
        print(
            f"OK status={result['status']} action={result['action_taken']} "
            f"tables={result['existing_tables']}"
        )
        return 0
    except BaselineBootstrapError as exc:
        print(f"ABORT: {exc}", file=sys.stderr)
        return 1
    finally:
        eng.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
