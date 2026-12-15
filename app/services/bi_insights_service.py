from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
import json
import math
import re
from typing import Any
from uuid import uuid4

import pandas as pd
from sqlalchemy.orm import sessionmaker

from app.core.auth import VALID_ROLES, AuthenticatedPrincipal
from app.database import engine
from app.models import DailyInsight, Dataset, IngestionBatch


SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)

VALID_EXPORT_FORMATS = {"json", "csv", "markdown"}
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_ID_COL_RE = re.compile(r"(^id$|_id$|^row_index$)", re.I)
_SENSITIVE_COL_RE = re.compile(
    r"(password|secret|token|ssn|tax_id|salary|annual_salary|phone|mobile|email|bank|account_no|card)",
    re.I,
)


class InsightNotFoundError(LookupError):
    """Raised when an ingestion batch or insight report cannot be found."""


class InsightForbiddenError(PermissionError):
    """Raised when principal lacks permission for the target dataset."""


def _to_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _iso_utc(dt: datetime | None) -> str | None:
    utc_dt = _to_utc(dt)
    return utc_dt.isoformat() if utc_dt is not None else None


def _ensure_dataset_role(dataset: Dataset | None, principal: AuthenticatedPrincipal) -> None:
    if dataset is None:
        return
    allowed = [str(r).strip().lower() for r in (dataset.allowed_roles or VALID_ROLES)]
    if principal.role not in allowed:
        raise InsightForbiddenError(
            f"Role '{principal.role}' is not permitted to access insights for dataset '{dataset.dataset_id}'."
        )


def _safe_csv_cell(val: Any) -> str:
    text = "" if val is None else str(val)
    if text and text[0] in _FORMULA_PREFIXES:
        return "'" + text
    return text


def serialize_daily_insight(row: DailyInsight) -> dict[str, Any]:
    return {
        "insight_id": row.insight_id,
        "batch_id": row.batch_id,
        "dataset_id": row.dataset_id,
        "report_date": _iso_utc(row.report_date),
        "title": row.title,
        "explanation": row.explanation,
        "supporting_metric": row.supporting_metric,
        "metric_value": row.metric_value,
        "comparison_period": row.comparison_period,
        "severity": row.severity,
        "insight_type": row.insight_type,
        "relevant_columns": list(row.relevant_columns or []),
        "suggested_action": row.suggested_action,
        "kpi_snapshot": dict(row.kpi_snapshot or {}),
        "created_at": _iso_utc(row.created_at),
    }


def _detect_numeric_metric_columns(df: pd.DataFrame) -> list[str]:
    metrics: list[str] = []
    for col in df.columns:
        cname = str(col)
        if _ID_COL_RE.search(cname) or _SENSITIVE_COL_RE.search(cname):
            continue
        ser = pd.to_numeric(df[col], errors="coerce").dropna()
        if len(ser) >= max(1, int(0.5 * len(df))):
            metrics.append(cname)
    # Prioritize revenue/sales/amount/quantity over secondary metrics when available
    metrics.sort(
        key=lambda c: (
            0 if re.search(r"(revenue|sales|amount|profit|quantity|price|score)", c, re.I) else 1,
            c,
        )
    )
    return metrics


def _detect_segment_columns(df: pd.DataFrame) -> list[str]:
    segs: list[str] = []
    for col in df.columns:
        cname = str(col)
        if _ID_COL_RE.search(cname) or _SENSITIVE_COL_RE.search(cname):
            continue
        ser = df[col].dropna()
        if ser.empty:
            continue
        if pd.to_numeric(ser, errors="coerce").notna().all():
            continue
        nunique = int(ser.astype(str).nunique())
        if 2 <= nunique <= 25:
            segs.append(cname)
    segs.sort(
        key=lambda c: (
            0 if re.search(r"(category|segment|region|city|channel|department|product|status)", c, re.I) else 1,
            c,
        )
    )
    return segs


def _detect_date_column(df: pd.DataFrame) -> str | None:
    for col in df.columns:
        cname = str(col)
        if _SENSITIVE_COL_RE.search(cname):
            continue
        if re.search(r"(date|timestamp|_at$|day)", cname, re.I):
            parsed = pd.to_datetime(df[col], errors="coerce")
            if parsed.notna().sum() >= max(1, int(0.5 * len(df))):
                return str(col)
    return None


def compute_business_kpis(clean_df: pd.DataFrame, batch: IngestionBatch) -> dict[str, Any]:
    """Compute real KPI summary grounded strictly in available clean columns and batch stats."""
    total_received = int(batch.total_rows)
    clean_rows = int(batch.clean_rows)
    quarantined_rows = int(batch.quarantined_rows)
    dup_rows = int(batch.duplicate_rows)
    total_cells = int(
        (batch.quality_breakdown or {}).get(
            "total_cells",
            max(1, total_received * max(1, len(clean_df.columns))),
        )
    )
    missing_cell_count = int(batch.missing_cell_count)
    missing_pct = round(
        float((batch.quality_breakdown or {}).get("missing_value_pct", (missing_cell_count / max(1, total_cells)) * 100.0)),
        2,
    )
    valid_row_pct = round((clean_rows / total_received) * 100.0, 2) if total_received > 0 else 100.0
    quarantined_row_pct = round((quarantined_rows / total_received) * 100.0, 2) if total_received > 0 else 0.0
    top_issues = dict((batch.cleaning_summary or {}).get("issue_counts") or {})
    kpis: dict[str, Any] = {
        "total_records_received": total_received,
        "successfully_processed_records": clean_rows,
        "clean_records": clean_rows,
        "quarantined_records": quarantined_rows,
        "duplicate_records": dup_rows,
        "missing_cell_count": missing_cell_count,
        "total_cells": total_cells,
        "missing_value_percentage": missing_pct,
        "valid_row_percentage": valid_row_pct,
        "quarantined_row_percentage": quarantined_row_pct,
        "quarantine_issue_counts": top_issues,
        "data_quality_score": float(batch.quality_score or 0.0),
        "numeric_kpis": {},
    }
    for col in _detect_numeric_metric_columns(clean_df)[:5]:
        nums = pd.to_numeric(clean_df[col], errors="coerce").dropna()
        if not nums.empty:
            kpis["numeric_kpis"][col] = {
                "sum": round(float(nums.sum()), 2),
                "avg": round(float(nums.mean()), 2),
                "min": round(float(nums.min()), 2),
                "max": round(float(nums.max()), 2),
                "count": int(len(nums)),
            }
    return kpis


def build_insights_for_batch(
    *,
    clean_df: pd.DataFrame,
    batch: IngestionBatch,
    previous_batch: IngestionBatch | None = None,
) -> dict[str, Any]:
    """Generate deterministic, non-hallucinated daily business insights for one ingestion batch."""
    report_dt = _to_utc(batch.completed_at or batch.created_at) or datetime.now(timezone.utc)
    kpis = compute_business_kpis(clean_df, batch)
    insights: list[dict[str, Any]] = []

    comp_label = (
        f"previous_batch ({previous_batch.batch_id})"
        if previous_batch is not None
        else "initial_baseline"
    )

    # 1. Batch Processing & Data Quality Overview
    q_score = float(batch.quality_score or 0.0)
    q_sev = "high" if q_score < 70.0 or batch.quarantined_rows > batch.clean_rows else ("medium" if batch.quarantined_rows > 0 else "info")
    insights.append(
        {
            "title": f"Daily Batch Summary: {batch.clean_rows}/{batch.total_rows} Clean Records",
            "explanation": (
                f"Batch '{batch.original_filename}' received {batch.total_rows} record(s): "
                f"{batch.clean_rows} clean, {batch.quarantined_rows} quarantined, "
                f"{batch.duplicate_rows} duplicate(s), {kpis['missing_value_percentage']}% missing cells, "
                f"with overall quality score {q_score}/100."
            ),
            "supporting_metric": "data_quality_score",
            "metric_value": q_score,
            "comparison_period": comp_label,
            "severity": q_sev,
            "insight_type": "batch_quality_summary",
            "relevant_columns": [str(c) for c in clean_df.columns if not _SENSITIVE_COL_RE.search(str(c))][:8],
            "suggested_action": (
                "Inspect quarantined records and review unapproved cleaning rules before scheduling downstream consumers."
                if batch.quarantined_rows > 0
                else "Quality thresholds healthy; ready for dashboard consumption."
            ),
        }
    )

    # 2. Comparison vs Previous Completed Batch (Batch-over-Batch Change)
    if previous_batch is not None:
        prev_q = float(previous_batch.quality_score or 0.0)
        q_delta = round(q_score - prev_q, 2)
        prev_rows = max(0, int(previous_batch.clean_rows))
        vol_delta_pct = round(((batch.clean_rows - prev_rows) / prev_rows) * 100.0, 2) if prev_rows > 0 else None
        direction = "increased" if q_delta >= 0 else "decreased"
        vol_text = f" Clean record volume changed by {vol_delta_pct:+.1f}% ({prev_rows} -> {batch.clean_rows})." if vol_delta_pct is not None else ""
        insights.append(
            {
                "title": f"Batch-over-Batch Quality {direction.title()} ({q_delta:+.2f} pts)",
                "explanation": (
                    f"Quality score {direction} from {prev_q} to {q_score} compared with batch "
                    f"'{previous_batch.original_filename}'.{vol_text}"
                ),
                "supporting_metric": "quality_score_delta",
                "metric_value": q_delta,
                "comparison_period": comp_label,
                "severity": "high" if q_delta <= -10.0 or (vol_delta_pct is not None and vol_delta_pct <= -25.0) else "info",
                "insight_type": "batch_comparison",
                "relevant_columns": [],
                "suggested_action": (
                    "Investigate source upstream changes causing elevated quarantine counts."
                    if q_delta < 0
                    else "Maintain current upstream schema and ingestion rules."
                ),
            }
        )

        # Primary KPI comparison vs previous batch KPI snapshot
        prev_kpis = (previous_batch.summary_payload or {}).get("kpis", {}).get("numeric_kpis", {})
        cur_kpis = kpis.get("numeric_kpis", {})
        for metric_col, cur_stats in cur_kpis.items():
            if metric_col in prev_kpis and isinstance(prev_kpis[metric_col], dict):
                prev_sum = prev_kpis[metric_col].get("sum")
                cur_sum = cur_stats.get("sum")
                if prev_sum and prev_sum != 0:
                    pct = round(((cur_sum - prev_sum) / abs(prev_sum)) * 100.0, 2)
                    if abs(pct) >= 10.0:
                        insights.append(
                            {
                                "title": f"Significant {metric_col} {'Increase' if pct > 0 else 'Decrease'} ({pct:+.1f}%)",
                                "explanation": (
                                    f"Total '{metric_col}' moved from {prev_sum} in batch {previous_batch.batch_id} "
                                    f"to {cur_sum} in batch {batch.batch_id} ({pct:+.1f}%)."
                                ),
                                "supporting_metric": f"{metric_col}_pct_change",
                                "metric_value": pct,
                                "comparison_period": comp_label,
                                "severity": "medium" if abs(pct) < 30 else "high",
                                "insight_type": "kpi_shift",
                                "relevant_columns": [metric_col],
                                "suggested_action": f"Verify drivers of the {pct:+.1f}% movement in '{metric_col}'.",
                            }
                        )
                        break

    # 3. Category / Segment Performance (strictly grounded in real categorical + metric cols)
    metric_cols = _detect_numeric_metric_columns(clean_df)
    seg_cols = _detect_segment_columns(clean_df)
    if not clean_df.empty and seg_cols:
        seg_col = seg_cols[0]
        if metric_cols:
            mcol = metric_cols[0]
            tmp = clean_df[[seg_col, mcol]].copy()
            tmp[mcol] = pd.to_numeric(tmp[mcol], errors="coerce")
            tmp = tmp.dropna()
            if not tmp.empty:
                grouped = tmp.groupby(seg_col)[mcol].agg(["sum", "count", "mean"]).sort_values("sum", ascending=False)
                total_sum = float(grouped["sum"].sum())
                if len(grouped) >= 2 and total_sum != 0:
                    top_seg = str(grouped.index[0])
                    top_val = round(float(grouped.iloc[0]["sum"]), 2)
                    top_share = round((top_val / total_sum) * 100.0, 1)
                    low_seg = str(grouped.index[-1])
                    low_val = round(float(grouped.iloc[-1]["sum"]), 2)
                    insights.append(
                        {
                            "title": f"Segment Leader: '{top_seg}' ({top_share}% of {mcol})",
                            "explanation": (
                                f"Across '{seg_col}', '{top_seg}' recorded the highest total '{mcol}' "
                                f"at {top_val} ({top_share}% share), while '{low_seg}' recorded {low_val}."
                            ),
                            "supporting_metric": f"top_{seg_col}_{mcol}_share_pct",
                            "metric_value": top_share,
                            "comparison_period": "current_batch",
                            "severity": "info",
                            "insight_type": "segment_performance",
                            "relevant_columns": [seg_col, mcol],
                            "suggested_action": f"Review inventory, pricing, or volume drivers across '{top_seg}' vs '{low_seg}'.",
                        }
                    )
        else:
            counts = clean_df[seg_col].dropna().astype(str).value_counts()
            if len(counts) >= 2:
                top_seg = str(counts.index[0])
                top_cnt = int(counts.iloc[0])
                share = round((top_cnt / max(1, len(clean_df))) * 100.0, 1)
                insights.append(
                    {
                        "title": f"Dominant Segment in {seg_col}: '{top_seg}' ({share}%)",
                        "explanation": (
                            f"Category '{top_seg}' represents {top_cnt} of {len(clean_df)} clean records ({share}%)."
                        ),
                        "supporting_metric": f"{seg_col}_top_share_pct",
                        "metric_value": share,
                        "comparison_period": "current_batch",
                        "severity": "info",
                        "insight_type": "segment_performance",
                        "relevant_columns": [seg_col],
                        "suggested_action": f"Monitor segment mix changes for '{seg_col}' in upcoming batches.",
                    }
                )

    # 4. Daily Trend Direction (strictly when actual date column spans >= 2 days)
    date_col = _detect_date_column(clean_df)
    if not clean_df.empty and date_col and metric_cols:
        mcol = metric_cols[0]
        tmp = clean_df[[date_col, mcol]].copy()
        tmp["_dt"] = pd.to_datetime(tmp[date_col], errors="coerce").dt.date
        tmp["_val"] = pd.to_numeric(tmp[mcol], errors="coerce")
        tmp = tmp.dropna(subset=["_dt", "_val"])
        daily = tmp.groupby("_dt")["_val"].sum().sort_index()
        if len(daily) >= 2:
            first_day, last_day = daily.index[0], daily.index[-1]
            first_v, last_v = float(daily.iloc[0]), float(daily.iloc[-1])
            peak_day = daily.idxmax()
            peak_v = round(float(daily.max()), 2)
            trend_pct = round(((last_v - first_v) / abs(first_v)) * 100.0, 2) if first_v != 0 else 0.0
            insights.append(
                {
                    "title": f"Daily Trend ({mcol}): {'Up' if trend_pct >= 0 else 'Down'} {abs(trend_pct):.1f}%",
                    "explanation": (
                        f"Daily '{mcol}' ran from {round(first_v, 2)} on {first_day} to {round(last_v, 2)} on {last_day}; "
                        f"peak activity occurred on {peak_day} ({peak_v})."
                    ),
                    "supporting_metric": f"{mcol}_daily_trend_pct",
                    "metric_value": trend_pct,
                    "comparison_period": f"{first_day}_to_{last_day}",
                    "severity": "medium" if abs(trend_pct) >= 25.0 else "info",
                    "insight_type": "daily_trend",
                    "relevant_columns": [date_col, mcol],
                    "suggested_action": f"Compare {peak_day} operational events with lower-volume dates.",
                }
            )

    # 5. Numeric Anomaly / Outlier Detection (IQR-based on real clean metrics)
    if not clean_df.empty and metric_cols:
        for mcol in metric_cols[:3]:
            nums = pd.to_numeric(clean_df[mcol], errors="coerce").dropna()
            if len(nums) < 8:
                continue
            q1 = float(nums.quantile(0.25))
            q3 = float(nums.quantile(0.75))
            iqr = q3 - q1
            if iqr <= 0:
                continue
            upper = q3 + 1.5 * iqr
            lower = q1 - 1.5 * iqr
            outliers = nums[(nums > upper) | (nums < lower)]
            if len(outliers) > 0:
                insights.append(
                    {
                        "title": f"Numeric Outliers Detected in '{mcol}' ({len(outliers)} row(s))",
                        "explanation": (
                            f"Found {len(outliers)} clean record(s) outside IQR bounds [{round(lower, 2)}, {round(upper, 2)}] "
                            f"for '{mcol}' (observed max={round(float(outliers.max()), 2)}, min={round(float(outliers.min()), 2)})."
                        ),
                        "supporting_metric": f"{mcol}_outlier_count",
                        "metric_value": float(len(outliers)),
                        "comparison_period": "current_batch_iqr",
                        "severity": "high" if len(outliers) >= max(5, int(0.05 * len(nums))) else "medium",
                        "insight_type": "anomaly_detection",
                        "relevant_columns": [mcol],
                        "suggested_action": f"Review extreme '{mcol}' records or configure an outlier approval rule.",
                    }
                )
                break

    return {
        "batch_id": batch.batch_id,
        "dataset_id": batch.dataset_id,
        "report_date": report_dt,
        "kpis": kpis,
        "insights": insights,
    }


def persist_daily_insights_for_batch(
    db,
    *,
    clean_df: pd.DataFrame,
    batch: IngestionBatch,
    previous_batch: IngestionBatch | None = None,
) -> dict[str, Any]:
    """Generate and persist DailyInsight rows atomically inside the caller session."""
    generated = build_insights_for_batch(
        clean_df=clean_df,
        batch=batch,
        previous_batch=previous_batch,
    )
    db.query(DailyInsight).filter(DailyInsight.batch_id == batch.batch_id).delete(synchronize_session=False)
    now = datetime.now(timezone.utc)
    persisted: list[DailyInsight] = []
    for item in generated["insights"]:
        row = DailyInsight(
            insight_id=f"ins-{uuid4().hex[:14]}",
            batch_id=batch.batch_id,
            dataset_id=batch.dataset_id,
            report_date=generated["report_date"],
            title=item["title"],
            explanation=item["explanation"],
            supporting_metric=item["supporting_metric"],
            metric_value=item.get("metric_value"),
            comparison_period=item.get("comparison_period"),
            severity=item["severity"],
            insight_type=item["insight_type"],
            relevant_columns=item.get("relevant_columns") or [],
            suggested_action=item["suggested_action"],
            kpi_snapshot=generated["kpis"],
            created_at=now,
        )
        db.add(row)
        persisted.append(row)

    summary_payload = dict(batch.summary_payload or {})
    summary_payload["kpis"] = generated["kpis"]
    summary_payload["insight_count"] = len(persisted)
    batch.summary_payload = summary_payload
    db.flush()
    return {
        "batch_id": batch.batch_id,
        "dataset_id": batch.dataset_id,
        "report_date": generated["report_date"].isoformat(),
        "kpis": generated["kpis"],
        "insights": [serialize_daily_insight(r) for r in persisted],
    }


def generate_insights_for_batch(batch_id: str, *, principal: AuthenticatedPrincipal) -> dict[str, Any]:
    """Load clean batch records from DB and regenerate deterministic daily insights."""
    db = SessionLocal()
    try:
        batch = db.query(IngestionBatch).filter(IngestionBatch.batch_id == batch_id).first()
        if batch is None:
            raise InsightNotFoundError(f"Ingestion batch not found: {batch_id}")
        ds = db.query(Dataset).filter(Dataset.dataset_id == batch.dataset_id).first()
        _ensure_dataset_role(ds, principal)

        from app.models import DatasetRecord

        rec_rows = (
            db.query(DatasetRecord.row_data)
            .filter(DatasetRecord.batch_id == batch_id)
            .order_by(DatasetRecord.row_index.asc())
            .all()
        )
        clean_df = pd.DataFrame([dict(r[0] or {}) for r in rec_rows])
        prev_batch = (
            db.query(IngestionBatch)
            .filter(
                IngestionBatch.dataset_id == batch.dataset_id,
                IngestionBatch.batch_id != batch.batch_id,
                IngestionBatch.status == "completed",
                IngestionBatch.created_at < batch.created_at,
            )
            .order_by(IngestionBatch.created_at.desc())
            .first()
        )
        res = persist_daily_insights_for_batch(
            db,
            clean_df=clean_df,
            batch=batch,
            previous_batch=prev_batch,
        )
        db.commit()
        return res
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def list_daily_insights(
    *,
    principal: AuthenticatedPrincipal,
    dataset_id: str | None = None,
    batch_id: str | None = None,
    severity: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> dict[str, Any]:
    db = SessionLocal()
    try:
        if dataset_id:
            ds = db.query(Dataset).filter(Dataset.dataset_id == dataset_id).first()
            if ds is None:
                raise InsightNotFoundError(f"Dataset not found: {dataset_id}")
            _ensure_dataset_role(ds, principal)

        allowed_ds_ids = [
            d.dataset_id
            for d in db.query(Dataset).all()
            if principal.role in [str(r).strip().lower() for r in (d.allowed_roles or VALID_ROLES)]
        ]
        if not allowed_ds_ids:
            return {"total": 0, "page": 1, "page_size": page_size, "items": []}

        q = db.query(DailyInsight).filter(DailyInsight.dataset_id.in_(allowed_ds_ids))
        if dataset_id:
            q = q.filter(DailyInsight.dataset_id == dataset_id)
        if batch_id:
            q = q.filter(DailyInsight.batch_id == batch_id)
        if severity and severity.strip().lower() in {"critical", "high", "medium", "low", "info"}:
            q = q.filter(DailyInsight.severity == severity.strip().lower())

        eff_page = max(1, int(page))
        eff_size = max(1, min(int(page_size), 200))
        total = q.count()
        rows = (
            q.order_by(DailyInsight.report_date.desc(), DailyInsight.id.desc())
            .offset((eff_page - 1) * eff_size)
            .limit(eff_size)
            .all()
        )
        return {
            "total": total,
            "page": eff_page,
            "page_size": eff_size,
            "items": [serialize_daily_insight(r) for r in rows],
        }
    finally:
        db.close()


def get_batch_daily_report(batch_id: str, *, principal: AuthenticatedPrincipal) -> dict[str, Any]:
    db = SessionLocal()
    try:
        batch = db.query(IngestionBatch).filter(IngestionBatch.batch_id == batch_id).first()
        if batch is None:
            raise InsightNotFoundError(f"Ingestion batch not found: {batch_id}")
        ds = db.query(Dataset).filter(Dataset.dataset_id == batch.dataset_id).first()
        _ensure_dataset_role(ds, principal)

        rows = (
            db.query(DailyInsight)
            .filter(DailyInsight.batch_id == batch_id)
            .order_by(DailyInsight.id.asc())
            .all()
        )
        kpis = (batch.summary_payload or {}).get("kpis") or (rows[0].kpi_snapshot if rows else {})
        return {
            "batch_id": batch.batch_id,
            "dataset_id": batch.dataset_id,
            "dataset_name": ds.name if ds else batch.original_filename,
            "report_date": _iso_utc(batch.completed_at or batch.created_at),
            "status": batch.status,
            "kpis": kpis,
            "insights": [serialize_daily_insight(r) for r in rows],
        }
    finally:
        db.close()


def export_daily_insight_report(
    batch_id: str,
    *,
    fmt: str = "json",
    principal: AuthenticatedPrincipal,
) -> tuple[bytes, str, str]:
    norm_fmt = (fmt or "json").strip().lower()
    if norm_fmt not in VALID_EXPORT_FORMATS:
        raise ValueError(f"Unsupported export format '{fmt}'. Expected json, csv, or markdown.")
    report = get_batch_daily_report(batch_id, principal=principal)
    safe_id = re.sub(r"[^A-Za-z0-9_-]+", "_", batch_id)

    if norm_fmt == "json":
        return (
            json.dumps(report, indent=2, default=str).encode("utf-8"),
            "application/json; charset=utf-8",
            f"daily_report_{safe_id}.json",
        )

    if norm_fmt == "markdown":
        lines = [
            f"# DataPilot AI Daily Business Insights Report — {report['dataset_name']}",
            f"- **Batch ID**: `{report['batch_id']}`",
            f"- **Report Date**: `{report['report_date']}`",
            "",
            "## Key Metrics",
        ]
        for k, v in (report.get("kpis") or {}).items():
            if k == "numeric_kpis":
                continue
            lines.append(f"- **{k}**: {v}")
        lines.append("")
        lines.append("## Insights")
        for ins in report["insights"]:
            lines.append(f"### [{ins['severity'].upper()}] {ins['title']}")
            lines.append(f"- {ins['explanation']}")
            lines.append(f"- **Metric**: `{ins['supporting_metric']}` = `{ins['metric_value']}` ({ins['comparison_period']})")
            lines.append(f"- **Columns**: {', '.join(ins['relevant_columns']) or 'N/A'}")
            lines.append(f"- **Suggested Action**: {ins['suggested_action']}")
            lines.append("")
        return (
            "\n".join(lines).encode("utf-8"),
            "text/markdown; charset=utf-8",
            f"daily_report_{safe_id}.md",
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "insight_id",
            "batch_id",
            "dataset_id",
            "report_date",
            "severity",
            "insight_type",
            "title",
            "supporting_metric",
            "metric_value",
            "comparison_period",
            "relevant_columns",
            "explanation",
            "suggested_action",
        ]
    )
    for ins in report["insights"]:
        writer.writerow(
            [
                _safe_csv_cell(ins["insight_id"]),
                _safe_csv_cell(ins["batch_id"]),
                _safe_csv_cell(ins["dataset_id"]),
                _safe_csv_cell(ins["report_date"]),
                _safe_csv_cell(ins["severity"]),
                _safe_csv_cell(ins["insight_type"]),
                _safe_csv_cell(ins["title"]),
                _safe_csv_cell(ins["supporting_metric"]),
                _safe_csv_cell(ins["metric_value"]),
                _safe_csv_cell(ins["comparison_period"]),
                _safe_csv_cell(",".join(ins["relevant_columns"])),
                _safe_csv_cell(ins["explanation"]),
                _safe_csv_cell(ins["suggested_action"]),
            ]
        )
    return (
        buf.getvalue().encode("utf-8"),
        "text/csv; charset=utf-8",
        f"daily_report_{safe_id}.csv",
    )
