from __future__ import annotations

from pathlib import Path
from typing import Any

import pandas as pd

from app.services.anomaly_intelligence import generate_anomaly_report
from app.services.file_loader import load_dataset
from app.services.root_cause_analyzer import investigate_anomalies


_SKIPPABLE_ANOMALY_ERRORS = (
    "no numeric columns found",
    "no usable numeric columns found",
    "at least 5 records are required",
)


def generate_data_intelligence(
    file_path: str,
    df: pd.DataFrame | None = None,
    schema: str | None = None,
    display_name: str | None = None,
) -> dict[str, Any]:
    """Generate combined anomaly and schema-aware root cause intelligence."""
    path = Path(file_path)
    dataset_df = df if df is not None else load_dataset(str(path))
    dataset_name = display_name or path.name

    root_cause_report = investigate_anomalies(
        str(path),
        df=dataset_df,
        schema=schema,
    )
    detected_schema = root_cause_report["schema"]

    anomaly_skipped_reason: str | None = None
    try:
        anomaly_report = generate_anomaly_report(str(path), df=dataset_df)
        total_anomalous_rows = anomaly_report["total_anomalous_rows"]
        anomaly_analysis = anomaly_report["anomalies"]
    except ValueError as exc:
        message = str(exc).lower()
        if any(phrase in message for phrase in _SKIPPABLE_ANOMALY_ERRORS):
            total_anomalous_rows = 0
            anomaly_analysis = []
            anomaly_skipped_reason = str(exc)
        else:
            raise

    summary: dict[str, Any] = {
        "total_anomalous_rows": total_anomalous_rows,
        "confirmed_rule_violations": root_cause_report[
            "confirmed_rule_violations"
        ],
        "total_root_cause_findings": root_cause_report["total_findings"],
        "root_cause_status": root_cause_report["status"],
    }

    if anomaly_skipped_reason is not None:
        summary["anomaly_status"] = "skipped"
        summary["anomaly_reason"] = anomaly_skipped_reason

    if root_cause_report["status"] == "skipped":
        root_cause_analysis: Any = {
            "status": "skipped",
            "reason": root_cause_report["reason"],
        }
    else:
        root_cause_analysis = root_cause_report["investigations"]

    return {
        "dataset": dataset_name,
        "schema": detected_schema,
        "summary": summary,
        "anomaly_analysis": anomaly_analysis,
        "root_cause_analysis": root_cause_analysis,
        "root_cause_findings": root_cause_report["findings"],
    }
