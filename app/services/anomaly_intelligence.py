
from pathlib import Path

import pandas as pd

from app.services.anomaly_detector import detect_anomalies
from app.services.ml_anomaly_detector import detect_ml_anomalies


def generate_anomaly_report(
    file_path: str,
    *,
    df: pd.DataFrame | None = None,
) -> dict:

    iqr_report = detect_anomalies(file_path, df=df)
    ml_report = detect_ml_anomalies(file_path, df=df)

    records = {}

    # Process IQR findings
    for column, result in iqr_report["results"].items():

        for item in result.get("anomalies", []):

            index = item["row_index"]

            records.setdefault(index, {
                "row_index": index,
                "iqr_findings": [],
                "ml_detected": False,
                "ml_anomaly_score": None,
            })

            records[index]["iqr_findings"].append({
                "column": column,
                "value": item["value"],
            })

    # Process Isolation Forest findings
    for item in ml_report["anomalies"]:

        index = item["row_index"]

        records.setdefault(index, {
            "row_index": index,
            "iqr_findings": [],
            "ml_detected": False,
            "ml_anomaly_score": None,
        })

        records[index]["ml_detected"] = True
        records[index]["ml_anomaly_score"] = item["anomaly_score"]

    # Classify detection results
    anomalies = []

    for record in records.values():

        iqr_detected = len(record["iqr_findings"]) > 0
        ml_detected = record["ml_detected"]

        if iqr_detected and ml_detected:
            status = "confirmed_by_both"

        elif iqr_detected:
            status = "iqr_only"

        else:
            status = "ml_only"

        record["detection_status"] = status
        anomalies.append(record)

    both_count = sum(
        item["detection_status"] == "confirmed_by_both"
        for item in anomalies
    )

    iqr_only_count = sum(
        item["detection_status"] == "iqr_only"
        for item in anomalies
    )

    ml_only_count = sum(
        item["detection_status"] == "ml_only"
        for item in anomalies
    )

    return {
        "dataset": Path(file_path).name,
        "detection_methods": ["IQR", "Isolation Forest"],
        "total_records": iqr_report["results"] and
            next(iter(iqr_report["results"].values()))["total_values"]
            or ml_report["total_records"],
        "total_anomalous_rows": len(anomalies),
        "detection_summary": {
            "detected_by_both": both_count,
            "iqr_only": iqr_only_count,
            "ml_only": ml_only_count,
        },
        "anomalies": anomalies,
    }
