
from pathlib import Path

import pandas as pd

from app.services.file_loader import load_dataset


def detect_anomalies(
    file_path: str,
    columns: list[str] | None = None,
    *,
    df: pd.DataFrame | None = None,
) -> dict:

    path = Path(file_path)
    df = df if df is not None else load_dataset(str(path))

    if df.empty:
        raise ValueError("Dataset is empty")

    if columns is None:
        columns = df.select_dtypes(
            include="number"
        ).columns.tolist()

    results = {}

    for column in columns:

        if column not in df.columns:
            raise ValueError(f"Column not found: {column}")

        values = pd.to_numeric(
            df[column],
            errors="coerce",
        ).dropna()

        if len(values) < 4:
            results[column] = {
                "method": "IQR",
                "message": "Insufficient data",
                "total_values": int(len(values)),
                "anomaly_count": 0,
                "anomalies": [],
            }
            continue

        q1 = values.quantile(0.25)
        q3 = values.quantile(0.75)

        iqr = q3 - q1

        lower_bound = q1 - (1.5 * iqr)
        upper_bound = q3 + (1.5 * iqr)

        anomaly_mask = (
            (values < lower_bound)
            | (values > upper_bound)
        )

        anomalies = values[anomaly_mask]

        results[column] = {
            "method": "IQR",
            "total_values": int(len(values)),
            "anomaly_count": int(len(anomalies)),
            "anomaly_percentage": round(
                float(anomaly_mask.mean() * 100), 2
            ),
            "lower_bound": float(lower_bound),
            "upper_bound": float(upper_bound),
            "anomalies": [
                {
                    "row_index": int(index),
                    "value": float(value),
                }
                for index, value in anomalies.items()
            ],
        }

    return {
        "dataset": path.name,
        "file_format": path.suffix.lower(),
        "method": "Interquartile Range (IQR)",
        "columns_analyzed": list(results.keys()),
        "results": results,
    }
