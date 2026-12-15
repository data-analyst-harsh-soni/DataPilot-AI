
from pathlib import Path
import pandas as pd
from sklearn.ensemble import IsolationForest
from app.services.file_loader import load_dataset


def detect_ml_anomalies(
    file_path: str,
    contamination: float = 0.1,
    *,
    df: pd.DataFrame | None = None,
) -> dict:

    path = Path(file_path)

    if not 0 < contamination <= 0.5:
        raise ValueError("Contamination must be greater than 0 and at most 0.5")

    df = df if df is not None else load_dataset(str(path))

    if df.empty:
        raise ValueError("Dataset is empty")

    numeric_df = df.select_dtypes(include="number").copy()

    if numeric_df.shape[1] == 0:
        raise ValueError("No numeric columns found")

    if len(numeric_df) < 5:
        raise ValueError("At least 5 records are required")

    numeric_df = numeric_df.dropna(axis=1, how="all")

    if numeric_df.shape[1] == 0:
        raise ValueError("No usable numeric columns found")

    numeric_df = numeric_df.fillna(numeric_df.median())

    model = IsolationForest(
        n_estimators=100,
        contamination=contamination,
        random_state=42,
    )

    predictions = model.fit_predict(numeric_df)
    scores = model.decision_function(numeric_df)

    cols = list(numeric_df.columns)
    arr = numeric_df.to_numpy()
    anomalies = [
        {
            "row_index": int(position),
            "values": {cols[c_idx]: float(arr[position, c_idx]) for c_idx in range(len(cols))},
            "anomaly_score": round(float(scores[position]), 4),
        }
        for position in (i for i, pred in enumerate(predictions) if pred == -1)
    ]

    return {
        "dataset": path.name,
        "file_format": path.suffix.lower(),
        "method": "Isolation Forest",
        "total_records": int(len(df)),
        "columns_analyzed": list(numeric_df.columns),
        "anomaly_count": len(anomalies),
        "anomaly_percentage": round(
            len(anomalies) / len(df) * 100, 2
        ),
        "anomalies": anomalies,
    }
