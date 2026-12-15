
from pathlib import Path
import pandas as pd

from app.services.file_loader import load_dataset


def profile_dataset(
    file_path: str,
    *,
    df: pd.DataFrame | None = None,
) -> dict:
    path = Path(file_path)
    dataset_df = df if df is not None else load_dataset(file_path)

    columns = {}

    for col in dataset_df.columns:
        series = dataset_df[col]
        numeric = pd.to_numeric(series, errors="coerce")

        profile = {
            "data_type": str(series.dtype),
            "total_values": int(len(series)),
            "missing_values": int(series.isna().sum()),
            "missing_percentage": float(
                round(series.isna().mean() * 100, 2)
            ),
            "unique_values": int(series.nunique()),
            "duplicate_values": int(series.duplicated().sum()),
        }

        if pd.api.types.is_numeric_dtype(series) or (
            series.notna().any()
            and numeric.notna().sum() == series.notna().sum()
        ):
            values = numeric.dropna()

            profile["statistics"] = {
                "min": float(values.min()) if not values.empty else None,
                "max": float(values.max()) if not values.empty else None,
                "mean": round(float(values.mean()), 2) if not values.empty else None,
                "median": float(values.median()) if not values.empty else None,
            }

        columns[str(col)] = profile

    return {
        "dataset": path.name,
        "total_rows": int(len(dataset_df)),
        "total_columns": int(len(dataset_df.columns)),
        "duplicate_rows": int(dataset_df.duplicated().sum()),
        "columns": columns,
    }
