
from contextlib import contextmanager
from pathlib import Path
import threading
import pandas as pd

SUPPORTED_FORMATS = {".csv", ".xlsx", ".json"}
_THREAD_CACHE = threading.local()


@contextmanager
def dataset_read_cache():
    """Scope an isolated in-memory DataFrame cache to one pipeline run on the current thread."""
    prev = getattr(_THREAD_CACHE, "frames", None)
    _THREAD_CACHE.frames = {}
    try:
        yield
    finally:
        _THREAD_CACHE.frames = prev


def load_dataset(file_path: str) -> pd.DataFrame:
    path = Path(file_path)
    extension = path.suffix.lower()

    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")

    if extension not in SUPPORTED_FORMATS:
        raise ValueError(f"Unsupported file format: {extension}")

    frames = getattr(_THREAD_CACHE, "frames", None)
    cache_key = str(path.resolve()) if frames is not None else None
    if frames is not None and cache_key in frames:
        return frames[cache_key].copy(deep=False)

    if extension == ".csv":
        df = pd.read_csv(path, encoding="utf-8-sig")

    elif extension == ".xlsx":
        df = pd.read_excel(path, engine="openpyxl")

    elif extension == ".json":
        df = pd.read_json(path)

    if df.empty:
        raise ValueError("Dataset contains no records")

    if frames is not None and cache_key is not None:
        frames[cache_key] = df

    return df
