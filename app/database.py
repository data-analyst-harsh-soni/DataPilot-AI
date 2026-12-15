
import os
from pathlib import Path
from urllib.parse import urlparse

from dotenv import load_dotenv
from sqlalchemy import create_engine, text

USE_STAGING_DATABASE = os.getenv("USE_STAGING_DATABASE", "false").strip().lower() == "true"


def _read_staging_url_from_env_file(env_path: Path = Path(".env")) -> str:
    """Read only STAGING_DATABASE_URL from .env without parsing or reading DATABASE_URL."""
    if not env_path.is_file():
        return ""
    for line in env_path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if s.startswith("STAGING_DATABASE_URL="):
            val = s.split("=", 1)[1].strip()
            if (val.startswith('"') and val.endswith('"')) or (
                val.startswith("'") and val.endswith("'")
            ):
                val = val[1:-1]
            return val.strip()
    return ""


if USE_STAGING_DATABASE:
    _staging_url = (os.getenv("STAGING_DATABASE_URL") or "").strip()
    if not _staging_url:
        _staging_url = _read_staging_url_from_env_file()
    if not _staging_url:
        raise RuntimeError(
            "USE_STAGING_DATABASE=true requires STAGING_DATABASE_URL; refusing DATABASE_URL fallback."
        )
    DATABASE_URL = _staging_url
else:
    load_dotenv()
    DATABASE_URL = os.getenv("DATABASE_URL")
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL is missing from .env")

engine_kwargs: dict = {"pool_pre_ping": True}
if not DATABASE_URL.startswith("sqlite"):
    engine_kwargs.update(
        {
            "pool_size": int(os.getenv("DB_POOL_SIZE", "10")),
            "max_overflow": int(os.getenv("DB_MAX_OVERFLOW", "20")),
            "pool_recycle": int(os.getenv("DB_POOL_RECYCLE", "1800")),
            "pool_timeout": int(os.getenv("DB_POOL_TIMEOUT", "30")),
        }
    )

engine = create_engine(
    DATABASE_URL,
    **engine_kwargs,
)


def get_database_target_summary() -> dict:
    """Return sanitized engine target metadata without exposing credentials."""
    normalized = str(DATABASE_URL).replace("postgresql+psycopg://", "postgresql://", 1)
    parsed = urlparse(normalized)
    return {
        "staging_override": USE_STAGING_DATABASE,
        "dialect": engine.dialect.name,
        "host": parsed.hostname,
        "port": parsed.port or (5432 if not str(DATABASE_URL).startswith("sqlite") else None),
        "database": parsed.path.lstrip("/") or None,
    }


def check_database():
    with engine.connect() as connection:
        result = connection.execute(text("SELECT 1"))
        return result.scalar() == 1


def dispose_database():
    engine.dispose()
