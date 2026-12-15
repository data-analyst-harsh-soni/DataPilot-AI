from __future__ import annotations

import logging
import sys
import time


class UTCFormatter(logging.Formatter):
    """Consistent UTC timestamp formatter for operational telemetry."""

    converter = time.gmtime


def configure_logging(level: str | None = None) -> logging.Logger:
    import os

    level_name = (level or os.getenv("LOG_LEVEL", "INFO")).strip().upper()
    numeric_level = getattr(logging, level_name, logging.INFO)

    root_logger = logging.getLogger("datapilot")
    root_logger.setLevel(numeric_level)

    if not root_logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(
            UTCFormatter(
                fmt="%(asctime)sZ %(levelname)s [%(name)s] %(message)s",
                datefmt="%Y-%m-%dT%H:%M:%S",
            )
        )
        root_logger.addHandler(handler)
    root_logger.propagate = False
    return root_logger


def get_logger(name: str) -> logging.Logger:
    configure_logging()
    return logging.getLogger(f"datapilot.{name}")
