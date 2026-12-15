from __future__ import annotations

import os
from typing import Any

from app.services.failure_analyzer import classify_failure


DEFAULT_MAX_ATTEMPTS = max(1, int(os.getenv("JOB_DEFAULT_MAX_ATTEMPTS", "3")))
BASE_RETRY_DELAY_SECONDS = max(1.0, float(os.getenv("JOB_BASE_RETRY_DELAY_SECONDS", "5")))
MAX_RETRY_DELAY_SECONDS = max(
    BASE_RETRY_DELAY_SECONDS,
    float(os.getenv("JOB_MAX_RETRY_DELAY_SECONDS", "300")),
)

RETRYABLE_CATEGORIES = frozenset(
    {
        "timeout",
        "database_error",
        "transient_io",
        "worker_lease_expired",
        "stage_execution_failure",
    }
)

NON_RETRYABLE_CATEGORIES = frozenset(
    {
        "file_error",
        "unsupported_format",
        "schema_validation",
        "file_parsing",
        "artifact_integrity_error",
        "validation_error",
        "manual_cancellation",
    }
)

_PERMANENT_MESSAGE_MARKERS = (
    "unsupported format",
    "unsupported file format",
    "unsupported file extension",
    "empty",
    "contains no records",
    "no records",
    "missing required",
    "invalid format",
    "sha-256 checksum mismatch",
    "path traversal",
    "symbolic link",
    "parsererror",
    "tokenizing",
    "decode",
)

_TRANSIENT_MESSAGE_MARKERS = (
    "timeout",
    "timed out",
    "temporarily unavailable",
    "connection reset",
    "connection refused",
    "deadlock",
    "lock not available",
    "lock conflict",
    "lock timeout",
    "could not serialize",
    "40001",
    "retry shortly",
    "could not connect",
    "operationalerror",
    "psycopg",
    "sqlalchemy",
    "lease expired",
)


def classify_job_error(
    error_message: str | None,
    failed_stages: list[str] | None = None,
    explicit_category: str | None = None,
) -> str:
    """Resolve canonical error category for retry eligibility decisions."""
    if explicit_category:
        return explicit_category.strip().lower()

    msg = str(error_message or "").lower()
    if any(m in msg for m in _PERMANENT_MESSAGE_MARKERS):
        if "unsupported" in msg:
            return "unsupported_format"
        if "sha-256" in msg or "checksum" in msg or "symlink" in msg or "traversal" in msg:
            return "artifact_integrity_error"
        if "contains no records" in msg or "empty" in msg or "missing required" in msg:
            return "validation_error"
        if any(p in msg for p in ("parsererror", "tokenizing", "decode")):
            return "file_parsing"

    base_cat, _ = classify_failure(error_message, failed_stages or [])
    if base_cat == "unclassified" and any(m in msg for m in _TRANSIENT_MESSAGE_MARKERS):
        return "transient_io"
    return base_cat


def compute_backoff_seconds(
    attempt_count: int,
    *,
    base_delay_seconds: float = BASE_RETRY_DELAY_SECONDS,
    max_delay_seconds: float = MAX_RETRY_DELAY_SECONDS,
) -> float:
    """Calculate bounded exponential backoff delay in seconds."""
    exponent = max(0, int(attempt_count) - 1)
    delay = float(base_delay_seconds) * (2 ** exponent)
    return round(min(float(max_delay_seconds), delay), 3)


def evaluate_retry_decision(
    *,
    error_message: str | None,
    attempt_count: int,
    max_attempts: int,
    failed_stages: list[str] | None = None,
    explicit_category: str | None = None,
    base_delay_seconds: float = BASE_RETRY_DELAY_SECONDS,
    max_delay_seconds: float = MAX_RETRY_DELAY_SECONDS,
) -> dict[str, Any]:
    """Determine whether a failed execution attempt should transition to retry_wait or failed."""
    category = classify_job_error(
        error_message,
        failed_stages=failed_stages,
        explicit_category=explicit_category,
    )

    if category in NON_RETRYABLE_CATEGORIES:
        return {
            "should_retry": False,
            "error_category": category,
            "delay_seconds": None,
            "reason": f"Permanent failure category '{category}' is not eligible for retry.",
        }

    if attempt_count >= max_attempts:
        return {
            "should_retry": False,
            "error_category": category,
            "delay_seconds": None,
            "reason": f"Attempt limit exhausted ({attempt_count}/{max_attempts}).",
        }

    if category not in RETRYABLE_CATEGORIES:
        msg = str(error_message or "").lower()
        if not any(m in msg for m in _TRANSIENT_MESSAGE_MARKERS):
            return {
                "should_retry": False,
                "error_category": category,
                "delay_seconds": None,
                "reason": f"Error category '{category}' is not classified as transient.",
            }

    delay = compute_backoff_seconds(
        attempt_count,
        base_delay_seconds=base_delay_seconds,
        max_delay_seconds=max_delay_seconds,
    )
    return {
        "should_retry": True,
        "error_category": category,
        "delay_seconds": delay,
        "reason": f"Scheduled retry in {delay}s after attempt {attempt_count}/{max_attempts}.",
    }
