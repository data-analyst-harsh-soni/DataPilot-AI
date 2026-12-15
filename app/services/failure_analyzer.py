
from collections import Counter
import re
from sqlalchemy.orm import sessionmaker

from app.database import engine
from app.models import DataOpsRun


SessionLocal = sessionmaker(bind=engine)

_MAX_SAFE_ERROR_LENGTH = 400
_URL_CREDENTIALS_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+):([^@\s]+)@"
)
_URL_QUERY_SECRET_RE = re.compile(
    r"([?&](?:password|passwd|pwd|token|secret|api_key|apikey|access_token|key)=)([^&\s'\"]+)",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(r"\b(Bearer)\s+[A-Za-z0-9\-_.=+/]+", re.IGNORECASE)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
_KV_SECRET_RE = re.compile(
    r"\b(password|passwd|pwd|secret|token|api_key|apikey|jwt_secret|jwt_public_key|database_url|staging_database_url|authorization)\b(\s*[:=]\s*)(?:(['\"])[^'\"]*\3|[^\s,;}\]]+)",
    re.IGNORECASE,
)


def sanitize_error_summary(raw_error: object, max_length: int = _MAX_SAFE_ERROR_LENGTH) -> str | None:
    """Return a single-line redacted error summary safe for monitoring APIs."""
    if raw_error is None:
        return None
    text = str(raw_error).strip()
    if not text:
        return None

    # Drop multi-line Python tracebacks while preserving the root summary line
    if "Traceback (most recent call last):" in text:
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        non_trace = [
            line
            for line in lines
            if not line.startswith("Traceback (most recent call last):")
            and not line.startswith('File "')
        ]
        text = non_trace[-1] if non_trace else "Pipeline execution failed with an internal error."
    else:
        text = " ".join(text.splitlines())

    text = _URL_CREDENTIALS_RE.sub(r"\1[REDACTED]@", text)
    text = _URL_QUERY_SECRET_RE.sub(r"\1[REDACTED]", text)
    text = _BEARER_RE.sub(r"\1 [REDACTED]", text)
    text = _JWT_RE.sub("[REDACTED_JWT]", text)
    text = _KV_SECRET_RE.sub(r"\1\2[REDACTED]", text)
    text = re.sub(r"\s+", " ", text).strip()

    if len(text) > max_length:
        return text[: max_length - 3].rstrip() + "..."
    return text


def get_failed_stages(stages):
    """Extract pipeline stages marked as failed."""
    failed = []

    if not isinstance(stages, dict):
        return failed

    for stage_name, details in stages.items():
        if not isinstance(details, dict):
            continue

        if str(details.get("status", "")).lower() == "failed":
            failed.append(stage_name)

    return failed


def classify_failure(error, failed_stages):
    """Classify failures using evidence from stored error messages."""
    message = str(error or "").lower()

    if "timeout" in message or "timed out" in message:
        return "timeout", "Check execution time, resource usage and timeout settings."

    if "file not found" in message or "no such file" in message:
        return "file_error", "Verify the uploaded file path and file availability."

    if "unsupported" in message and "format" in message:
        return "unsupported_format", "Upload a supported CSV, XLSX or JSON file."

    if any(term in message for term in ["psycopg", "sqlalchemy", "database connection"]):
        return "database_error", "Check database connectivity, credentials and connection limits."

    if any(term in message for term in ["missing required", "column", "schema"]):
        return "schema_validation", "Verify required columns, column names and data types."

    if any(term in message for term in ["parsererror", "parse error", "tokenizing", "decode"]):
        return "file_parsing", "Check file encoding, structure and data formatting."

    if failed_stages:
        return "stage_execution_failure", "Inspect the failed pipeline stage and its stored error."

    return (
        "unclassified",
        "Inspect the stored error and application logs. Available evidence is insufficient for a definitive cause."
    )


def get_dataops_failure_analysis():
    """Return read-only analysis of failed DataOps executions."""
    session = SessionLocal()

    try:
        failed_runs = (
            session.query(DataOpsRun)
            .filter(DataOpsRun.status == "failed")
            .order_by(DataOpsRun.started_at.desc())
            .all()
        )

        failures = []
        category_counts = Counter()
        stage_counts = Counter()

        for run in failed_runs:
            failed_stages = get_failed_stages(run.stages)

            category, recommendation = classify_failure(
                run.error,
                failed_stages
            )

            category_counts[category] += 1

            for stage in failed_stages:
                stage_counts[stage] += 1

            failures.append({
                "run_id": run.run_id,
                "dataset": run.dataset,
                "status": run.status,
                "failed_stages": failed_stages,
                "category": category,
                "stored_error": sanitize_error_summary(run.error),
                "recommendation": recommendation,
                "started_at": run.started_at,
                "completed_at": run.completed_at,
                "duration_ms": run.duration_ms
            })

        return {
            "total_failed_runs": len(failures),
            "failure_categories": dict(category_counts),
            "failed_stage_counts": dict(stage_counts),
            "failures": failures
        }

    finally:
        session.close()
