
from contextlib import asynccontextmanager
from datetime import date, datetime
import json
import os
from time import perf_counter
from typing import Any
import uuid
from pathlib import Path

from app.database import check_database, dispose_database
from app.core.config import validate_runtime_environment
from app.core.logging_config import get_logger
from app.services.failure_analyzer import (
    get_dataops_failure_analysis,
    sanitize_error_summary,
)
from app.services.pipeline_monitoring import (
    VALID_GRANULARITIES as MONITORING_VALID_GRANULARITIES,
    VALID_MONITORING_STATUSES,
    VALID_SORT_BY,
    VALID_SORT_ORDER,
    get_monitoring_failures,
    get_monitoring_performance,
    get_monitoring_run_detail,
    get_monitoring_runs,
    get_monitoring_summary,
)
from app.services.background_job_service import (
    JobConflictError,
    JobEligibilityError,
    JobNotFoundError,
    JobValidationError,
    SessionLocal as JobSessionLocal,
    VALID_JOB_STATUSES,
    VALID_JOB_TYPES,
    cancel_background_job,
    get_background_job_detail,
    list_background_jobs,
    retry_background_job,
    submit_background_job,
)
from app.services.job_artifact_storage import (
    JobArtifactIntegrityError,
    JobArtifactSecurityError,
    cleanup_expired_job_artifacts,
)
from app.services.job_recovery import recover_stale_jobs
from app.services.job_scheduler import (
    ScheduleConflictError,
    ScheduleNotFoundError,
    ScheduleValidationError,
    create_schedule,
    delete_schedule,
    get_schedule_detail,
    get_scheduler_runner,
    is_scheduler_enabled,
    list_schedules,
    pause_or_resume_schedule,
    run_auth_cleanup_maintenance,
    update_schedule,
)
from app.services.job_worker import (
    get_worker_runner,
    get_workers_health,
)
from app.services.alert_rule_engine import (
    AlertRuleConflictError,
    AlertRuleNotFoundError,
    AlertRuleValidationError,
    VALID_ALERT_EVENT_TYPES,
    VALID_SEVERITIES as ALERT_VALID_SEVERITIES,
    create_alert_rule,
    list_alert_rules,
    update_alert_rule,
)
from app.services.notification_channels import get_all_channel_statuses
from app.services.notification_dispatcher import (
    get_dispatcher_runner,
    is_dispatcher_enabled,
    retry_failed_delivery,
)
from app.services.notification_recovery import recover_stale_deliveries
from app.services.notification_service import (
    NotificationConflictError,
    NotificationNotFoundError,
    NotificationOwnershipError,
    SessionLocal as NotificationSessionLocal,
    VALID_NOTIFICATION_STATUSES,
    emit_alert_event_safe,
    get_notification_detail,
    get_notifications_summary,
    list_notification_deliveries,
    list_notifications,
    transition_notification_status,
)
from app.services.intelligence_reporting import (
    VALID_SEVERITIES,
    get_intelligence_summary,
    get_run_intelligence,
)
from app.services.recommendation_engine import (
    VALID_REMEDIATION_TYPES,
    VALID_RISK_LEVELS,
    get_recommendations_summary,
    get_run_recommendations,
)
from app.core.auth import (
    AuthenticatedPrincipal,
    ROLE_PERMISSIONS,
    RevocationStoreUnavailableError,
    get_current_principal,
    require_permission,
)
from app.core.rate_limiter import BASELINE_SECURITY_HEADERS, RateLimitMiddleware
from app.core.password_security import validate_user_role
from app.services.auth_service import (
    AccountLoginThrottledError,
    AdminAuthorizationError,
    AuthConfigurationError,
    BootstrapAdminExistsError,
    DuplicateUserError,
    InvalidCredentialsError,
    UserNotFoundError,
    authenticate_user,
    change_user_password,
    create_admin_user,
    create_user,
    list_users,
    revoke_token,
    set_user_active,
    update_user_role,
)
from app.services.approval_workflow import (
    ApprovalConflictError,
    ApprovalNotFoundError,
    VALID_APPROVAL_STATUSES,
    decide_approval,
    get_approval_details,
    list_approvals,
    sync_pending_approvals,
)
from app.services.remediation_planner import (
    RemediationPlanEligibilityError,
    RemediationPlanMissingRecommendationError,
    RemediationPlanNotFoundError,
    generate_remediation_plan_for_approval,
)
from app.services.remediation_preview import (
    ArtifactSecurityError,
    DEFAULT_MAX_CHANGED_CELLS,
    DEFAULT_MAX_CHANGED_ROWS,
    DEFAULT_MAX_PREVIEW_RECORDS,
    generate_remediation_preview,
)
from app.services.remediation_validator import (
    DEFAULT_MAX_ROW_IMPACT,
    generate_remediation_validation,
)
from app.services.remediation_approval import (
    EvidenceIntegrityError,
    RemediationApprovalConflictError,
    RemediationApprovalEligibilityError,
    RemediationApprovalNotFoundError,
    VALID_FINAL_APPROVAL_STATUSES,
    WarningAcknowledgmentRequiredError,
    decide_remediation_plan_approval,
    get_remediation_approval_details,
    list_remediation_approvals,
    submit_remediation_plan_for_approval,
)
from app.services.remediation_executor import (
    ExecutionAuthorizationError,
    ExecutionConflictError,
    ExecutionEligibilityError,
    ExecutionIntegrityError,
    ExecutionNotFoundError,
    ExecutionValidationError,
    VALID_EXECUTION_STATUSES,
    execute_staging_remediation,
    get_remediation_execution_audit,
    get_remediation_execution_details,
    list_remediation_executions,
)
from app.services.remediation_recovery import (
    ArtifactIntegrityError as RecoveryArtifactIntegrityError,
    ArtifactPathError,
    LifecycleConflictError,
    RecoveryNotFoundError,
    archive_staging_artifact,
    cleanup_expired_staging_artifacts,
    compare_source_and_staging,
    discard_staging_artifact,
    get_complete_execution_audit,
    inspect_recovery_state,
    recover_interrupted_execution,
)
from app.services.trend_analytics import (
    VALID_EXPORT_FORMATS,
    VALID_GRANULARITIES,
    export_intelligence_report,
    get_executive_summary,
    get_quality_trends,
    get_root_cause_trends,
)
from app.models import ArtifactRegistry, ArtifactStorageAuditLog
from app.services.artifact_cleanup import (
    execute_storage_cleanup,
    preview_storage_cleanup,
)
from app.services.artifact_integrity import run_integrity_check
from app.services.artifact_inventory import query_artifact_inventory
from app.services.artifact_registry import (
    ArtifactRegistryNotFoundError,
    SessionLocal as StorageSessionLocal,
    VALID_ARTIFACT_STATUSES,
    VALID_INTEGRITY_STATUSES,
    record_storage_audit,
    serialize_artifact,
)
from app.services.artifact_retention import (
    RetentionPolicyConflictError,
    RetentionPolicyNotFoundError,
    RetentionPolicyValidationError,
    create_retention_policy,
    list_retention_policies,
    update_retention_policy,
)
from app.services.storage_backend import VALID_ARTIFACT_TYPES
from app.services.storage_monitoring import get_storage_summary
from app.services.bi_cleaning_service import (
    CleaningForbiddenError,
    CleaningNotFoundError,
    CleaningValidationError,
    apply_batch_cleaning,
    approve_cleaning_rule,
    create_cleaning_rule,
    get_batch_cleaning_logs,
    list_batch_quarantine_records,
    list_cleaning_rules,
    preview_batch_cleaning,
)
from app.services.bi_dashboard_service import (
    BIForbiddenError,
    BINotFoundError,
    BIValidationError,
    create_saved_chart,
    delete_saved_chart,
    get_bi_overview,
    get_canonical_chart_catalog,
    get_dataset_detail_and_records,
    list_authorized_datasets,
    list_saved_charts,
    query_chart_data,
    update_saved_chart,
)
from app.services.bi_ingestion_service import (
    DatabaseTableConnector,
    IngestionConflictError,
    IngestionForbiddenError,
    IngestionNotFoundError,
    IngestionValidationError,
    InlineRecordsConnector,
    UploadedBytesConnector,
    get_daily_automation_status,
    get_ingestion_batch_detail,
    ingest_from_connector,
    list_ingestion_batches,
    retry_ingestion_batch,
    trigger_daily_bi_pipeline,
)
from app.services.bi_insights_service import (
    InsightForbiddenError,
    InsightNotFoundError,
    export_daily_insight_report,
    generate_insights_for_batch,
    get_batch_daily_report,
    list_daily_insights,
)
from app.services.ecom_mapping_service import (
    EcomMappingNotFoundError,
    EcomMappingValidationError,
    create_or_update_mapping_profile,
    delete_mapping_profile,
    get_canonical_entities_catalog,
    list_mapping_profiles,
)
from app.services.ecom_staging_service import (
    MAX_ECOM_FILE_BYTES,
    EcomStagingNotFoundError,
    EcomStagingSizeLimitError,
    EcomStagingValidationError,
    confirm_sync_run_mapping,
    get_ecom_sync_run_detail,
    list_ecom_sync_run_errors,
    list_ecom_sync_runs,
    stage_and_validate_upload_bundle,
)
from app.services.ecom_ingestion_service import (
    EcomIngestionConflictError,
    EcomIngestionServiceUnavailableError,
    EcomIngestionValidationError,
    commit_staged_sync_run,
    get_canonical_entity_counts,
    ingest_ecom_upload_bundle,
    retry_ecom_sync_run,
)
from app.services.ecom_aggregation_service import (
    EcomAggregationConflictError,
    EcomAggregationServiceUnavailableError,
    EcomAggregationValidationError,
    list_returns_feed_coverages,
    query_period_summaries,
    recalculate_stale_periods,
    record_returns_coverage_attestation,
)
from app.services.ecom_lock_protocol import (
    EcomCanonicalConflictError,
    EcomCanonicalServiceUnavailableError,
)
from app.services.ecom_sync_orchestrator import (
    EcomSyncForbiddenError,
    EcomSyncNotFoundError,
    EcomSyncValidationError,
    activate_full_refresh_snapshot,
    get_concurrency_diagnostics,
    list_full_refresh_snapshots,
    list_scheduled_sync_files,
    prepare_full_refresh_snapshot,
    retry_scheduled_sync_file,
    rollback_full_refresh_snapshot,
    run_daily_ecom_orchestration,
    scan_inbox_and_ingest,
)
from app.services.ecom_reporting_service import (
    EcomReportingConflictError,
    EcomReportingDependencyError,
    EcomReportingNotFoundError,
    EcomReportingSecurityError,
    EcomReportingValidationError,
    export_report_file,
    generate_periodic_report,
    get_report,
    list_reports,
    retry_report,
)
from app.services.ecom_analytics_service import (
    EcomAnalyticsForbiddenError,
    EcomAnalyticsNotFoundError,
    EcomAnalyticsValidationError,
    get_available_filter_dimensions,
    get_category_analytics,
    get_customer_analytics,
    get_executive_analytics,
    get_geography_analytics,
    get_payment_analytics,
    get_period_comparison,
    get_product_analytics,
    get_shipment_sla_analytics,
)
from fastapi import Body, Depends, FastAPI, Form, HTTPException, Query, Request, Response, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool

from app.models import create_tables

from app.services.anomaly_detector import detect_anomalies
from app.services.data_intelligence import generate_data_intelligence
from app.services.dataops_orchestrator import generate_dataops_report
from app.services.dataops_history import (
    get_dataops_history,
    get_dataops_run,
    get_dataops_summary,
    get_dataops_metrics,
    recover_stale_runs,
)
from app.services.data_profiler import profile_dataset
from app.services.data_quality import validate_sales_data
from app.services.quality_history import (
    save_quality_report,
    get_quality_history,
)


_app_logger = get_logger("api")


def startup():
    app_env = os.getenv("APP_ENV", "development").strip().lower() or "development"
    strict_cfg = (
        app_env in {"production", "prod"}
        or os.getenv("STRICT_CONFIG_VALIDATION", "false").strip().lower() == "true"
    )
    cfg_report = validate_runtime_environment(strict=strict_cfg)
    for warn in cfg_report["warnings"]:
        _app_logger.warning("config_warning=%s", warn)
    for err in cfg_report["errors"]:
        _app_logger.error("config_error=%s", err)

    _app_logger.info(
        "startup env=%s jwt_configured=%s throttle_hmac_configured=%s throttle_hmac_keys=%s login_ready=%s worker=%s scheduler=%s dispatcher=%s pid=%s",
        cfg_report["app_env"],
        cfg_report["jwt_configured"],
        cfg_report["throttle_hmac_configured"],
        cfg_report["throttle_hmac_key_count"],
        cfg_report["login_ready"],
        cfg_report["worker_enabled"],
        cfg_report["scheduler_enabled"],
        cfg_report["dispatcher_enabled"],
        os.getpid(),
    )
    if cfg_report["jwt_configured"] and cfg_report["local_token_issuance_active"] and not cfg_report["login_ready"]:
        _app_logger.warning(
            "auth_login_not_ready reason=%s pid=%s detail=/auth/login_will_fail_closed_503",
            cfg_report["throttle_hmac_diagnostic"] or "auth_configuration_invalid",
            os.getpid(),
        )

    if cfg_report["auto_create_tables_allowed"]:
        create_tables()

    if os.getenv("ENABLE_BACKGROUND_WORKER", "false").strip().lower() == "true":
        get_worker_runner().start()
    if is_scheduler_enabled():
        get_scheduler_runner().start()
    if is_dispatcher_enabled():
        get_dispatcher_runner().start()


def shutdown():
    if get_dispatcher_runner().is_running():
        get_dispatcher_runner().stop()
    if get_scheduler_runner().is_running():
        get_scheduler_runner().stop()
    if get_worker_runner().is_running():
        get_worker_runner().stop()
    dispose_database()
    _app_logger.info("shutdown complete")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    startup()
    try:
        yield
    finally:
        shutdown()


def _are_api_docs_enabled() -> bool:
    raw = os.getenv("ENABLE_API_DOCS", "").strip().lower()
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    app_env = os.getenv("APP_ENV", "development").strip().lower()
    return app_env not in {"prod", "production"}


def _parse_allowed_hosts() -> list[str]:
    raw = os.getenv("ALLOWED_HOSTS", "").strip()
    return [item.strip().lower() for item in raw.split(",") if item.strip()]


def _extract_host_without_port(host_header: str) -> str:
    candidate = host_header.strip().lower()
    if not candidate:
        return ""
    if candidate.startswith("["):
        end_idx = candidate.find("]")
        return candidate[1:end_idx] if end_idx != -1 else candidate
    return candidate.split(":", 1)[0]


def _is_host_allowed(host_header: str, allowed_hosts: list[str]) -> bool:
    if not allowed_hosts:
        return True
    if "*" in allowed_hosts:
        return True
    hostname = _extract_host_without_port(host_header)
    if not hostname:
        return False
    for pattern in allowed_hosts:
        clean_pattern = _extract_host_without_port(pattern)
        if not clean_pattern:
            continue
        if clean_pattern.startswith(".") and (
            hostname.endswith(clean_pattern) or hostname == clean_pattern[1:]
        ):
            return True
        if hostname == clean_pattern:
            return True
    return False


def _parse_cors_origins() -> list[str]:
    raw = os.getenv("CORS_ALLOW_ORIGINS", "").strip()
    return [item.strip() for item in raw.split(",") if item.strip()]


app = FastAPI(
    title="DataPilot AI",
    description="Autonomous Data Intelligence Platform",
    version="0.3.0",
    lifespan=lifespan,
    docs_url="/docs" if _are_api_docs_enabled() else None,
    redoc_url="/redoc" if _are_api_docs_enabled() else None,
    openapi_url="/openapi.json" if _are_api_docs_enabled() else None,
)

_INITIAL_CORS_ORIGINS = _parse_cors_origins()
if _INITIAL_CORS_ORIGINS:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_INITIAL_CORS_ORIGINS,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    )

app.add_middleware(RateLimitMiddleware)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    request_id = (request.headers.get("X-Request-ID") or uuid.uuid4().hex[:16]).strip()[:64]
    sec_headers = {
        "X-Request-ID": request_id,
        **BASELINE_SECURITY_HEADERS,
        "Cache-Control": "no-store",
    }

    allowed_hosts = _parse_allowed_hosts()
    if allowed_hosts and not _is_host_allowed(request.headers.get("host", ""), allowed_hosts):
        return JSONResponse(
            status_code=400,
            content={"detail": "Invalid host header"},
            headers=sec_headers,
        )

    if (
        (request.url.path.rstrip("/") or "/") in {"/docs", "/docs/oauth2-redirect", "/redoc", "/openapi.json"}
        and not _are_api_docs_enabled()
    ):
        return JSONResponse(
            status_code=404,
            content={"detail": "Not Found"},
            headers=sec_headers,
        )

    t0 = perf_counter()
    try:
        response = await call_next(request)
    except Exception as exc:
        duration_ms = round((perf_counter() - t0) * 1000.0, 2)
        _app_logger.error(
            "request_failed request_id=%s method=%s path=%s duration_ms=%.2f error=%s",
            request_id,
            request.method,
            request.url.path,
            duration_ms,
            sanitize_error_summary(exc) or type(exc).__name__,
        )
        raise

    duration_ms = round((perf_counter() - t0) * 1000.0, 2)
    response.headers.setdefault("X-Request-ID", request_id)
    for hdr_name, hdr_val in BASELINE_SECURITY_HEADERS.items():
        response.headers.setdefault(hdr_name, hdr_val)
    if not request.url.path.startswith("/dashboard/static"):
        response.headers.setdefault("Cache-Control", "no-store")
    if response.status_code >= 400 or not request.url.path.startswith("/dashboard/static"):
        _app_logger.info(
            "request request_id=%s method=%s path=%s status=%s duration_ms=%.2f pid=%s",
            request_id,
            request.method,
            request.url.path,
            response.status_code,
            duration_ms,
            os.getpid(),
        )
    return response

BASE_DIR = Path(__file__).resolve().parent.parent
UPLOAD_DIR = BASE_DIR / "data" / "uploads"
FRONTEND_DIR = Path(__file__).resolve().parent / "frontend"

if FRONTEND_DIR.exists():
    app.mount(
        "/dashboard/static",
        StaticFiles(directory=str(FRONTEND_DIR)),
        name="dashboard_static",
    )

ALLOWED_FORMATS = {".csv", ".xlsx", ".json"}
ECOM_STAGE_ALLOWED_FORMATS = {".csv", ".zip"}
MAX_FILE_SIZE = 25 * 1024 * 1024
MAX_ECOM_BUNDLE_UPLOAD_BYTES = 50 * 1024 * 1024


def get_safe_filename(filename: str | None) -> str:
    """Return a safe original filename without directory components."""
    if not filename:
        return "uploaded_dataset"

    safe_name = Path(filename.replace("\\", "/")).name
    return safe_name or "uploaded_dataset"


async def save_upload(file: UploadFile) -> tuple[Path, str, int]:
    """Save an uploaded file using a UUID while preserving its original name."""
    original_filename = get_safe_filename(file.filename)
    extension = Path(original_filename).suffix.lower()

    if extension not in ALLOWED_FORMATS:
        raise HTTPException(
            status_code=400,
            detail="Supported formats: CSV, XLSX, JSON",
        )

    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

    saved_path = UPLOAD_DIR / f"{uuid.uuid4().hex}{extension}"
    total_size = 0

    try:
        with saved_path.open("wb") as output:
            while chunk := await file.read(1024 * 1024):
                total_size += len(chunk)

                if total_size > MAX_FILE_SIZE:
                    raise HTTPException(
                        status_code=413,
                        detail="File exceeds 25 MB limit",
                    )

                output.write(chunk)

        if total_size == 0:
            raise HTTPException(
                status_code=400,
                detail="Uploaded file is empty",
            )

        return saved_path, original_filename, total_size

    except Exception:
        saved_path.unlink(missing_ok=True)
        raise


@app.get("/")
def home():
    return {
        "message": "Welcome to DataPilot AI",
        "status": "running",
    }


@app.get("/dashboard", include_in_schema=False)
def dashboard_index():
    index_path = FRONTEND_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Dashboard UI assets not found")
    return FileResponse(index_path, media_type="text/html")


@app.get("/health")
def health():
    return {
        "application": "DataPilot AI",
        "status": "healthy",
    }


@app.get("/health/db")
def database_health():
    try:
        if not check_database():
            raise HTTPException(
                status_code=503,
                detail="Database connection failed",
            )

        return {
            "database": "PostgreSQL",
            "status": "connected",
        }

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Database connection failed",
        )


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username_or_email: str = Field(..., min_length=1, max_length=255)
    password: str = Field(..., min_length=1, max_length=128)


@app.post("/auth/login")
def login(payload: LoginRequest, response: Response):
    """Authenticate database-backed user credentials and issue a signed JWT."""
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    try:
        auth_result = authenticate_user(payload.username_or_email, payload.password)
        _app_logger.info(
            "auth_login_success user=%s role=%s pid=%s",
            auth_result["user"]["username"],
            auth_result["user"]["role"],
            os.getpid(),
        )
        return auth_result
    except InvalidCredentialsError as exc:
        _app_logger.warning("auth_login_failed pid=%s", os.getpid())
        raise HTTPException(
            status_code=401,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer", "Cache-Control": "no-store"},
        )
    except AccountLoginThrottledError as exc:
        _app_logger.warning("auth_login_throttled pid=%s", os.getpid())
        raise HTTPException(
            status_code=429,
            detail=str(exc),
            headers={
                "Retry-After": str(exc.retry_after_seconds),
                "Cache-Control": "no-store",
            },
        )
    except AuthConfigurationError as exc:
        _app_logger.error(
            "auth_login_misconfigured code=%s pid=%s",
            getattr(exc, "diagnostic_code", None) or "auth_configuration_error",
            os.getpid(),
        )
        raise HTTPException(
            status_code=503,
            detail=(
                "Authentication service is unavailable due to incomplete or invalid server configuration. "
                "Check server startup logs or contact an administrator."
            ),
            headers={"Cache-Control": "no-store"},
        )
    except RevocationStoreUnavailableError as exc:
        _app_logger.error("auth_login_store_unavailable pid=%s", os.getpid())
        raise HTTPException(status_code=503, detail=str(exc))
    except Exception:
        _app_logger.error("auth_login_error pid=%s", os.getpid())
        raise HTTPException(
            status_code=503,
            detail="Authentication service temporarily unavailable.",
        )


@app.get("/auth/me")
def get_authenticated_me(
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    """Return identity and role derived strictly from verified JWT claims."""
    return {
        "username": principal.reviewer_id,
        "role": principal.role,
        "issuer": principal.issuer,
    }


@app.post("/auth/logout")
def logout(
    response: Response,
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    """Persist JWT revocation to PostgreSQL first, mirror to Redis, and clear client session."""
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    if not principal.token_hash or principal.expires_at is None:
        raise HTTPException(
            status_code=503,
            detail="Unable to resolve token revocation metadata; failing closed.",
        )
    try:
        revoke_token(
            token_hash=principal.token_hash,
            expires_at=principal.expires_at,
            reason="logout",
            user_id=principal.user_id,
        )
    except RevocationStoreUnavailableError as exc:
        _app_logger.error("auth_logout_revocation_failed pid=%s", os.getpid())
        raise HTTPException(status_code=503, detail=str(exc))
    except Exception:
        _app_logger.error("auth_logout_error pid=%s", os.getpid())
        raise HTTPException(
            status_code=503,
            detail="Unable to revoke session cleanly; failing closed.",
        )

    _app_logger.info("auth_logout user=%s pid=%s", principal.reviewer_id, os.getpid())
    return {
        "logged_out": True,
        "token_revoked_server_side": True,
        "detail": (
            "Client session cleared and JWT revoked server-side."
        ),
    }


class CreateUserRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=8, max_length=128)
    role: str = Field(default="viewer", min_length=1, max_length=32)
    is_active: bool = True


class UpdateUserRoleRequest(BaseModel):
    role: str = Field(..., min_length=1, max_length=32)


class UpdateUserActiveRequest(BaseModel):
    is_active: bool


class AdminResetPasswordRequest(BaseModel):
    new_password: str = Field(..., min_length=8, max_length=128)


class SelfPasswordChangeRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=8, max_length=128)


@app.get("/auth/users")
def admin_list_users(
    response: Response,
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_reviewer_roles")
    ),
):
    """List database-backed users (without password hashes) for admin management."""
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    try:
        return list_users(page=page, page_size=page_size)
    except RevocationStoreUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except SQLAlchemyError:
        raise HTTPException(status_code=503, detail="Authentication database unavailable; failing closed.")


@app.post("/auth/users", status_code=201)
def admin_create_user(
    payload: CreateUserRequest,
    response: Response,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_reviewer_roles")
    ),
):
    """Create a viewer/reviewer/data_steward user or authorized secondary admin."""
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    try:
        clean_role = validate_user_role(payload.role)
        if clean_role == "admin":
            if not payload.is_active:
                raise ValueError("New administrator accounts must be created active.")
            created = create_admin_user(
                authorizing_principal=principal,
                username=payload.username,
                email=payload.email,
                password=payload.password,
            )
        else:
            created = create_user(
                username=payload.username,
                email=payload.email,
                password=payload.password,
                role=clean_role,
                is_active=payload.is_active,
            )
        _app_logger.info(
            "auth_user_created actor=%s target=%s role=%s pid=%s",
            principal.reviewer_id,
            created["username"],
            created["role"],
            os.getpid(),
        )
        return created
    except AdminAuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except (DuplicateUserError, BootstrapAdminExistsError) as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except RevocationStoreUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except SQLAlchemyError:
        raise HTTPException(status_code=503, detail="Authentication database unavailable; failing closed.")


@app.patch("/auth/users/{user_id}/role")
def admin_update_user_role(
    user_id: int,
    payload: UpdateUserRoleRequest,
    response: Response,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_reviewer_roles")
    ),
):
    """Change a user's RBAC role and atomically bump token_version on transition."""
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    try:
        clean_role = validate_user_role(payload.role)
        if principal.user_id is not None and int(principal.user_id) == int(user_id) and clean_role != "admin":
            raise HTTPException(status_code=400, detail="An active administrator cannot demote their own role.")
        updated = update_user_role(user_id, role=clean_role)
        _app_logger.info(
            "auth_user_role_updated actor=%s target_user_id=%s role=%s tv=%s pid=%s",
            principal.reviewer_id,
            user_id,
            updated["role"],
            updated["token_version"],
            os.getpid(),
        )
        return updated
    except HTTPException:
        raise
    except UserNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except RevocationStoreUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except SQLAlchemyError:
        raise HTTPException(status_code=503, detail="Authentication database unavailable; failing closed.")


@app.patch("/auth/users/{user_id}/active")
def admin_update_user_active(
    user_id: int,
    payload: UpdateUserActiveRequest,
    response: Response,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_reviewer_roles")
    ),
):
    """Activate/deactivate a user account and atomically bump token_version on change."""
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    if principal.user_id is not None and int(principal.user_id) == int(user_id) and not payload.is_active:
        raise HTTPException(status_code=400, detail="An active administrator cannot deactivate their own account.")
    try:
        updated = set_user_active(user_id, is_active=bool(payload.is_active))
        _app_logger.info(
            "auth_user_active_updated actor=%s target_user_id=%s is_active=%s tv=%s pid=%s",
            principal.reviewer_id,
            user_id,
            updated["is_active"],
            updated["token_version"],
            os.getpid(),
        )
        return updated
    except UserNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except RevocationStoreUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except SQLAlchemyError:
        raise HTTPException(status_code=503, detail="Authentication database unavailable; failing closed.")


@app.post("/auth/users/{user_id}/password")
def admin_reset_user_password(
    user_id: int,
    payload: AdminResetPasswordRequest,
    response: Response,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_reviewer_roles")
    ),
):
    """Reset a target user's password as an admin and invalidate existing sessions."""
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    try:
        updated = change_user_password(
            user_id,
            new_password=payload.new_password,
            verify_current=False,
        )
        _app_logger.info(
            "auth_user_password_reset actor=%s target_user_id=%s tv=%s pid=%s",
            principal.reviewer_id,
            user_id,
            updated["token_version"],
            os.getpid(),
        )
        return updated
    except UserNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except RevocationStoreUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except SQLAlchemyError:
        raise HTTPException(status_code=503, detail="Authentication database unavailable; failing closed.")


@app.post("/auth/me/password")
def self_change_password(
    payload: SelfPasswordChangeRequest,
    response: Response,
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
):
    """Allow an authenticated local user to rotate their own password and token_version."""
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    if principal.user_id is None:
        raise HTTPException(
            status_code=400,
            detail="External federated tokens cannot change local database passwords.",
        )
    try:
        updated = change_user_password(
            int(principal.user_id),
            new_password=payload.new_password,
            current_password=payload.current_password,
            verify_current=True,
        )
        _app_logger.info(
            "auth_self_password_changed user=%s tv=%s pid=%s",
            principal.reviewer_id,
            updated["token_version"],
            os.getpid(),
        )
        return updated
    except InvalidCredentialsError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except UserNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except RevocationStoreUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except SQLAlchemyError:
        raise HTTPException(status_code=503, detail="Authentication database unavailable; failing closed.")


@app.post("/quality/sales")
def check_sales_quality(
    _principal: AuthenticatedPrincipal = Depends(require_permission("run_quality_checks")),
):
    file_path = BASE_DIR / "data" / "raw" / "sales_data.csv"

    try:
        report = validate_sales_data(str(file_path))
        saved_report = save_quality_report(report)

        return {
            "message": "Quality check completed and saved",
            "report": report,
            "database_record": saved_report,
        }

    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Quality report could not be saved",
        )


@app.get("/quality/history")
def quality_history(
    limit: int = Query(default=20, ge=1, le=100),
    _principal: AuthenticatedPrincipal = Depends(require_permission("view_dataops_telemetry")),
):
    try:
        records = get_quality_history(limit)

        return {
            "total_returned": len(records),
            "history": records,
        }

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve quality history",
        )


@app.get("/profile/sales")
def sales_profile(
    _principal: AuthenticatedPrincipal = Depends(require_permission("view_dataops_telemetry")),
):
    file_path = BASE_DIR / "data" / "raw" / "sales_data.csv"

    try:
        return profile_dataset(str(file_path))

    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Dataset profiling failed",
        )


@app.post("/profile/upload")
async def upload_and_profile(
    file: UploadFile = File(...),
    _principal: AuthenticatedPrincipal = Depends(require_permission("upload_profile_dataset")),
):
    saved_path = None

    try:
        saved_path, original_filename, total_size = await save_upload(file)

        report = await run_in_threadpool(profile_dataset, str(saved_path))

        # Display original filename instead of UUID.
        report["dataset"] = original_filename

        return {
            "message": "File uploaded and profiled successfully",
            "uploaded_file": original_filename,
            "file_format": saved_path.suffix.lower(),
            "saved_file": saved_path.name,
            "file_size_bytes": total_size,
            "profile": report,
        }

    except HTTPException:
        raise

    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    except Exception:
        raise HTTPException(
            status_code=400,
            detail="File processing failed. Check the file format.",
        )

    finally:
        if saved_path:
            saved_path.unlink(missing_ok=True)

        await file.close()


@app.get("/anomalies/sales")
def sales_anomalies(
    _principal: AuthenticatedPrincipal = Depends(require_permission("view_dataops_telemetry")),
):
    file_path = BASE_DIR / "data" / "raw" / "sales_data.csv"

    try:
        return detect_anomalies(str(file_path))

    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Anomaly detection failed",
        )


@app.get("/intelligence/sales")
def sales_intelligence(
    _principal: AuthenticatedPrincipal = Depends(require_permission("view_dataops_telemetry")),
):
    file_path = BASE_DIR / "data" / "raw" / "sales_data.csv"

    try:
        return generate_data_intelligence(str(file_path))

    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Data intelligence analysis failed",
        )


@app.post("/dataops/run")
async def run_dataops_pipeline(
    file: UploadFile = File(...),
    _principal: AuthenticatedPrincipal = Depends(require_permission("run_dataops_pipeline")),
):
    saved_path = None

    try:
        saved_path, original_filename, total_size = await save_upload(file)

        # Offload blocking CPU/DB pipeline off the asyncio event loop.
        report = await run_in_threadpool(
            generate_dataops_report,
            str(saved_path),
            original_filename=original_filename,
        )

        return {
            "message": "DataOps pipeline execution finished",
            "uploaded_file": original_filename,
            "file_format": saved_path.suffix.lower(),
            "file_size_bytes": total_size,
            "report": report,
        }

    except HTTPException:
        raise

    except Exception as exc:
        safe_msg = sanitize_error_summary(exc) or "Internal execution error"
        raise HTTPException(
            status_code=500,
            detail=f"DataOps execution failed: {safe_msg}",
        )

    finally:
        if saved_path:
            saved_path.unlink(missing_ok=True)

        await file.close()


@app.get("/dataops/history/{run_id}")
def dataops_run_details(
    run_id: str,
    _principal: AuthenticatedPrincipal = Depends(require_permission("view_dataops_telemetry")),
):
    try:
        record = get_dataops_run(run_id)

        if not record:
            raise HTTPException(
                status_code=404,
                detail="DataOps run not found",
            )

        return record

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve DataOps run",
        )


@app.get("/dataops/summary")
def dataops_summary(
    _principal: AuthenticatedPrincipal = Depends(require_permission("view_dataops_telemetry")),
):
    try:
        return get_dataops_summary()

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve DataOps summary",
        )
@app.get("/dataops/metrics")
def dataops_metrics(
    _principal: AuthenticatedPrincipal = Depends(require_permission("view_dataops_telemetry")),
):
    try:
        return get_dataops_metrics()

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve DataOps metrics",
        )

@app.post("/dataops/recovery")
def dataops_recovery(
    timeout_minutes: int = Query(default=60, ge=1),
    _principal: AuthenticatedPrincipal = Depends(require_permission("recover_dataops_runs")),
):
    try:
        return recover_stale_runs(timeout_minutes)

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to recover stale DataOps runs",
        )


@app.get("/dataops/history")
def dataops_history(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    status: str | None = Query(default=None),
    dataset: str | None = Query(default=None),
    _principal: AuthenticatedPrincipal = Depends(require_permission("view_dataops_telemetry")),
):
    try:
        if status and status not in {
            "completed",
            "failed",
            "running",
        }:
            raise HTTPException(
                status_code=400,
                detail="Invalid status filter",
            )

        return get_dataops_history(
            page=page,
            page_size=page_size,
            status=status,
            dataset=dataset,
        )

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve DataOps history",
        )
@app.get("/dataops/failure-analysis")
def dataops_failure_analysis(
    _principal: AuthenticatedPrincipal = Depends(require_permission("view_dataops_telemetry")),
):
    try:
        return get_dataops_failure_analysis()
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail="Unable to analyze DataOps failures"
        )


@app.get("/dataops/monitoring/summary")
def dataops_monitoring_summary(
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_pipeline_monitoring")
    ),
):
    try:
        return get_monitoring_summary()
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve pipeline monitoring summary",
        )


@app.get("/dataops/monitoring/runs")
def dataops_monitoring_runs(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    status: str | None = Query(default=None),
    dataset: str | None = Query(default=None, max_length=255),
    schema: str | None = Query(default=None, max_length=100),
    start_date: date | None = Query(default=None),
    end_date: date | None = Query(default=None),
    sort_by: str = Query(default="started_at"),
    sort_order: str = Query(default="desc"),
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_pipeline_monitoring")
    ),
):
    try:
        _validate_analytics_filters(
            dataset=dataset,
            schema=schema,
            start_date=start_date,
            end_date=end_date,
        )
        if status is not None and status.strip().lower() not in VALID_MONITORING_STATUSES:
            raise HTTPException(
                status_code=400,
                detail="Invalid status filter. Allowed: completed, failed, running",
            )
        if sort_by.strip().lower() not in VALID_SORT_BY:
            raise HTTPException(
                status_code=400,
                detail="Invalid sort_by field. Allowed: started_at, completed_at, duration_ms",
            )
        if sort_order.strip().lower() not in VALID_SORT_ORDER:
            raise HTTPException(
                status_code=400,
                detail="Invalid sort_order. Allowed: asc, desc",
            )

        return get_monitoring_runs(
            page=page,
            page_size=page_size,
            status=status,
            dataset=dataset,
            schema=schema,
            start_date=start_date,
            end_date=end_date,
            sort_by=sort_by,
            sort_order=sort_order,
        )
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve pipeline monitoring runs",
        )


@app.get("/dataops/monitoring/runs/{run_id}")
def dataops_monitoring_run_detail(
    run_id: str,
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_pipeline_monitoring")
    ),
):
    if not run_id or not run_id.strip():
        raise HTTPException(status_code=400, detail="Invalid run_id")
    try:
        record = get_monitoring_run_detail(run_id.strip())
        if not record:
            raise HTTPException(
                status_code=404,
                detail="DataOps run not found",
            )
        return record
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve pipeline run monitoring details",
        )


@app.get("/dataops/monitoring/performance")
def dataops_monitoring_performance(
    dataset: str | None = Query(default=None, max_length=255),
    schema: str | None = Query(default=None, max_length=100),
    start_date: date | None = Query(default=None),
    end_date: date | None = Query(default=None),
    granularity: str = Query(default="daily"),
    limit: int = Query(default=500, ge=1, le=1000),
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_pipeline_monitoring")
    ),
):
    try:
        _validate_analytics_filters(
            dataset=dataset,
            schema=schema,
            start_date=start_date,
            end_date=end_date,
            granularity=granularity,
        )
        if granularity.strip().lower() not in MONITORING_VALID_GRANULARITIES:
            raise HTTPException(
                status_code=400,
                detail="Invalid granularity filter. Allowed values: daily, weekly",
            )
        return get_monitoring_performance(
            dataset=dataset,
            schema=schema,
            start_date=start_date,
            end_date=end_date,
            granularity=granularity,
            limit=limit,
        )
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve pipeline performance trends",
        )


@app.get("/dataops/monitoring/failures")
def dataops_monitoring_failures(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    dataset: str | None = Query(default=None, max_length=255),
    category: str | None = Query(default=None, max_length=100),
    start_date: date | None = Query(default=None),
    end_date: date | None = Query(default=None),
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_pipeline_monitoring")
    ),
):
    try:
        _validate_analytics_filters(
            dataset=dataset,
            start_date=start_date,
            end_date=end_date,
        )
        if category is not None and not category.strip():
            raise HTTPException(status_code=400, detail="Invalid category filter")

        return get_monitoring_failures(
            page=page,
            page_size=page_size,
            dataset=dataset,
            category=category,
            start_date=start_date,
            end_date=end_date,
        )
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve pipeline failure monitoring data",
        )


def _validate_analytics_filters(
    *,
    dataset: str | None = None,
    schema: str | None = None,
    severity: str | None = None,
    start_date: date | None = None,
    end_date: date | None = None,
    granularity: str | None = None,
) -> None:
    if dataset is not None and not dataset.strip():
        raise HTTPException(
            status_code=400,
            detail="Invalid dataset filter",
        )

    if schema is not None and not schema.strip():
        raise HTTPException(
            status_code=400,
            detail="Invalid schema filter",
        )

    if severity is not None and severity.strip().lower() not in VALID_SEVERITIES:
        raise HTTPException(
            status_code=400,
            detail="Invalid severity filter",
        )

    if start_date is not None and end_date is not None and start_date > end_date:
        raise HTTPException(
            status_code=400,
            detail="start_date cannot be after end_date",
        )

    if (
        granularity is not None
        and granularity.strip().lower() not in VALID_GRANULARITIES
    ):
        raise HTTPException(
            status_code=400,
            detail="Invalid granularity filter. Allowed values: daily, weekly",
        )


@app.get("/dataops/intelligence/summary")
def dataops_intelligence_summary(
    dataset: str | None = Query(default=None, max_length=255),
    schema: str | None = Query(default=None, max_length=100),
    severity: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    _principal: AuthenticatedPrincipal = Depends(require_permission("view_dataops_telemetry")),
):
    try:
        _validate_analytics_filters(
            dataset=dataset,
            schema=schema,
            severity=severity,
        )

        return get_intelligence_summary(
            dataset=dataset,
            schema=schema,
            severity=severity,
            page=page,
            page_size=page_size,
        )

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve DataOps intelligence summary",
        )


@app.get("/dataops/intelligence/export")
def dataops_intelligence_export(
    format: str = Query(default="json"),
    dataset: str | None = Query(default=None, max_length=255),
    schema: str | None = Query(default=None, max_length=100),
    severity: str | None = Query(default=None),
    start_date: date | None = Query(default=None),
    end_date: date | None = Query(default=None),
    _principal: AuthenticatedPrincipal = Depends(require_permission("view_dataops_telemetry")),
):
    try:
        fmt = format.strip().lower()
        if fmt not in VALID_EXPORT_FORMATS:
            raise HTTPException(
                status_code=400,
                detail="Invalid export format. Supported formats: csv, json",
            )

        _validate_analytics_filters(
            dataset=dataset,
            schema=schema,
            severity=severity,
            start_date=start_date,
            end_date=end_date,
        )

        exported = export_intelligence_report(
            export_format=fmt,
            dataset=dataset,
            schema=schema,
            severity=severity,
            start_date=start_date,
            end_date=end_date,
        )

        return Response(
            content=exported["content"],
            media_type=exported["media_type"],
            headers={
                "Content-Disposition": f'attachment; filename="{exported["filename"]}"',
            },
        )

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to export DataOps intelligence report",
        )


@app.get("/dataops/intelligence/{run_id}")
def dataops_run_intelligence(
    run_id: str,
    _principal: AuthenticatedPrincipal = Depends(require_permission("view_dataops_telemetry")),
):
    try:
        record = get_run_intelligence(run_id)

        if not record:
            raise HTTPException(
                status_code=404,
                detail="DataOps run not found",
            )

        return record

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve DataOps intelligence",
        )


@app.get("/dataops/analytics/quality-trends")
def dataops_quality_trends(
    dataset: str | None = Query(default=None, max_length=255),
    start_date: date | None = Query(default=None),
    end_date: date | None = Query(default=None),
    granularity: str = Query(default="daily"),
    _principal: AuthenticatedPrincipal = Depends(require_permission("view_dataops_telemetry")),
):
    try:
        _validate_analytics_filters(
            dataset=dataset,
            start_date=start_date,
            end_date=end_date,
            granularity=granularity,
        )

        return get_quality_trends(
            dataset=dataset,
            start_date=start_date,
            end_date=end_date,
            granularity=granularity,
        )

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve quality trend analytics",
        )


@app.get("/dataops/analytics/root-cause-trends")
def dataops_root_cause_trends(
    dataset: str | None = Query(default=None, max_length=255),
    schema: str | None = Query(default=None, max_length=100),
    severity: str | None = Query(default=None),
    start_date: date | None = Query(default=None),
    end_date: date | None = Query(default=None),
    granularity: str = Query(default="daily"),
    _principal: AuthenticatedPrincipal = Depends(require_permission("view_dataops_telemetry")),
):
    try:
        _validate_analytics_filters(
            dataset=dataset,
            schema=schema,
            severity=severity,
            start_date=start_date,
            end_date=end_date,
            granularity=granularity,
        )

        return get_root_cause_trends(
            dataset=dataset,
            schema=schema,
            severity=severity,
            start_date=start_date,
            end_date=end_date,
            granularity=granularity,
        )

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve root cause trend analytics",
        )


@app.get("/dataops/analytics/executive-summary")
def dataops_executive_summary(
    dataset: str | None = Query(default=None, max_length=255),
    schema: str | None = Query(default=None, max_length=100),
    start_date: date | None = Query(default=None),
    end_date: date | None = Query(default=None),
    granularity: str = Query(default="daily"),
    _principal: AuthenticatedPrincipal = Depends(require_permission("view_dataops_telemetry")),
):
    try:
        _validate_analytics_filters(
            dataset=dataset,
            schema=schema,
            start_date=start_date,
            end_date=end_date,
            granularity=granularity,
        )

        return get_executive_summary(
            dataset=dataset,
            schema=schema,
            start_date=start_date,
            end_date=end_date,
            granularity=granularity,
        )

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve executive summary analytics",
        )


@app.get("/dataops/recommendations/summary")
def dataops_recommendations_summary(
    dataset: str | None = Query(default=None, max_length=255),
    schema: str | None = Query(default=None, max_length=100),
    severity: str | None = Query(default=None),
    remediation_type: str | None = Query(default=None),
    risk_level: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    _principal: AuthenticatedPrincipal = Depends(require_permission("view_dataops_telemetry")),
):
    try:
        _validate_analytics_filters(
            dataset=dataset,
            schema=schema,
            severity=severity,
        )

        if (
            remediation_type is not None
            and remediation_type.strip().lower() not in VALID_REMEDIATION_TYPES
        ):
            raise HTTPException(
                status_code=400,
                detail="Invalid remediation_type filter",
            )

        if (
            risk_level is not None
            and risk_level.strip().lower() not in VALID_RISK_LEVELS
        ):
            raise HTTPException(
                status_code=400,
                detail="Invalid risk_level filter",
            )

        return get_recommendations_summary(
            dataset=dataset,
            schema=schema,
            severity=severity,
            remediation_type=remediation_type,
            risk_level=risk_level,
            page=page,
            page_size=page_size,
        )

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve DataOps recommendations summary",
        )


@app.get("/dataops/recommendations/{run_id}")
def dataops_run_recommendations(
    run_id: str,
    _principal: AuthenticatedPrincipal = Depends(require_permission("view_dataops_telemetry")),
):
    try:
        record = get_run_recommendations(run_id)

        if not record:
            raise HTTPException(
                status_code=404,
                detail="DataOps run not found",
            )

        return record

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve DataOps recommendations",
        )


class ApprovalDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    reviewer_comments: str | None = Field(default=None, max_length=2000)

    @model_validator(mode="before")
    @classmethod
    def reject_client_role_escalation(cls, data):
        if isinstance(data, dict) and ("role" in data or "roles" in data):
            raise ValueError("Client-supplied role fields are not permitted")
        return data


def _handle_approval_decision(
    approval_id: str,
    target_status: str,
    payload: ApprovalDecisionRequest,
    principal: AuthenticatedPrincipal,
):
    try:
        return decide_approval(
            approval_id=approval_id,
            target_status=target_status,
            reviewer_id=principal.reviewer_id,
            reviewer_role=principal.role,
            reviewer_comments=payload.reviewer_comments,
        )

    except ApprovalNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    except ApprovalConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to process approval decision",
        )


@app.post("/dataops/approvals/sync")
def dataops_approvals_sync(
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_reviewer_roles")
    ),
):
    try:
        return sync_pending_approvals()
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to synchronize pending approvals",
        )


@app.get("/dataops/approvals")
def dataops_approvals_list(
    approval_status: str | None = Query(default=None),
    dataset: str | None = Query(default=None, max_length=255),
    schema: str | None = Query(default=None, max_length=100),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_approvals")
    ),
):
    try:
        _validate_analytics_filters(dataset=dataset, schema=schema)

        if (
            approval_status is not None
            and approval_status.strip().lower() not in VALID_APPROVAL_STATUSES
        ):
            raise HTTPException(
                status_code=400,
                detail="Invalid approval_status filter. Allowed: pending, approved, rejected",
            )

        return list_approvals(
            approval_status=approval_status,
            dataset=dataset,
            schema=schema,
            page=page,
            page_size=page_size,
        )

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve DataOps approvals",
        )


@app.get("/dataops/approvals/{approval_id}")
def dataops_approval_detail(
    approval_id: str,
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_audit_history")
    ),
):
    try:
        record = get_approval_details(approval_id)

        if not record:
            raise HTTPException(
                status_code=404,
                detail="Approval record not found",
            )

        return record

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve approval details",
        )


@app.post("/dataops/approvals/{approval_id}/approve")
def dataops_approve_recommendation(
    approval_id: str,
    payload: ApprovalDecisionRequest = Body(default_factory=ApprovalDecisionRequest),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("approve_recommendations")
    ),
):
    return _handle_approval_decision(approval_id, "approved", payload, principal)


@app.post("/dataops/approvals/{approval_id}/reject")
def dataops_reject_recommendation(
    approval_id: str,
    payload: ApprovalDecisionRequest = Body(default_factory=ApprovalDecisionRequest),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("reject_recommendations")
    ),
):
    return _handle_approval_decision(approval_id, "rejected", payload, principal)


@app.get("/dataops/remediation-plans/{approval_id}")
def dataops_remediation_plan(
    approval_id: str,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("generate_remediation_plan")
    ),
):
    if not approval_id or not approval_id.strip():
        raise HTTPException(
            status_code=400,
            detail="Invalid approval_id",
        )

    try:
        return generate_remediation_plan_for_approval(
            approval_id.strip(),
            requested_by=principal.reviewer_id,
        )

    except RemediationPlanNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    except RemediationPlanMissingRecommendationError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    except RemediationPlanEligibilityError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to generate remediation plan",
        )


class RemediationPreviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_changed_rows: int = Field(default=DEFAULT_MAX_CHANGED_ROWS, ge=1, le=500)
    max_changed_cells: int = Field(default=DEFAULT_MAX_CHANGED_CELLS, ge=1, le=2000)
    max_preview_records: int = Field(default=DEFAULT_MAX_PREVIEW_RECORDS, ge=1, le=100_000)


@app.post("/dataops/remediation-previews/{approval_id}")
def dataops_remediation_preview(
    approval_id: str,
    payload: RemediationPreviewRequest = Body(default_factory=RemediationPreviewRequest),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("preview_remediation")
    ),
):
    if not approval_id or not approval_id.strip():
        raise HTTPException(
            status_code=400,
            detail="Invalid approval_id",
        )

    try:
        return generate_remediation_preview(
            approval_id.strip(),
            requested_by=principal.reviewer_id,
            max_changed_rows=payload.max_changed_rows,
            max_changed_cells=payload.max_changed_cells,
            max_preview_records=payload.max_preview_records,
        )

    except RemediationPlanNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    except RemediationPlanMissingRecommendationError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    except RemediationPlanEligibilityError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

    except ArtifactSecurityError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to generate dry-run remediation preview",
        )


class RemediationValidationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_changed_rows: int = Field(default=DEFAULT_MAX_CHANGED_ROWS, ge=1, le=500)
    max_changed_cells: int = Field(default=DEFAULT_MAX_CHANGED_CELLS, ge=1, le=2000)
    max_preview_records: int = Field(default=DEFAULT_MAX_PREVIEW_RECORDS, ge=1, le=100_000)
    max_row_impact: int = Field(default=DEFAULT_MAX_ROW_IMPACT, ge=1, le=500)


@app.post("/dataops/remediation-validations/{approval_id}")
def dataops_remediation_validation(
    approval_id: str,
    payload: RemediationValidationRequest = Body(default_factory=RemediationValidationRequest),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("validate_remediation")
    ),
):
    if not approval_id or not approval_id.strip():
        raise HTTPException(
            status_code=400,
            detail="Invalid approval_id",
        )

    try:
        return generate_remediation_validation(
            approval_id.strip(),
            requested_by=principal.reviewer_id,
            max_changed_rows=payload.max_changed_rows,
            max_changed_cells=payload.max_changed_cells,
            max_preview_records=payload.max_preview_records,
            max_row_impact=payload.max_row_impact,
        )

    except RemediationPlanNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    except RemediationPlanMissingRecommendationError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    except RemediationPlanEligibilityError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

    except ArtifactSecurityError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to validate dry-run remediation preview",
        )


class RemediationApprovalSubmitRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    submission_comment: str | None = Field(default=None, max_length=2000)


class RemediationApprovalDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    review_comment: str | None = Field(default=None, max_length=2000)
    acknowledge_warnings: bool = False


def _handle_remediation_approval_decision(
    approval_id: str,
    target_status: str,
    payload: RemediationApprovalDecisionRequest,
    principal: AuthenticatedPrincipal,
):
    if not approval_id or not approval_id.strip():
        raise HTTPException(status_code=400, detail="Invalid approval_id")

    try:
        return decide_remediation_plan_approval(
            approval_id=approval_id.strip(),
            target_status=target_status,
            reviewer_id=principal.reviewer_id,
            reviewer_role=principal.role,
            review_comment=payload.review_comment,
            acknowledge_warnings=payload.acknowledge_warnings,
        )

    except RemediationApprovalNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    except (
        RemediationApprovalEligibilityError,
        RemediationApprovalConflictError,
        EvidenceIntegrityError,
    ) as exc:
        raise HTTPException(status_code=409, detail=str(exc))

    except (WarningAcknowledgmentRequiredError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to process remediation plan approval decision",
        )


@app.post("/dataops/remediation-approvals/submit/{source_approval_id}")
def dataops_submit_remediation_approval(
    source_approval_id: str,
    payload: RemediationApprovalSubmitRequest = Body(
        default_factory=RemediationApprovalSubmitRequest
    ),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("submit_remediation_approval")
    ),
):
    if not source_approval_id or not source_approval_id.strip():
        raise HTTPException(status_code=400, detail="Invalid source_approval_id")

    try:
        return submit_remediation_plan_for_approval(
            source_approval_id=source_approval_id.strip(),
            submitted_by=principal.reviewer_id,
            submitted_role=principal.role,
            submission_comment=payload.submission_comment,
        )

    except RemediationApprovalNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    except RemediationApprovalEligibilityError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

    except ArtifactSecurityError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to submit validated remediation plan for approval",
        )


@app.get("/dataops/remediation-approvals")
def dataops_remediation_approvals_list(
    approval_status: str | None = Query(default=None),
    dataset: str | None = Query(default=None, max_length=255),
    schema: str | None = Query(default=None, max_length=100),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_remediation_approvals")
    ),
):
    try:
        _validate_analytics_filters(dataset=dataset, schema=schema)

        if (
            approval_status is not None
            and approval_status.strip().lower() not in VALID_FINAL_APPROVAL_STATUSES
        ):
            raise HTTPException(
                status_code=400,
                detail="Invalid approval_status filter. Allowed: pending, approved, rejected",
            )

        return list_remediation_approvals(
            approval_status=approval_status,
            dataset=dataset,
            schema=schema,
            page=page,
            page_size=page_size,
        )

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve remediation plan approvals",
        )


@app.get("/dataops/remediation-approvals/{approval_id}")
def dataops_remediation_approval_detail(
    approval_id: str,
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_remediation_approvals")
    ),
):
    try:
        record = get_remediation_approval_details(approval_id)
        if not record:
            raise HTTPException(
                status_code=404,
                detail="Remediation plan approval record not found",
            )
        return record

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve remediation plan approval details",
        )


@app.post("/dataops/remediation-approvals/{approval_id}/approve")
def dataops_approve_remediation_plan(
    approval_id: str,
    payload: RemediationApprovalDecisionRequest = Body(
        default_factory=RemediationApprovalDecisionRequest
    ),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("approve_remediation_plan")
    ),
):
    return _handle_remediation_approval_decision(
        approval_id,
        "approved",
        payload,
        principal,
    )


@app.post("/dataops/remediation-approvals/{approval_id}/reject")
def dataops_reject_remediation_plan(
    approval_id: str,
    payload: RemediationApprovalDecisionRequest = Body(
        default_factory=RemediationApprovalDecisionRequest
    ),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("reject_remediation_plan")
    ),
):
    return _handle_remediation_approval_decision(
        approval_id,
        "rejected",
        payload,
        principal,
    )


class RemediationExecutionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    execution_notes: str | None = Field(default=None, max_length=2000)


@app.post("/dataops/remediation-executions/{approval_id}")
def dataops_execute_staging_remediation(
    approval_id: str,
    _payload: RemediationExecutionRequest = Body(
        default_factory=RemediationExecutionRequest
    ),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("execute_staging_remediation")
    ),
):
    if not approval_id or not approval_id.strip():
        raise HTTPException(status_code=400, detail="Invalid approval_id")

    try:
        return execute_staging_remediation(
            approval_id.strip(),
            actor_id=principal.reviewer_id,
            actor_role=principal.role,
        )

    except ExecutionNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    except ExecutionAuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc))

    except (
        ExecutionEligibilityError,
        ExecutionConflictError,
        ExecutionIntegrityError,
        ExecutionValidationError,
    ) as exc:
        raise HTTPException(status_code=409, detail=str(exc))

    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to execute controlled staging remediation",
        )


@app.get("/dataops/remediation-executions")
def dataops_remediation_executions_list(
    execution_status: str | None = Query(default=None),
    dataset: str | None = Query(default=None, max_length=255),
    run_id: str | None = Query(default=None, max_length=64),
    approval_id: str | None = Query(default=None, max_length=64),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_remediation_executions")
    ),
):
    try:
        _validate_analytics_filters(dataset=dataset, schema=None)

        if (
            execution_status is not None
            and execution_status.strip().lower() not in VALID_EXECUTION_STATUSES
        ):
            raise HTTPException(
                status_code=400,
                detail="Invalid execution_status filter. Allowed: pending, running, completed, failed, discarded",
            )

        return list_remediation_executions(
            execution_status=execution_status,
            dataset=dataset,
            run_id=run_id,
            approval_id=approval_id,
            page=page,
            page_size=page_size,
        )

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve staging remediation executions",
        )


@app.get("/dataops/remediation-executions/{execution_id}")
def dataops_remediation_execution_detail(
    execution_id: str,
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_remediation_executions")
    ),
):
    try:
        record = get_remediation_execution_details(execution_id)
        if not record:
            raise HTTPException(
                status_code=404,
                detail="Remediation execution record not found",
            )
        return record

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve remediation execution details",
        )


@app.get("/dataops/remediation-executions/{execution_id}/audit")
def dataops_remediation_execution_audit(
    execution_id: str,
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_remediation_executions")
    ),
):
    try:
        audit_bundle = get_complete_execution_audit(execution_id)
        if audit_bundle is None:
            raise HTTPException(
                status_code=404,
                detail="Remediation execution record not found",
            )
        return audit_bundle

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve remediation execution audit history",
        )


class ArtifactActionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str | None = Field(default=None, max_length=2000)


class RecoveryActionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    force_stale: bool = False


class RetentionCleanupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dry_run: bool = False
    confirm_cleanup: bool = True


@app.get("/dataops/remediation-executions/{execution_id}/diff")
def dataops_remediation_execution_diff(
    execution_id: str,
    max_changed_rows: int = Query(default=DEFAULT_MAX_CHANGED_ROWS, ge=1, le=500),
    max_changed_cells: int = Query(default=DEFAULT_MAX_CHANGED_CELLS, ge=1, le=2000),
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("inspect_remediation_artifacts")
    ),
):
    try:
        return compare_source_and_staging(
            execution_id,
            max_changed_rows=max_changed_rows,
            max_changed_cells=max_changed_cells,
        )

    except RecoveryNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    except (LifecycleConflictError, RecoveryArtifactIntegrityError) as exc:
        raise HTTPException(status_code=409, detail=str(exc))

    except ArtifactPathError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to compare source and staging artifacts",
        )


@app.post("/dataops/remediation-executions/{execution_id}/discard")
def dataops_remediation_execution_discard(
    execution_id: str,
    payload: ArtifactActionRequest = Body(default_factory=ArtifactActionRequest),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("discard_staging_artifact")
    ),
):
    try:
        return discard_staging_artifact(
            execution_id,
            actor_id=principal.reviewer_id,
            actor_role=principal.role,
            reason=payload.reason,
        )

    except RecoveryNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    except (LifecycleConflictError, RecoveryArtifactIntegrityError) as exc:
        raise HTTPException(status_code=409, detail=str(exc))

    except (ArtifactPathError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to discard staging artifact",
        )


@app.post("/dataops/remediation-executions/{execution_id}/archive")
def dataops_remediation_execution_archive(
    execution_id: str,
    payload: ArtifactActionRequest = Body(default_factory=ArtifactActionRequest),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("archive_staging_artifact")
    ),
):
    try:
        return archive_staging_artifact(
            execution_id,
            actor_id=principal.reviewer_id,
            actor_role=principal.role,
            reason=payload.reason,
        )

    except RecoveryNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    except (LifecycleConflictError, RecoveryArtifactIntegrityError) as exc:
        raise HTTPException(status_code=409, detail=str(exc))

    except (ArtifactPathError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to archive staging artifact",
        )


@app.get("/dataops/remediation-executions/{execution_id}/recovery")
def dataops_remediation_execution_recovery_inspect(
    execution_id: str,
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("inspect_remediation_artifacts")
    ),
):
    try:
        return inspect_recovery_state(execution_id)

    except RecoveryNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    except ArtifactPathError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to inspect execution recovery state",
        )


@app.post("/dataops/remediation-executions/{execution_id}/recover")
def dataops_remediation_execution_recover(
    execution_id: str,
    payload: RecoveryActionRequest = Body(default_factory=RecoveryActionRequest),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("recover_remediation_execution")
    ),
):
    try:
        return recover_interrupted_execution(
            execution_id,
            actor_id=principal.reviewer_id,
            actor_role=principal.role,
            force_stale=payload.force_stale,
        )

    except RecoveryNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    except (LifecycleConflictError, RecoveryArtifactIntegrityError) as exc:
        raise HTTPException(status_code=409, detail=str(exc))

    except (ArtifactPathError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to recover remediation execution state",
        )


@app.get("/dataops/remediation-artifacts/retention-preview")
def dataops_remediation_artifacts_retention_preview(
    principal: AuthenticatedPrincipal = Depends(
        require_permission("inspect_remediation_artifacts")
    ),
):
    try:
        return cleanup_expired_staging_artifacts(
            actor_id=principal.reviewer_id,
            actor_role=principal.role,
            dry_run=True,
        )

    except ArtifactPathError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to preview retention cleanup",
        )


@app.post("/dataops/remediation-artifacts/retention-cleanup")
def dataops_remediation_artifacts_retention_cleanup(
    payload: RetentionCleanupRequest = Body(default_factory=RetentionCleanupRequest),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_remediation_retention")
    ),
):
    if not payload.dry_run and not payload.confirm_cleanup:
        raise HTTPException(
            status_code=400,
            detail="Explicit confirm_cleanup=true is required for non-dry-run retention cleanup.",
        )
    try:
        return cleanup_expired_staging_artifacts(
            actor_id=principal.reviewer_id,
            actor_role=principal.role,
            dry_run=payload.dry_run,
        )

    except ArtifactPathError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to execute retention cleanup",
        )


async def _read_bounded_upload_bytes(
    file: UploadFile,
    *,
    allowed_formats: set[str] | None = None,
    max_bytes: int | None = None,
) -> tuple[str, bytes]:
    """Read an uploaded file stream up to max_bytes without saving temporary scratch files."""
    if not file.filename or not file.filename.strip():
        raise HTTPException(status_code=400, detail="Filename is required.")
    raw_name = file.filename.replace("\\", "/")
    if ".." in [p for p in raw_name.split("/") if p]:
        raise HTTPException(status_code=400, detail="Path traversal segments are not permitted.")
    valid_exts = allowed_formats if allowed_formats is not None else ALLOWED_FORMATS
    ext = Path(raw_name).suffix.lower()
    if ext not in valid_exts:
        labels = ", ".join(sorted(e.lstrip(".").upper() for e in valid_exts))
        raise HTTPException(
            status_code=400,
            detail=f"Supported formats: {labels}",
        )

    byte_limit = MAX_FILE_SIZE if max_bytes is None else max_bytes
    buf = bytearray()
    while chunk := await file.read(1024 * 1024):
        buf.extend(chunk)
        if len(buf) > byte_limit:
            raise HTTPException(status_code=413, detail=f"File exceeds {byte_limit // (1024 * 1024)} MB limit")

    if len(buf) == 0:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")

    return Path(raw_name).name, bytes(buf)


class ScheduleUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schedule_expression: str | None = Field(default=None, max_length=120)
    timezone_name: str | None = Field(default=None, max_length=64)
    description: str | None = Field(default=None, max_length=500)
    enabled: bool | None = None
    allow_overlap: bool | None = None
    priority: int | None = Field(default=None, ge=1, le=1000)
    max_attempts: int | None = Field(default=None, ge=1, le=20)


@app.post("/dataops/jobs/submit", status_code=202)
async def dataops_submit_background_job(
    file: UploadFile = File(...),
    job_type: str = Form(default="dataops_pipeline"),
    priority: int = Form(default=100),
    max_attempts: int = Form(default=3),
    scheduled_at: str | None = Form(default=None),
    idempotency_key: str | None = Form(default=None),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("submit_background_jobs")
    ),
):
    try:
        orig_name, payload_bytes = await _read_bounded_upload_bytes(file)

        parsed_scheduled: datetime | None = None
        if scheduled_at and scheduled_at.strip():
            try:
                parsed_scheduled = datetime.fromisoformat(scheduled_at.strip())
            except ValueError as exc:
                raise HTTPException(
                    status_code=400,
                    detail="Invalid scheduled_at ISO-8601 timestamp.",
                ) from exc

        return submit_background_job(
            original_filename=orig_name,
            payload_bytes=payload_bytes,
            created_by=principal.reviewer_id,
            created_role=principal.role,
            job_type=job_type,
            priority=priority,
            max_attempts=max_attempts,
            scheduled_at=parsed_scheduled,
            idempotency_key=idempotency_key,
        )
    except HTTPException:
        raise
    except (JobValidationError, JobArtifactSecurityError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to submit background DataOps job",
        )
    finally:
        await file.close()


@app.get("/dataops/jobs/workers/health")
def dataops_background_workers_health(
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_background_jobs")
    ),
):
    try:
        return get_workers_health()
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve worker health status",
        )


@app.post("/dataops/jobs/recover")
def dataops_recover_stale_background_jobs(
    principal: AuthenticatedPrincipal = Depends(
        require_permission("recover_background_jobs")
    ),
):
    db = JobSessionLocal()
    try:
        return recover_stale_jobs(db, actor_id=principal.reviewer_id)
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Unable to recover stale background jobs",
        )
    finally:
        db.close()


@app.post("/dataops/jobs/cleanup")
def dataops_cleanup_background_job_artifacts(
    retention_hours: float | None = Query(default=None, ge=0.0, le=8760.0),
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("cleanup_job_artifacts")
    ),
):
    db = JobSessionLocal()
    try:
        return cleanup_expired_job_artifacts(db, retention_hours=retention_hours)
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Unable to cleanup expired job artifacts",
        )
    finally:
        db.close()


@app.get("/dataops/jobs")
def dataops_list_background_jobs(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    status: str | None = Query(default=None),
    job_type: str | None = Query(default=None),
    dataset: str | None = Query(default=None, max_length=255),
    start_date: date | None = Query(default=None),
    end_date: date | None = Query(default=None),
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_background_jobs")
    ),
):
    try:
        _validate_analytics_filters(
            dataset=dataset,
            start_date=start_date,
            end_date=end_date,
        )
        if status is not None and status.strip().lower() not in VALID_JOB_STATUSES:
            raise HTTPException(status_code=400, detail="Invalid job status filter.")
        if job_type is not None and job_type.strip().lower() not in VALID_JOB_TYPES:
            raise HTTPException(status_code=400, detail="Invalid job_type filter.")

        return list_background_jobs(
            page=page,
            page_size=page_size,
            status=status,
            job_type=job_type,
            dataset=dataset,
            start_date=start_date,
            end_date=end_date,
        )
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve background jobs",
        )


@app.get("/dataops/jobs/{job_id}")
def dataops_background_job_detail(
    job_id: str,
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_background_jobs")
    ),
):
    if not job_id or not job_id.strip():
        raise HTTPException(status_code=400, detail="Invalid job_id")
    try:
        record = get_background_job_detail(job_id.strip())
        if not record:
            raise HTTPException(status_code=404, detail="Background job not found")
        return record
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve background job details",
        )


@app.post("/dataops/jobs/{job_id}/cancel")
def dataops_cancel_background_job(
    job_id: str,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("cancel_background_jobs")
    ),
):
    if not job_id or not job_id.strip():
        raise HTTPException(status_code=400, detail="Invalid job_id")
    try:
        return cancel_background_job(job_id.strip(), actor_id=principal.reviewer_id)
    except JobNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except JobConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except JobValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to cancel background job",
        )


@app.post("/dataops/jobs/{job_id}/retry")
def dataops_retry_background_job(
    job_id: str,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("retry_background_jobs")
    ),
):
    if not job_id or not job_id.strip():
        raise HTTPException(status_code=400, detail="Invalid job_id")
    try:
        return retry_background_job(job_id.strip(), actor_id=principal.reviewer_id)
    except JobNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except (JobConflictError, JobEligibilityError) as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except JobValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retry background job",
        )


@app.post("/dataops/schedules", status_code=201)
async def dataops_create_schedule(
    file: UploadFile = File(...),
    schedule_name: str = Form(...),
    schedule_type: str = Form(...),
    schedule_expression: str = Form(...),
    timezone_name: str = Form(default="UTC"),
    description: str | None = Form(default=None),
    allow_overlap: bool = Form(default=False),
    priority: int = Form(default=100),
    max_attempts: int = Form(default=3),
    job_type: str = Form(default="dataops_pipeline"),
    enabled: bool = Form(default=True),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_job_schedules")
    ),
):
    try:
        orig_name, payload_bytes = await _read_bounded_upload_bytes(file)
        return create_schedule(
            schedule_name=schedule_name,
            schedule_type=schedule_type,
            schedule_expression=schedule_expression,
            timezone_name=timezone_name,
            original_filename=orig_name,
            payload_bytes=payload_bytes,
            owner_id=principal.reviewer_id,
            owner_role=principal.role,
            description=description,
            allow_overlap=allow_overlap,
            priority=priority,
            max_attempts=max_attempts,
            job_type=job_type,
            enabled=enabled,
        )
    except HTTPException:
        raise
    except (ScheduleValidationError, JobArtifactSecurityError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except ScheduleConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to create scheduled job",
        )
    finally:
        await file.close()


@app.get("/dataops/schedules")
def dataops_list_schedules(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    enabled: bool | None = Query(default=None),
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_background_jobs")
    ),
):
    try:
        return list_schedules(page=page, page_size=page_size, enabled=enabled)
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve schedules",
        )


@app.get("/dataops/schedules/{schedule_id}")
def dataops_schedule_detail(
    schedule_id: str,
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_background_jobs")
    ),
):
    if not schedule_id or not schedule_id.strip():
        raise HTTPException(status_code=400, detail="Invalid schedule_id")
    try:
        record = get_schedule_detail(schedule_id.strip())
        if not record:
            raise HTTPException(status_code=404, detail="Schedule not found")
        return record
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve schedule details",
        )


@app.patch("/dataops/schedules/{schedule_id}")
def dataops_update_schedule(
    schedule_id: str,
    payload: ScheduleUpdateRequest = Body(...),
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_job_schedules")
    ),
):
    try:
        return update_schedule(
            schedule_id.strip(),
            schedule_expression=payload.schedule_expression,
            timezone_name=payload.timezone_name,
            description=payload.description,
            enabled=payload.enabled,
            allow_overlap=payload.allow_overlap,
            priority=payload.priority,
            max_attempts=payload.max_attempts,
        )
    except ScheduleNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ScheduleValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except ScheduleConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to update schedule",
        )


@app.delete("/dataops/schedules/{schedule_id}")
def dataops_delete_schedule(
    schedule_id: str,
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_job_schedules")
    ),
):
    try:
        return delete_schedule(schedule_id.strip())
    except ScheduleNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to delete schedule",
        )


@app.post("/dataops/schedules/{schedule_id}/pause")
def dataops_pause_schedule(
    schedule_id: str,
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_job_schedules")
    ),
):
    try:
        return pause_or_resume_schedule(schedule_id.strip(), resume=False)
    except ScheduleNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to pause schedule",
        )


@app.post("/dataops/schedules/{schedule_id}/resume")
def dataops_resume_schedule(
    schedule_id: str,
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_job_schedules")
    ),
):
    try:
        return pause_or_resume_schedule(schedule_id.strip(), resume=True)
    except ScheduleNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to resume schedule",
        )


class NotificationActionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    comment: str | None = Field(default=None, max_length=1000)


class AlertRuleCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_name: str = Field(..., min_length=1, max_length=120)
    event_type: str = Field(..., min_length=1, max_length=60)
    severity: str = Field(default="high", min_length=1, max_length=20)
    enabled: bool = True
    cooldown_seconds: int = Field(default=300, ge=0, le=86400)
    threshold_configuration: dict = Field(default_factory=dict)
    channel_configuration: dict = Field(default_factory=lambda: {"channels": ["in_app"]})


class AlertRuleUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    severity: str | None = Field(default=None, max_length=20)
    cooldown_seconds: int | None = Field(default=None, ge=0, le=86400)
    threshold_configuration: dict | None = None
    channel_configuration: dict | None = None


@app.get("/dataops/notifications/summary")
def dataops_notifications_summary(
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_notifications")
    ),
):
    try:
        return get_notifications_summary()
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve notification summary",
        )


@app.get("/dataops/notifications/channels")
def dataops_notifications_channels(
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_notifications")
    ),
):
    try:
        return {
            "dispatcher_enabled_config": is_dispatcher_enabled(),
            "channels": get_all_channel_statuses(),
        }
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve notification channel status",
        )


@app.get("/dataops/notifications/deliveries")
def dataops_notifications_deliveries(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    channel: str | None = Query(default=None),
    delivery_status: str | None = Query(default=None),
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_notifications")
    ),
):
    try:
        return list_notification_deliveries(
            page=page,
            page_size=page_size,
            channel=channel,
            delivery_status=delivery_status,
        )
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve notification deliveries",
        )


@app.post("/dataops/notifications/deliveries/recover")
def dataops_recover_notification_deliveries(
    principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_notification_deliveries")
    ),
):
    db = NotificationSessionLocal()
    try:
        return recover_stale_deliveries(db, actor_id=principal.reviewer_id)
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Unable to recover notification deliveries",
        )
    finally:
        db.close()


@app.post("/dataops/notifications/deliveries/{delivery_id}/retry")
def dataops_retry_notification_delivery(
    delivery_id: str,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_notification_deliveries")
    ),
):
    try:
        return retry_failed_delivery(
            delivery_id=delivery_id.strip(),
            actor_id=principal.reviewer_id,
            actor_role=principal.role,
        )
    except NotificationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except NotificationConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retry notification delivery",
        )


@app.get("/dataops/notifications")
def dataops_list_notifications(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    event_type: str | None = Query(default=None),
    start_date: date | None = Query(default=None),
    end_date: date | None = Query(default=None),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_notifications")
    ),
):
    try:
        _validate_analytics_filters(start_date=start_date, end_date=end_date)
        if severity is not None and severity.strip().lower() not in ALERT_VALID_SEVERITIES:
            raise HTTPException(status_code=400, detail="Invalid severity filter.")
        if status is not None and status.strip().lower() not in VALID_NOTIFICATION_STATUSES:
            raise HTTPException(status_code=400, detail="Invalid status filter.")
        if event_type is not None and event_type.strip().lower() not in VALID_ALERT_EVENT_TYPES:
            raise HTTPException(status_code=400, detail="Invalid event_type filter.")

        return list_notifications(
            page=page,
            page_size=page_size,
            severity=severity,
            status=status,
            event_type=event_type,
            start_date=start_date,
            end_date=end_date,
            principal_id=principal.reviewer_id,
            principal_role=principal.role,
        )
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve notifications",
        )


@app.get("/dataops/notifications/{notification_id}")
def dataops_notification_detail(
    notification_id: str,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_notifications")
    ),
):
    try:
        record = get_notification_detail(
            notification_id.strip(),
            principal_id=principal.reviewer_id,
            principal_role=principal.role,
        )
        if not record:
            raise HTTPException(status_code=404, detail="Notification not found")
        return record
    except NotificationOwnershipError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve notification details",
        )


def _handle_notification_transition(
    notification_id: str,
    target_status: str,
    payload: NotificationActionRequest,
    principal: AuthenticatedPrincipal,
):
    try:
        return transition_notification_status(
            notification_id=notification_id.strip(),
            target_status=target_status,
            actor_id=principal.reviewer_id,
            actor_role=principal.role,
            comment=payload.comment,
        )
    except NotificationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except NotificationOwnershipError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except NotificationConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except Exception:
        raise HTTPException(
            status_code=500,
            detail=f"Unable to mark notification as {target_status}",
        )


@app.post("/dataops/notifications/{notification_id}/read")
def dataops_mark_notification_read(
    notification_id: str,
    payload: NotificationActionRequest = Body(default_factory=NotificationActionRequest),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_notification_state")
    ),
):
    return _handle_notification_transition(notification_id, "read", payload, principal)


@app.post("/dataops/notifications/{notification_id}/acknowledge")
def dataops_acknowledge_notification(
    notification_id: str,
    payload: NotificationActionRequest = Body(default_factory=NotificationActionRequest),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_notification_state")
    ),
):
    return _handle_notification_transition(notification_id, "acknowledged", payload, principal)


@app.post("/dataops/notifications/{notification_id}/resolve")
def dataops_resolve_notification(
    notification_id: str,
    payload: NotificationActionRequest = Body(default_factory=NotificationActionRequest),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_notification_state")
    ),
):
    return _handle_notification_transition(notification_id, "resolved", payload, principal)


@app.get("/dataops/alert-rules")
def dataops_list_alert_rules(
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_notifications")
    ),
):
    db = NotificationSessionLocal()
    try:
        return {"rules": list_alert_rules(db)}
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve alert rules",
        )
    finally:
        db.close()


@app.post("/dataops/alert-rules", status_code=201)
def dataops_create_alert_rule(
    payload: AlertRuleCreateRequest = Body(...),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_alert_rules")
    ),
):
    db = NotificationSessionLocal()
    try:
        return create_alert_rule(
            db,
            rule_name=payload.rule_name,
            event_type=payload.event_type,
            severity=payload.severity,
            enabled=payload.enabled,
            cooldown_seconds=payload.cooldown_seconds,
            threshold_configuration=payload.threshold_configuration,
            channel_configuration=payload.channel_configuration,
            actor_id=principal.reviewer_id,
            actor_role=principal.role,
        )
    except AlertRuleValidationError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc))
    except AlertRuleConflictError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail=str(exc))
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Unable to create alert rule",
        )
    finally:
        db.close()


@app.patch("/dataops/alert-rules/{rule_id}")
def dataops_update_alert_rule(
    rule_id: str,
    payload: AlertRuleUpdateRequest = Body(...),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_alert_rules")
    ),
):
    db = NotificationSessionLocal()
    try:
        return update_alert_rule(
            db,
            rule_id=rule_id.strip(),
            enabled=payload.enabled,
            severity=payload.severity,
            cooldown_seconds=payload.cooldown_seconds,
            threshold_configuration=payload.threshold_configuration,
            channel_configuration=payload.channel_configuration,
            actor_id=principal.reviewer_id,
            actor_role=principal.role,
        )
    except AlertRuleNotFoundError as exc:
        db.rollback()
        raise HTTPException(status_code=404, detail=str(exc))
    except AlertRuleValidationError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc))
    except HTTPException:
        raise
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Unable to update alert rule",
        )
    finally:
        db.close()


class RetentionPolicyCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy_name: str = Field(..., min_length=1, max_length=120)
    artifact_type: str = Field(..., min_length=1, max_length=40)
    retention_days: int = Field(default=30, ge=1, le=3650)
    enabled: bool = True
    archive_before_delete: bool = False
    minimum_age_hours: int = Field(default=24, ge=0, le=8760)
    preserve_if_referenced: bool = True


class RetentionPolicyUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    retention_days: int | None = Field(default=None, ge=1, le=3650)
    enabled: bool | None = None
    archive_before_delete: bool | None = None
    minimum_age_hours: int | None = Field(default=None, ge=0, le=8760)
    preserve_if_referenced: bool | None = None


class StorageCleanupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dry_run: bool = True
    confirm_cleanup: bool = False
    artifact_type: str | None = Field(default=None, max_length=40)


class IntegrityCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    artifact_id: str | None = Field(default=None, max_length=64)
    limit: int = Field(default=50, ge=1, le=500)


class RetentionHoldRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    retention_hold: bool
    reason: str | None = Field(default=None, max_length=500)


@app.get("/dataops/storage/summary")
def dataops_storage_summary(
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_storage_inventory")
    ),
):
    db = StorageSessionLocal()
    try:
        return get_storage_summary(db)
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve storage summary",
        )
    finally:
        db.close()


@app.get("/dataops/storage/artifacts")
def dataops_storage_artifacts_inventory(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    artifact_type: str | None = Query(default=None),
    artifact_status: str | None = Query(default=None),
    integrity_status: str | None = Query(default=None),
    registered: bool | None = Query(default=None),
    start_date: date | None = Query(default=None),
    end_date: date | None = Query(default=None),
    min_size_bytes: int | None = Query(default=None, ge=0),
    max_size_bytes: int | None = Query(default=None, ge=0),
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_storage_inventory")
    ),
):
    try:
        _validate_analytics_filters(start_date=start_date, end_date=end_date)
        if artifact_type is not None and artifact_type.strip().lower() not in VALID_ARTIFACT_TYPES:
            raise HTTPException(status_code=400, detail="Invalid artifact_type filter.")
        if artifact_status is not None and artifact_status.strip().lower() not in (VALID_ARTIFACT_STATUSES | {"unregistered"}):
            raise HTTPException(status_code=400, detail="Invalid artifact_status filter.")
        if integrity_status is not None and integrity_status.strip().lower() not in VALID_INTEGRITY_STATUSES:
            raise HTTPException(status_code=400, detail="Invalid integrity_status filter.")
        if min_size_bytes is not None and max_size_bytes is not None and min_size_bytes > max_size_bytes:
            raise HTTPException(status_code=400, detail="min_size_bytes cannot exceed max_size_bytes.")
    except HTTPException:
        raise

    db = StorageSessionLocal()
    try:
        return query_artifact_inventory(
            db,
            page=page,
            page_size=page_size,
            artifact_type=artifact_type.strip().lower() if artifact_type else None,
            artifact_status=artifact_status.strip().lower() if artifact_status else None,
            integrity_status=integrity_status.strip().lower() if integrity_status else None,
            registered=registered,
            start_date=start_date,
            end_date=end_date,
            min_size_bytes=min_size_bytes,
            max_size_bytes=max_size_bytes,
        )
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve artifact inventory",
        )
    finally:
        db.close()


@app.get("/dataops/storage/artifacts/{artifact_id}")
def dataops_storage_artifact_detail(
    artifact_id: str,
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_storage_inventory")
    ),
):
    db = StorageSessionLocal()
    try:
        rec = (
            db.query(ArtifactRegistry)
            .filter(ArtifactRegistry.artifact_id == artifact_id.strip())
            .first()
        )
        if not rec:
            raise HTTPException(status_code=404, detail="Artifact not found in registry")
        audits = (
            db.query(ArtifactStorageAuditLog)
            .filter(ArtifactStorageAuditLog.artifact_id == rec.artifact_id)
            .order_by(ArtifactStorageAuditLog.created_at.asc(), ArtifactStorageAuditLog.id.asc())
            .all()
        )
        out = serialize_artifact(rec)
        out["audit_history"] = [
            {
                "audit_id": a.audit_id,
                "action": a.action,
                "actor_id": a.actor_id,
                "actor_role": a.actor_role,
                "previous_status": a.previous_status,
                "new_status": a.new_status,
                "details": a.details,
                "created_at": a.created_at.isoformat() if a.created_at else None,
            }
            for a in audits
        ]
        return out
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve artifact details",
        )
    finally:
        db.close()


@app.post("/dataops/storage/artifacts/{artifact_id}/retention-hold")
def dataops_storage_artifact_hold(
    artifact_id: str,
    payload: RetentionHoldRequest = Body(...),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_storage_retention")
    ),
):
    db = StorageSessionLocal()
    try:
        rec = (
            db.query(ArtifactRegistry)
            .filter(ArtifactRegistry.artifact_id == artifact_id.strip())
            .first()
        )
        if not rec:
            raise HTTPException(status_code=404, detail="Artifact not found in registry")
        rec.retention_hold = bool(payload.retention_hold)
        record_storage_audit(
            db,
            action="retention_hold_updated",
            actor_id=principal.reviewer_id,
            actor_role=principal.role,
            artifact_id=rec.artifact_id,
            new_status="hold_enabled" if rec.retention_hold else "hold_released",
            details=payload.reason or f"Retention hold set to {rec.retention_hold}.",
        )
        db.commit()
        db.refresh(rec)
        return serialize_artifact(rec)
    except HTTPException:
        db.rollback()
        raise
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Unable to update artifact retention hold",
        )
    finally:
        db.close()


@app.get("/dataops/storage/retention-policies")
def dataops_list_retention_policies(
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_storage_inventory")
    ),
):
    db = StorageSessionLocal()
    try:
        return {"policies": list_retention_policies(db)}
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve retention policies",
        )
    finally:
        db.close()


@app.post("/dataops/storage/retention-policies", status_code=201)
def dataops_create_retention_policy(
    payload: RetentionPolicyCreateRequest = Body(...),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_storage_retention")
    ),
):
    db = StorageSessionLocal()
    try:
        return create_retention_policy(
            db,
            policy_name=payload.policy_name,
            artifact_type=payload.artifact_type.strip().lower(),
            retention_days=payload.retention_days,
            enabled=payload.enabled,
            archive_before_delete=payload.archive_before_delete,
            minimum_age_hours=payload.minimum_age_hours,
            preserve_if_referenced=payload.preserve_if_referenced,
            actor_id=principal.reviewer_id,
            actor_role=principal.role,
        )
    except RetentionPolicyValidationError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc))
    except RetentionPolicyConflictError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail=str(exc))
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Unable to create retention policy",
        )
    finally:
        db.close()


@app.patch("/dataops/storage/retention-policies/{policy_id}")
def dataops_update_retention_policy(
    policy_id: str,
    payload: RetentionPolicyUpdateRequest = Body(...),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_storage_retention")
    ),
):
    db = StorageSessionLocal()
    try:
        return update_retention_policy(
            db,
            policy_id=policy_id.strip(),
            retention_days=payload.retention_days,
            enabled=payload.enabled,
            archive_before_delete=payload.archive_before_delete,
            minimum_age_hours=payload.minimum_age_hours,
            preserve_if_referenced=payload.preserve_if_referenced,
            actor_id=principal.reviewer_id,
            actor_role=principal.role,
        )
    except RetentionPolicyNotFoundError as exc:
        db.rollback()
        raise HTTPException(status_code=404, detail=str(exc))
    except RetentionPolicyValidationError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc))
    except HTTPException:
        raise
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Unable to update retention policy",
        )
    finally:
        db.close()


@app.get("/dataops/storage/cleanup-preview")
def dataops_storage_cleanup_preview(
    artifact_type: str | None = Query(default=None),
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_storage_inventory")
    ),
):
    if artifact_type is not None and artifact_type.strip().lower() not in VALID_ARTIFACT_TYPES:
        raise HTTPException(status_code=400, detail="Invalid artifact_type filter.")
    db = StorageSessionLocal()
    try:
        return preview_storage_cleanup(
            db,
            artifact_type=artifact_type.strip().lower() if artifact_type else None,
        )
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Unable to preview storage cleanup",
        )
    finally:
        db.close()


@app.post("/dataops/storage/cleanup")
def dataops_storage_cleanup_execute(
    payload: StorageCleanupRequest = Body(default_factory=StorageCleanupRequest),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_storage_retention")
    ),
):
    if payload.artifact_type is not None and payload.artifact_type.strip().lower() not in VALID_ARTIFACT_TYPES:
        raise HTTPException(status_code=400, detail="Invalid artifact_type filter.")
    if not payload.dry_run and not payload.confirm_cleanup:
        raise HTTPException(
            status_code=400,
            detail="Explicit confirm_cleanup=true is required for non-dry-run cleanup execution.",
        )

    db = StorageSessionLocal()
    try:
        return execute_storage_cleanup(
            db,
            dry_run=payload.dry_run,
            confirm_cleanup=payload.confirm_cleanup,
            artifact_type=payload.artifact_type.strip().lower() if payload.artifact_type else None,
            actor_id=principal.reviewer_id,
            actor_role=principal.role,
        )
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Unable to execute storage retention cleanup",
        )
    finally:
        db.close()


@app.post("/dataops/storage/integrity-check")
def dataops_storage_integrity_check(
    payload: IntegrityCheckRequest = Body(default_factory=IntegrityCheckRequest),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("verify_artifact_integrity")
    ),
):
    db = StorageSessionLocal()
    try:
        return run_integrity_check(
            db,
            artifact_id=payload.artifact_id.strip() if payload.artifact_id else None,
            limit=payload.limit,
            actor_id=principal.reviewer_id,
            actor_role=principal.role,
        )
    except ArtifactRegistryNotFoundError as exc:
        db.rollback()
        raise HTTPException(status_code=404, detail=str(exc))
    except HTTPException:
        db.rollback()
        raise
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Unable to execute artifact integrity verification",
        )
    finally:
        db.close()


# =============================================================================
# Phase 2 Auth Maintenance & Autonomous Data Operations / BI Platform Endpoints
# =============================================================================


class BIConnectorIngestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_mode: str = Field(default="records", max_length=32)
    source_name: str = Field(default="api_connector", max_length=120)
    filename: str | None = Field(default=None, max_length=255)
    dataset_name: str | None = Field(default=None, max_length=255)
    dataset_id: str | None = Field(default=None, max_length=120)
    idempotency_key: str | None = Field(default=None, max_length=160)
    force_reingest: bool = False
    allowed_roles: list[str] | None = None
    records: list[dict] | None = None
    connector_table: str | None = Field(default=None, max_length=120)
    limit: int = Field(default=1000, ge=1, le=50000)


class BICleaningRuleCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=120)
    rule_type: str = Field(..., min_length=1, max_length=64)
    target_column: str | None = Field(default=None, max_length=120)
    dataset_id: str | None = Field(default=None, max_length=120)
    config: dict | None = None
    mode: str | None = Field(default=None, max_length=32)
    enabled: bool = True


class BICleaningRuleApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approved: bool


class BIChartQueryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dataset_id: str | None = Field(default=None, min_length=1, max_length=120)
    source_kind: str = Field(default="uploaded_dataset", max_length=32)
    canonical_metric_id: str | None = Field(default=None, min_length=1, max_length=64)
    chart_type: str = Field(..., min_length=1, max_length=32)
    x_field: str | None = Field(default=None, min_length=1, max_length=120)
    y_field: str | None = Field(default=None, max_length=120)
    aggregation: str | None = Field(default=None, max_length=16)
    group_by_field: str | None = Field(default=None, max_length=120)
    filters: list[dict] | dict | None = None
    date_field: str | None = Field(default=None, max_length=120)
    date_from: str | None = Field(default=None, max_length=64)
    date_to: str | None = Field(default=None, max_length=64)
    limit_rows: int = Field(default=50, ge=1, le=200)
    include_sensitive: bool = False
    default_currency: str | None = Field(default=None, max_length=8)
    query_options: dict[str, Any] | None = None


class BISavedChartCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dataset_id: str | None = Field(default=None, min_length=1, max_length=120)
    source_kind: str = Field(default="uploaded_dataset", max_length=32)
    canonical_metric_id: str | None = Field(default=None, min_length=1, max_length=64)
    title: str = Field(..., min_length=1, max_length=180)
    chart_type: str = Field(..., min_length=1, max_length=32)
    x_field: str | None = Field(default=None, min_length=1, max_length=120)
    y_field: str | None = Field(default=None, max_length=120)
    aggregation: str | None = Field(default=None, max_length=16)
    group_by_field: str | None = Field(default=None, max_length=120)
    filters: list[dict] | dict | None = None
    date_field: str | None = Field(default=None, max_length=120)
    date_from: str | None = Field(default=None, max_length=64)
    date_to: str | None = Field(default=None, max_length=64)
    description: str | None = Field(default=None, max_length=500)
    limit_rows: int = Field(default=50, ge=1, le=200)
    is_pinned_to_dashboard: bool = True
    display_order: int = Field(default=0, ge=0, le=10000)
    default_currency: str | None = Field(default=None, max_length=8)
    query_options: dict[str, Any] | None = None


class BISavedChartUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_kind: str | None = Field(default=None, max_length=32)
    canonical_metric_id: str | None = Field(default=None, min_length=1, max_length=64)
    title: str | None = Field(default=None, min_length=1, max_length=180)
    description: str | None = Field(default=None, max_length=500)
    chart_type: str | None = Field(default=None, min_length=1, max_length=32)
    x_field: str | None = Field(default=None, min_length=1, max_length=120)
    y_field: str | None = Field(default=None, max_length=120)
    aggregation: str | None = Field(default=None, max_length=16)
    group_by_field: str | None = Field(default=None, max_length=120)
    filters: list[dict] | dict | None = None
    date_field: str | None = Field(default=None, max_length=120)
    date_from: str | None = Field(default=None, max_length=64)
    date_to: str | None = Field(default=None, max_length=64)
    limit_rows: int | None = Field(default=None, ge=1, le=200)
    is_pinned_to_dashboard: bool | None = None
    display_order: int | None = Field(default=None, ge=0, le=10000)
    default_currency: str | None = Field(default=None, max_length=8)
    query_options: dict[str, Any] | None = None


class BIDailyTriggerRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    filename: str | None = Field(default=None, max_length=255)
    dataset_name: str | None = Field(default=None, max_length=255)
    dataset_id: str | None = Field(default=None, max_length=120)
    idempotency_key: str | None = Field(default=None, max_length=160)
    force_reingest: bool = False
    allowed_roles: list[str] | None = None
    records: list[dict] | None = None
    connector_table: str | None = Field(default=None, max_length=120)
    enqueue_as_job: bool = False


def _parse_allowed_roles_form(raw_roles: str | None) -> list[str] | None:
    if raw_roles is None or not raw_roles.strip():
        return None
    text_val = raw_roles.strip()
    if text_val.startswith("["):
        import json as _json
        try:
            loaded = _json.loads(text_val)
            if not isinstance(loaded, list):
                raise HTTPException(status_code=400, detail="allowed_roles JSON must be an array.")
            return [str(item).strip() for item in loaded if str(item).strip()]
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid allowed_roles JSON.")
    return [part.strip() for part in text_val.split(",") if part.strip()]


@app.post("/auth/maintenance/cleanup")
def auth_maintenance_cleanup(
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_storage_retention")
    ),
):
    return run_auth_cleanup_maintenance(force=True)


@app.post("/dataops/ingestion/upload", status_code=201)
async def bi_ingestion_upload(
    file: UploadFile = File(...),
    dataset_name: str | None = Form(default=None),
    dataset_id: str | None = Form(default=None),
    source_name: str = Form(default="manual_upload"),
    idempotency_key: str | None = Form(default=None),
    force_reingest: bool = Form(default=False),
    allowed_roles: str | None = Form(default=None),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("ingest_dataset_batch")
    ),
):
    try:
        orig_name, payload_bytes = await _read_bounded_upload_bytes(file)
        parsed_roles = _parse_allowed_roles_form(allowed_roles)
        connector = UploadedBytesConnector(
            filename=orig_name,
            payload_bytes=payload_bytes,
            source_name=source_name,
        )
        return ingest_from_connector(
            connector,
            dataset_name=dataset_name,
            dataset_id=dataset_id,
            idempotency_key=idempotency_key,
            force_reingest=force_reingest,
            allowed_roles=parsed_roles,
            principal=principal,
        )
    except HTTPException:
        raise
    except (IngestionValidationError, CleaningValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except (IngestionForbiddenError, CleaningForbiddenError) as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except (IngestionNotFoundError, CleaningNotFoundError) as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except IngestionConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except Exception:
        raise HTTPException(status_code=500, detail="Unable to process dataset upload")
    finally:
        await file.close()


@app.post("/dataops/ingestion/connector", status_code=201)
def bi_ingestion_connector(
    payload: BIConnectorIngestRequest,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("ingest_dataset_batch")
    ),
):
    try:
        mode = (payload.source_mode or "records").strip().lower()
        if mode == "database_table":
            if not payload.connector_table:
                raise IngestionValidationError("connector_table is required for database_table mode.")
            connector = DatabaseTableConnector(
                table_name=payload.connector_table,
                limit=payload.limit,
            )
        elif mode == "records":
            if not payload.records:
                raise IngestionValidationError("records is required for records mode.")
            connector = InlineRecordsConnector(
                records=payload.records,
                filename=payload.filename or f"{payload.dataset_id or payload.dataset_name or 'connector'}.json",
                source_name=payload.source_name,
            )
        else:
            raise IngestionValidationError(f"Unsupported source_mode '{payload.source_mode}'.")

        return ingest_from_connector(
            connector,
            dataset_name=payload.dataset_name,
            dataset_id=payload.dataset_id,
            idempotency_key=payload.idempotency_key,
            force_reingest=payload.force_reingest,
            allowed_roles=payload.allowed_roles,
            principal=principal,
        )
    except (IngestionValidationError, CleaningValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except (IngestionForbiddenError, CleaningForbiddenError) as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except (IngestionNotFoundError, CleaningNotFoundError) as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except IngestionConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except Exception:
        raise HTTPException(status_code=500, detail="Unable to ingest from connector")


@app.get("/dataops/ingestion/batches")
def bi_list_ingestion_batches(
    dataset_id: str | None = Query(default=None),
    status: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=30, ge=1, le=100),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    return list_ingestion_batches(
        principal=principal,
        dataset_id=dataset_id,
        status=status,
        page=page,
        page_size=page_size,
    )


@app.get("/dataops/ingestion/batches/{batch_id}")
def bi_get_ingestion_batch(
    batch_id: str,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    try:
        return get_ingestion_batch_detail(batch_id, principal=principal)
    except IngestionNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except IngestionForbiddenError as exc:
        raise HTTPException(status_code=403, detail=str(exc))


@app.post("/dataops/ingestion/batches/{batch_id}/retry")
def bi_retry_ingestion_batch(
    batch_id: str,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("ingest_dataset_batch")
    ),
):
    try:
        return retry_ingestion_batch(batch_id, principal=principal)
    except (IngestionValidationError, CleaningValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except (IngestionForbiddenError, CleaningForbiddenError) as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except (IngestionNotFoundError, CleaningNotFoundError) as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except IngestionConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@app.post("/dataops/cleaning/rules", status_code=201)
def bi_create_cleaning_rule(
    payload: BICleaningRuleCreateRequest,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_cleaning_rules")
    ),
):
    try:
        return create_cleaning_rule(
            name=payload.name,
            rule_type=payload.rule_type,
            target_column=payload.target_column,
            dataset_id=payload.dataset_id,
            config=payload.config,
            mode=payload.mode,
            enabled=payload.enabled,
            principal=principal,
        )
    except (CleaningValidationError, IngestionValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except (CleaningForbiddenError, IngestionForbiddenError) as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except (CleaningNotFoundError, IngestionNotFoundError) as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/dataops/cleaning/rules")
def bi_list_cleaning_rules(
    dataset_id: str | None = Query(default=None),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    try:
        return list_cleaning_rules(dataset_id=dataset_id, principal=principal)
    except CleaningForbiddenError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except CleaningNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.post("/dataops/cleaning/rules/{rule_id}/approval")
def bi_approve_cleaning_rule(
    rule_id: str,
    payload: BICleaningRuleApprovalRequest,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("approve_cleaning_rules")
    ),
):
    try:
        return approve_cleaning_rule(rule_id, approved=payload.approved, principal=principal)
    except CleaningForbiddenError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except CleaningNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.post("/dataops/cleaning/batches/{batch_id}/preview")
def bi_preview_batch_cleaning(
    batch_id: str,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("preview_cleaning")
    ),
):
    try:
        return preview_batch_cleaning(batch_id, principal=principal)
    except (CleaningValidationError, IngestionValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except (CleaningForbiddenError, IngestionForbiddenError) as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except (CleaningNotFoundError, IngestionNotFoundError) as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.post("/dataops/cleaning/batches/{batch_id}/apply")
def bi_apply_batch_cleaning(
    batch_id: str,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("approve_cleaning_rules")
    ),
):
    try:
        return apply_batch_cleaning(batch_id, principal=principal)
    except (CleaningValidationError, IngestionValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except (CleaningForbiddenError, IngestionForbiddenError) as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except (CleaningNotFoundError, IngestionNotFoundError) as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/dataops/cleaning/batches/{batch_id}/logs")
def bi_get_cleaning_logs(
    batch_id: str,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    try:
        return get_batch_cleaning_logs(batch_id, principal=principal)
    except CleaningForbiddenError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except CleaningNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/dataops/cleaning/batches/{batch_id}/quarantine")
def bi_get_cleaning_quarantine(
    batch_id: str,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    try:
        return list_batch_quarantine_records(
            batch_id,
            principal=principal,
            page=page,
            page_size=page_size,
        )
    except CleaningForbiddenError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except CleaningNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/dataops/insights")
def bi_list_daily_insights(
    dataset_id: str | None = Query(default=None),
    batch_id: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=100),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    try:
        return list_daily_insights(
            principal=principal,
            dataset_id=dataset_id,
            batch_id=batch_id,
            severity=severity,
            page=page,
            page_size=page_size,
        )
    except InsightForbiddenError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except InsightNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.post("/dataops/insights/batches/{batch_id}/generate")
def bi_generate_batch_insights(
    batch_id: str,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("ingest_dataset_batch")
    ),
):
    try:
        return generate_insights_for_batch(batch_id, principal=principal)
    except InsightForbiddenError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except InsightNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/dataops/insights/batches/{batch_id}")
def bi_get_batch_daily_report(
    batch_id: str,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    try:
        return get_batch_daily_report(batch_id, principal=principal)
    except InsightForbiddenError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except InsightNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/dataops/insights/batches/{batch_id}/export")
def bi_export_batch_daily_report(
    batch_id: str,
    fmt: str = Query(default="json"),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    try:
        raw_bytes, media_type, filename = export_daily_insight_report(
            batch_id,
            fmt=fmt,
            principal=principal,
        )
        return Response(
            content=raw_bytes,
            media_type=media_type,
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "X-Content-Type-Options": "nosniff",
            },
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except InsightForbiddenError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except InsightNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/dataops/bi/overview")
def bi_get_overview(
    dataset_id: str | None = Query(default=None),
    date_from: str | None = Query(default=None),
    date_to: str | None = Query(default=None),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    try:
        return get_bi_overview(
            dataset_id=dataset_id,
            date_from=date_from,
            date_to=date_to,
            principal=principal,
        )
    except BIValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except BIForbiddenError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except BINotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/dataops/bi/datasets")
def bi_list_datasets(
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    return list_authorized_datasets(principal=principal)


@app.get("/dataops/bi/datasets/{dataset_id}")
def bi_get_dataset_detail(
    dataset_id: str,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    date_from: str | None = Query(default=None),
    date_to: str | None = Query(default=None),
    include_sensitive: bool = Query(default=False),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    can_view_sensitive = "view_sensitive_columns" in ROLE_PERMISSIONS.get(principal.role, set())
    try:
        return get_dataset_detail_and_records(
            dataset_id,
            principal=principal,
            page=page,
            page_size=page_size,
            date_from=date_from,
            date_to=date_to,
            include_sensitive=bool(include_sensitive and can_view_sensitive),
        )
    except BIValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except BIForbiddenError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except BINotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/dataops/bi/charts/canonical-catalog")
def bi_canonical_chart_catalog_endpoint(
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    return get_canonical_chart_catalog()


@app.post("/dataops/bi/charts/query")
def bi_query_chart(
    payload: BIChartQueryRequest,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    can_view_sensitive = "view_sensitive_columns" in ROLE_PERMISSIONS.get(principal.role, set())
    try:
        return query_chart_data(
            dataset_id=payload.dataset_id,
            source_kind=payload.source_kind,
            canonical_metric_id=payload.canonical_metric_id,
            chart_type=payload.chart_type,
            x_field=payload.x_field,
            y_field=payload.y_field,
            aggregation=payload.aggregation,
            group_by_field=payload.group_by_field,
            filters=payload.filters,
            date_field=payload.date_field,
            date_from=payload.date_from,
            date_to=payload.date_to,
            limit_rows=payload.limit_rows,
            include_sensitive=bool(payload.include_sensitive and can_view_sensitive),
            default_currency=payload.default_currency,
            query_options=payload.query_options,
            principal=principal,
        )
    except BIValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except BIForbiddenError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except BINotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/dataops/bi/charts")
def bi_list_charts(
    dataset_id: str | None = Query(default=None),
    source_kind: str | None = Query(default=None),
    include_data: bool = Query(default=True),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    try:
        return list_saved_charts(
            dataset_id=dataset_id,
            source_kind=source_kind,
            include_data=include_data,
            principal=principal,
        )
    except BIValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except BIForbiddenError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except BINotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.post("/dataops/bi/charts", status_code=201)
def bi_create_chart(
    payload: BISavedChartCreateRequest,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_charts")
    ),
):
    try:
        return create_saved_chart(
            dataset_id=payload.dataset_id,
            source_kind=payload.source_kind,
            canonical_metric_id=payload.canonical_metric_id,
            title=payload.title,
            chart_type=payload.chart_type,
            x_field=payload.x_field,
            y_field=payload.y_field,
            aggregation=payload.aggregation,
            group_by_field=payload.group_by_field,
            filters=payload.filters,
            date_field=payload.date_field,
            date_from=payload.date_from,
            date_to=payload.date_to,
            description=payload.description,
            limit_rows=payload.limit_rows,
            is_pinned_to_dashboard=payload.is_pinned_to_dashboard,
            display_order=payload.display_order,
            default_currency=payload.default_currency,
            query_options=payload.query_options,
            principal=principal,
        )
    except BIValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except BIForbiddenError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except BINotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.patch("/dataops/bi/charts/{chart_id}")
def bi_update_chart(
    chart_id: str,
    payload: BISavedChartUpdateRequest,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_charts")
    ),
):
    try:
        updates = payload.model_dump(exclude_unset=True)
        return update_saved_chart(chart_id, updates=updates, principal=principal)
    except BIValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except BIForbiddenError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except BINotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.delete("/dataops/bi/charts/{chart_id}")
def bi_delete_chart(
    chart_id: str,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_charts")
    ),
):
    try:
        return delete_saved_chart(chart_id, principal=principal)
    except BIForbiddenError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except BINotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.post("/dataops/automation/daily/trigger")
def bi_trigger_daily_pipeline(
    payload: BIDailyTriggerRequest,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("ingest_dataset_batch")
    ),
):
    try:
        return trigger_daily_bi_pipeline(
            principal=principal,
            filename=payload.filename,
            records=payload.records,
            connector_table=payload.connector_table,
            dataset_name=payload.dataset_name,
            dataset_id=payload.dataset_id,
            idempotency_key=payload.idempotency_key,
            force_reingest=payload.force_reingest,
            allowed_roles=payload.allowed_roles,
            enqueue_as_job=payload.enqueue_as_job,
        )
    except (IngestionValidationError, CleaningValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except (IngestionForbiddenError, CleaningForbiddenError) as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except (IngestionNotFoundError, CleaningNotFoundError) as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except IngestionConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@app.get("/dataops/automation/status")
def bi_get_automation_status(
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    return get_daily_automation_status(principal=principal)


class EcomFileMappingDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file_history_id: str = Field(..., min_length=1, max_length=64)
    entity_type: str = Field(..., min_length=1, max_length=40)
    column_mapping: dict[str, str | None] = Field(default_factory=dict)
    hydrate_parent_entities: bool | None = None
    save_profile_name: str | None = Field(default=None, max_length=120)


class EcomConfirmMappingRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hydrate_parent_entities: bool | None = None
    files: list[EcomFileMappingDecisionRequest] = Field(..., min_length=1, max_length=50)


class EcomMappingProfileCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    profile_name: str = Field(..., min_length=1, max_length=120)
    entity_type: str = Field(..., min_length=1, max_length=40)
    column_mappings: dict[str, str | None]
    headers: list[str] | None = None
    transform_rules: dict[str, Any] | None = None
    hydrate_parent_entities: bool = False


class EcomCommitSyncRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ingest_mode: str = Field(default="upsert", min_length=1, max_length=20)


class EcomRetrySyncRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ingest_mode: str | None = Field(default=None, max_length=20)


class EcomRecalculateSummariesRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    currency: str | None = Field(default=None, min_length=3, max_length=3)
    start_date: date | None = None
    end_date: date | None = None
    granularities: list[str] = Field(default_factory=lambda: ["daily", "weekly", "monthly"])
    force_all: bool = False


class EcomReturnsCoverageAttestationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    coverage_start_date: date
    coverage_end_date: date
    currency: str = Field(default="INR", min_length=3, max_length=3)
    attestation_type: str = Field(default="empty_period_attestation", min_length=1, max_length=40)
    notes: str | None = Field(default=None, max_length=1000)
    sync_run_id: str | None = Field(default=None, max_length=64)


class EcomGenerateReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    report_type: str = Field(default="daily", min_length=1, max_length=20)
    period_date: date | None = None
    period_key: str | None = Field(default=None, max_length=20)
    currency: str = Field(default="INR", min_length=3, max_length=3)
    export_formats: list[str] = Field(default_factory=lambda: ["json", "csv", "markdown", "xlsx"])
    force_regenerate: bool = False
    auto_recalculate_if_stale: bool = True
    idempotency_key: str | None = Field(default=None, max_length=180)


@app.post("/dataops/ecom/sync/stage", status_code=201)
async def ecom_stage_and_validate_upload(
    files: list[UploadFile] = File(...),
    source_type: str | None = Form(default=None),
    ingest_mode: str = Form(default="validation_only"),
    hydrate_parent_entities: bool = Form(default=False),
    file_mapping_overrides_json: str | None = Form(default=None),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("ingest_dataset_batch")
    ),
):
    clean_mode = (ingest_mode or "validation_only").strip().lower()
    if clean_mode != "validation_only":
        raise HTTPException(
            status_code=400,
            detail="Staging endpoint supports 'validation_only' mode only (no canonical mutations).",
        )

    parsed_overrides: dict[str, dict[str, Any]] | None = None
    if file_mapping_overrides_json and file_mapping_overrides_json.strip():
        try:
            raw_ov = json.loads(file_mapping_overrides_json)
            if not isinstance(raw_ov, dict):
                raise ValueError("file_mapping_overrides_json must be a JSON object.")
            parsed_overrides = raw_ov
        except (ValueError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail=f"Invalid file_mapping_overrides_json: {exc}")

    uploaded_items: list[tuple[str, bytes]] = []
    total_upload_bytes = 0
    try:
        for upload in files:
            orig_name, payload_bytes = await _read_bounded_upload_bytes(
                upload,
                allowed_formats=ECOM_STAGE_ALLOWED_FORMATS,
                max_bytes=MAX_ECOM_FILE_BYTES,
            )
            total_upload_bytes += len(payload_bytes)
            if total_upload_bytes > MAX_ECOM_BUNDLE_UPLOAD_BYTES:
                raise HTTPException(status_code=413, detail="Total multi-file upload bundle exceeds 50 MB limit")
            uploaded_items.append((orig_name, payload_bytes))

        return stage_and_validate_upload_bundle(
            uploaded_items=uploaded_items,
            principal=principal,
            source_type_override=source_type,
            hydrate_parent_entities=hydrate_parent_entities,
            file_mapping_overrides=parsed_overrides,
        )
    except HTTPException:
        raise
    except EcomStagingSizeLimitError as exc:
        raise HTTPException(status_code=413, detail=str(exc))
    except (EcomStagingValidationError, EcomMappingValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except EcomStagingNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except Exception:
        raise HTTPException(status_code=500, detail="Unable to stage and validate upload bundle")
    finally:
        for upload in files:
            await upload.close()


@app.post("/dataops/ecom/sync-runs/{sync_run_id}/confirm-mapping")
def ecom_confirm_sync_mapping(
    sync_run_id: str,
    payload: EcomConfirmMappingRequest,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("ingest_dataset_batch")
    ),
):
    try:
        return confirm_sync_run_mapping(
            sync_run_id=sync_run_id,
            file_decisions=[f.model_dump() for f in payload.files],
            hydrate_parent_entities=payload.hydrate_parent_entities,
            principal=principal,
        )
    except EcomStagingSizeLimitError as exc:
        raise HTTPException(status_code=413, detail=str(exc))
    except (EcomStagingValidationError, EcomMappingValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except (EcomStagingNotFoundError, EcomMappingNotFoundError) as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/dataops/ecom/sync-runs")
def ecom_list_sync_runs(
    status: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    return list_ecom_sync_runs(page=page, page_size=page_size, status=status)


@app.get("/dataops/ecom/sync-runs/{sync_run_id}")
def ecom_get_sync_run(
    sync_run_id: str,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    try:
        return get_ecom_sync_run_detail(sync_run_id, principal=principal)
    except EcomStagingNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/dataops/ecom/sync-runs/{sync_run_id}/errors")
def ecom_get_sync_run_errors(
    sync_run_id: str,
    file_history_id: str | None = Query(default=None),
    error_stage: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    try:
        return list_ecom_sync_run_errors(
            sync_run_id,
            file_history_id=file_history_id,
            error_stage=error_stage,
            page=page,
            page_size=page_size,
            principal=principal,
        )
    except EcomStagingNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/dataops/ecom/entities/catalog")
def ecom_get_entities_catalog(
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    return get_canonical_entities_catalog()


@app.get("/dataops/ecom/mapping-profiles")
def ecom_list_mapping_profiles(
    entity_type: str | None = Query(default=None),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    try:
        return list_mapping_profiles(entity_type=entity_type)
    except EcomMappingValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/dataops/ecom/mapping-profiles", status_code=201)
def ecom_save_mapping_profile(
    payload: EcomMappingProfileCreateRequest,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("ingest_dataset_batch")
    ),
):
    try:
        return create_or_update_mapping_profile(
            profile_name=payload.profile_name,
            entity_type=payload.entity_type,
            column_mappings=payload.column_mappings,
            headers=payload.headers,
            transform_rules=payload.transform_rules,
            hydrate_parent_entities=payload.hydrate_parent_entities,
            principal=principal,
        )
    except EcomMappingValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.delete("/dataops/ecom/mapping-profiles/{profile_id}")
def ecom_delete_mapping_profile(
    profile_id: str,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("manage_cleaning_rules")
    ),
):
    try:
        return delete_mapping_profile(profile_id)
    except EcomMappingNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.post("/dataops/ecom/sync/ingest", status_code=201)
async def ecom_ingest_upload_bundle(
    files: list[UploadFile] = File(...),
    ingest_mode: str = Form(default="upsert"),
    hydrate_parent_entities: bool = Form(default=False),
    force_reingest: bool = Form(default=False),
    idempotency_key: str | None = Form(default=None),
    file_mapping_overrides_json: str | None = Form(default=None),
    declared_returns_coverage_json: str | None = Form(default=None),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("ingest_dataset_batch")
    ),
):
    clean_mode = (ingest_mode or "upsert").strip().lower()
    if clean_mode not in {"append", "upsert", "validation_only"}:
        raise HTTPException(
            status_code=400,
            detail="Supported ingest_mode values: 'append', 'upsert', 'validation_only'.",
        )

    parsed_overrides: dict[str, dict[str, Any]] | None = None
    if file_mapping_overrides_json and file_mapping_overrides_json.strip():
        try:
            raw_ov = json.loads(file_mapping_overrides_json)
            if not isinstance(raw_ov, dict):
                raise ValueError("file_mapping_overrides_json must be a JSON object.")
            parsed_overrides = raw_ov
        except (ValueError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail=f"Invalid file_mapping_overrides_json: {exc}")

    parsed_returns_cov: dict[str, dict[str, Any]] | None = None
    if declared_returns_coverage_json and declared_returns_coverage_json.strip():
        try:
            raw_cov = json.loads(declared_returns_coverage_json)
            if not isinstance(raw_cov, dict):
                raise ValueError("declared_returns_coverage_json must be a JSON object.")
            parsed_returns_cov = raw_cov
        except (ValueError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail=f"Invalid declared_returns_coverage_json: {exc}")

    uploaded_items: list[tuple[str, bytes]] = []
    total_upload_bytes = 0
    try:
        for upload in files:
            orig_name, payload_bytes = await _read_bounded_upload_bytes(
                upload,
                allowed_formats=ECOM_STAGE_ALLOWED_FORMATS,
                max_bytes=MAX_ECOM_FILE_BYTES,
            )
            total_upload_bytes += len(payload_bytes)
            if total_upload_bytes > MAX_ECOM_BUNDLE_UPLOAD_BYTES:
                raise HTTPException(status_code=413, detail="Total multi-file upload bundle exceeds 50 MB limit")
            uploaded_items.append((orig_name, payload_bytes))

        if clean_mode == "validation_only":
            return stage_and_validate_upload_bundle(
                uploaded_items=uploaded_items,
                principal=principal,
                hydrate_parent_entities=hydrate_parent_entities,
                file_mapping_overrides=parsed_overrides,
            )

        return ingest_ecom_upload_bundle(
            uploaded_items=uploaded_items,
            ingest_mode=clean_mode,
            hydrate_parent_entities=hydrate_parent_entities,
            force_reingest=force_reingest,
            idempotency_key=idempotency_key,
            file_mapping_overrides=parsed_overrides,
            declared_returns_coverage=parsed_returns_cov,
            principal=principal,
        )
    except HTTPException:
        raise
    except EcomStagingSizeLimitError as exc:
        raise HTTPException(status_code=413, detail=str(exc))
    except (EcomStagingValidationError, EcomMappingValidationError, EcomIngestionValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except EcomCanonicalServiceUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except (EcomIngestionConflictError, EcomCanonicalConflictError) as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except EcomStagingNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except Exception:
        raise HTTPException(status_code=500, detail="Unable to complete e-commerce ingestion")
    finally:
        for upload in files:
            await upload.close()


@app.post("/dataops/ecom/sync-runs/{sync_run_id}/commit")
def ecom_commit_sync_run_endpoint(
    sync_run_id: str,
    payload: EcomCommitSyncRunRequest = Body(default_factory=EcomCommitSyncRunRequest),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("ingest_dataset_batch")
    ),
):
    try:
        return commit_staged_sync_run(
            sync_run_id=sync_run_id,
            ingest_mode=payload.ingest_mode,
            principal=principal,
        )
    except EcomStagingNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except EcomCanonicalServiceUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except (EcomIngestionConflictError, EcomCanonicalConflictError) as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except (EcomIngestionValidationError, EcomStagingValidationError, EcomMappingValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/dataops/ecom/sync-runs/{sync_run_id}/retry")
def ecom_retry_sync_run_endpoint(
    sync_run_id: str,
    payload: EcomRetrySyncRunRequest = Body(default_factory=EcomRetrySyncRunRequest),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("ingest_dataset_batch")
    ),
):
    try:
        return retry_ecom_sync_run(
            sync_run_id=sync_run_id,
            ingest_mode=payload.ingest_mode,
            principal=principal,
        )
    except EcomStagingNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except EcomCanonicalServiceUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except (EcomIngestionConflictError, EcomCanonicalConflictError) as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except (EcomIngestionValidationError, EcomStagingValidationError, EcomMappingValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/dataops/ecom/canonical/summary")
def ecom_canonical_entity_counts_endpoint(
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    return {"counts": get_canonical_entity_counts()}


@app.post("/dataops/ecom/summaries/recalculate")
def ecom_recalculate_summaries_endpoint(
    payload: EcomRecalculateSummariesRequest = Body(default_factory=EcomRecalculateSummariesRequest),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("run_dataops_pipeline")
    ),
):
    try:
        return recalculate_stale_periods(
            currency=payload.currency,
            start_date=payload.start_date,
            end_date=payload.end_date,
            granularities=tuple(payload.granularities),
            force_all=payload.force_all,
        )
    except (EcomCanonicalServiceUnavailableError, EcomAggregationServiceUnavailableError) as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except (EcomCanonicalConflictError, EcomAggregationConflictError) as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except EcomAggregationValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/dataops/ecom/summaries/{granularity}")
def ecom_query_summaries_endpoint(
    granularity: str,
    currency: str | None = Query(default=None),
    start_date: date | None = Query(default=None),
    end_date: date | None = Query(default=None),
    include_stale: bool = Query(default=True),
    limit: int = Query(default=120, ge=1, le=500),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    try:
        return query_period_summaries(
            granularity=granularity,
            currency=currency,
            start_date=start_date,
            end_date=end_date,
            include_stale=include_stale,
            limit=limit,
        )
    except EcomAggregationValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/dataops/ecom/returns/coverage-attestations", status_code=201)
def ecom_create_returns_coverage_endpoint(
    payload: EcomReturnsCoverageAttestationRequest,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("ingest_dataset_batch")
    ),
):
    try:
        return record_returns_coverage_attestation(
            coverage_start_date=payload.coverage_start_date,
            coverage_end_date=payload.coverage_end_date,
            currency=payload.currency,
            attestation_type=payload.attestation_type,
            notes=payload.notes,
            sync_run_id=payload.sync_run_id,
            principal=principal,
        )
    except (EcomCanonicalServiceUnavailableError, EcomAggregationServiceUnavailableError) as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except (EcomCanonicalConflictError, EcomAggregationConflictError) as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except EcomAggregationValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/dataops/ecom/returns/coverages")
def ecom_list_returns_coverages_endpoint(
    currency: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    try:
        return list_returns_feed_coverages(currency=currency, limit=limit)
    except EcomAggregationValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/dataops/ecom/reports/generate", status_code=201)
def ecom_generate_report_endpoint(
    payload: EcomGenerateReportRequest = Body(default_factory=EcomGenerateReportRequest),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("run_dataops_pipeline")
    ),
):
    try:
        return generate_periodic_report(
            report_type=payload.report_type,
            period_date=payload.period_date,
            period_key=payload.period_key,
            currency=payload.currency,
            generation_trigger="manual_admin",
            idempotency_key=payload.idempotency_key,
            export_formats=tuple(payload.export_formats),
            force_regenerate=payload.force_regenerate,
            auto_recalculate_if_stale=payload.auto_recalculate_if_stale,
            principal=principal,
        )
    except EcomReportingNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except (EcomCanonicalServiceUnavailableError, EcomAggregationServiceUnavailableError) as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except (EcomCanonicalConflictError, EcomAggregationConflictError, EcomReportingConflictError) as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except EcomReportingDependencyError as exc:
        raise HTTPException(status_code=501, detail=str(exc))
    except (EcomReportingValidationError, EcomAggregationValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/dataops/ecom/reports")
def ecom_list_reports_endpoint(
    report_type: str | None = Query(default=None),
    currency: str | None = Query(default=None),
    status: str | None = Query(default=None),
    latest_only: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=200),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    try:
        return list_reports(
            report_type=report_type,
            currency=currency,
            status=status,
            latest_only=latest_only,
            limit=limit,
        )
    except (EcomReportingValidationError, EcomAggregationValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/dataops/ecom/reports/compare")
def ecom_reports_compare_endpoint(
    granularity: str = Query(default="daily"),
    currency: str = Query(default="INR", min_length=3, max_length=3),
    period_a: str | None = Query(default=None, max_length=20),
    period_b: str | None = Query(default=None, max_length=20),
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    try:
        return get_period_comparison(
            granularity=granularity,
            currency=currency,
            period_a=period_a,
            period_b=period_b,
        )
    except EcomAnalyticsNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except EcomAnalyticsValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/dataops/ecom/reports/{report_id}")
def ecom_get_report_endpoint(
    report_id: str,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    try:
        return get_report(report_id)
    except EcomReportingNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except EcomReportingValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/dataops/ecom/reports/{report_id}/retry", status_code=201)
def ecom_retry_report_endpoint(
    report_id: str,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("run_dataops_pipeline")
    ),
):
    try:
        return retry_report(report_id, principal=principal)
    except EcomReportingNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except (EcomCanonicalServiceUnavailableError, EcomAggregationServiceUnavailableError) as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except (EcomCanonicalConflictError, EcomAggregationConflictError, EcomReportingConflictError) as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except EcomReportingDependencyError as exc:
        raise HTTPException(status_code=501, detail=str(exc))
    except (EcomReportingValidationError, EcomAggregationValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/dataops/ecom/reports/{report_id}/export")
def ecom_export_report_endpoint(
    report_id: str,
    format: str = Query(default="json"),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    try:
        payload_bytes, media_type, filename = export_report_file(
            report_id, export_format=format, principal=principal
        )
        return Response(
            content=payload_bytes,
            media_type=media_type,
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )
    except EcomReportingSecurityError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except EcomReportingNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except EcomReportingDependencyError as exc:
        raise HTTPException(status_code=501, detail=str(exc))
    except EcomReportingValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/dataops/ecom/analytics/filters")
def ecom_analytics_filters_endpoint(
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    return get_available_filter_dimensions()


@app.get("/dataops/ecom/analytics/overview")
def ecom_analytics_overview_endpoint(
    currency: str = Query(default="INR", min_length=3, max_length=3),
    date_from: date | None = Query(default=None),
    date_to: date | None = Query(default=None),
    dispatch_sla_hours: int | None = Query(default=None, ge=1, le=720),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    try:
        return get_executive_analytics(
            currency=currency,
            date_from=date_from,
            date_to=date_to,
            dispatch_sla_hours=dispatch_sla_hours,
            principal=principal,
        )
    except EcomAnalyticsValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/dataops/ecom/analytics/customers")
def ecom_analytics_customers_endpoint(
    currency: str = Query(default="INR", min_length=3, max_length=3),
    date_from: date | None = Query(default=None),
    date_to: date | None = Query(default=None),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    try:
        return get_customer_analytics(
            currency=currency,
            date_from=date_from,
            date_to=date_to,
            principal=principal,
        )
    except EcomAnalyticsValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/dataops/ecom/analytics/products")
def ecom_analytics_products_endpoint(
    currency: str = Query(default="INR", min_length=3, max_length=3),
    date_from: date | None = Query(default=None),
    date_to: date | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    try:
        return get_product_analytics(
            currency=currency,
            date_from=date_from,
            date_to=date_to,
            limit=limit,
            page=page,
            page_size=page_size,
        )
    except EcomAnalyticsValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/dataops/ecom/analytics/categories")
def ecom_analytics_categories_endpoint(
    currency: str = Query(default="INR", min_length=3, max_length=3),
    date_from: date | None = Query(default=None),
    date_to: date | None = Query(default=None),
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    try:
        return get_category_analytics(
            currency=currency,
            date_from=date_from,
            date_to=date_to,
        )
    except EcomAnalyticsValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/dataops/ecom/analytics/geography")
def ecom_analytics_geography_endpoint(
    currency: str = Query(default="INR", min_length=3, max_length=3),
    date_from: date | None = Query(default=None),
    date_to: date | None = Query(default=None),
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    try:
        return get_geography_analytics(
            currency=currency,
            date_from=date_from,
            date_to=date_to,
        )
    except EcomAnalyticsValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/dataops/ecom/analytics/payments")
def ecom_analytics_payments_endpoint(
    currency: str = Query(default="INR", min_length=3, max_length=3),
    date_from: date | None = Query(default=None),
    date_to: date | None = Query(default=None),
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    try:
        return get_payment_analytics(
            currency=currency,
            date_from=date_from,
            date_to=date_to,
        )
    except EcomAnalyticsValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/dataops/ecom/analytics/operations")
def ecom_analytics_operations_endpoint(
    currency: str = Query(default="INR", min_length=3, max_length=3),
    date_from: date | None = Query(default=None),
    date_to: date | None = Query(default=None),
    dispatch_sla_hours: int | None = Query(default=None, ge=1, le=720),
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    try:
        return get_shipment_sla_analytics(
            currency=currency,
            date_from=date_from,
            date_to=date_to,
            dispatch_sla_hours=dispatch_sla_hours,
        )
    except EcomAnalyticsValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


class EcomSyncScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ingest_mode: str = Field(default="upsert", max_length=20)
    hydrate_parent_entities: bool = False
    process_files: bool = True


class EcomSyncFileRetryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ingest_mode: str = Field(default="upsert", max_length=20)
    hydrate_parent_entities: bool = False


class EcomOrchestrationRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    currency: str = Field(default="INR", min_length=3, max_length=3)
    period_date: date | None = None
    run_scan: bool = True
    ingest_mode: str = Field(default="upsert", max_length=20)
    hydrate_parent_entities: bool = False
    export_formats: list[str] = Field(default_factory=lambda: ["json", "csv", "markdown", "xlsx"])


class EcomFullRefreshActivateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirmation_token: str = Field(..., min_length=8, max_length=128)


@app.get("/dataops/ecom/concurrency/status")
def ecom_concurrency_status_endpoint(
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    return get_concurrency_diagnostics()


@app.get("/dataops/ecom/sync/files")
def ecom_list_sync_files_endpoint(
    status: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    try:
        return list_scheduled_sync_files(status=status, limit=limit)
    except EcomSyncValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/dataops/ecom/sync/scan")
def ecom_scan_sync_inbox_endpoint(
    payload: EcomSyncScanRequest = Body(default_factory=EcomSyncScanRequest),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("ingest_dataset_batch")
    ),
):
    try:
        return scan_inbox_and_ingest(
            ingest_mode=payload.ingest_mode,
            hydrate_parent_entities=payload.hydrate_parent_entities,
            process_files=payload.process_files,
            principal=principal,
        )
    except EcomCanonicalServiceUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except EcomCanonicalConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except (EcomSyncValidationError, EcomIngestionValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/dataops/ecom/sync/files/{sync_file_id}/retry")
def ecom_retry_sync_file_endpoint(
    sync_file_id: str,
    payload: EcomSyncFileRetryRequest = Body(default_factory=EcomSyncFileRetryRequest),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("ingest_dataset_batch")
    ),
):
    try:
        return retry_scheduled_sync_file(
            sync_file_id,
            ingest_mode=payload.ingest_mode,
            hydrate_parent_entities=payload.hydrate_parent_entities,
            principal=principal,
        )
    except EcomSyncNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except EcomCanonicalServiceUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except EcomCanonicalConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except (EcomSyncValidationError, EcomIngestionValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/dataops/ecom/orchestration/run")
def ecom_daily_orchestration_endpoint(
    payload: EcomOrchestrationRunRequest = Body(default_factory=EcomOrchestrationRunRequest),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("run_dataops_pipeline")
    ),
):
    try:
        return run_daily_ecom_orchestration(
            currency=payload.currency,
            period_date=payload.period_date,
            run_scan=payload.run_scan,
            ingest_mode=payload.ingest_mode,
            hydrate_parent_entities=payload.hydrate_parent_entities,
            export_formats=tuple(payload.export_formats),
            principal=principal,
        )
    except (EcomCanonicalServiceUnavailableError, EcomAggregationServiceUnavailableError) as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except (EcomCanonicalConflictError, EcomReportingConflictError, EcomAggregationConflictError, EcomIngestionConflictError) as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except EcomReportingDependencyError as exc:
        raise HTTPException(status_code=501, detail=str(exc))
    except (EcomSyncValidationError, EcomAggregationValidationError, EcomReportingValidationError, EcomIngestionValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/dataops/ecom/full-refresh/snapshots")
def ecom_list_full_refresh_snapshots_endpoint(
    limit: int = Query(default=50, ge=1, le=200),
    _principal: AuthenticatedPrincipal = Depends(
        require_permission("view_bi_datasets")
    ),
):
    return list_full_refresh_snapshots(limit=limit)


def _parse_json_dict_form(raw: str | None, field_name: str) -> dict[str, Any] | None:
    if not raw or not raw.strip():
        return None
    try:
        loaded = json.loads(raw)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid JSON in {field_name}.") from exc
    if not isinstance(loaded, dict):
        raise HTTPException(status_code=400, detail=f"{field_name} must be a JSON object.")
    return loaded


@app.post("/dataops/ecom/full-refresh/prepare", status_code=201)
async def ecom_prepare_full_refresh_endpoint(
    files: list[UploadFile] = File(...),
    hydrate_parent_entities: bool = Form(default=False),
    file_mapping_overrides_json: str | None = Form(default=None),
    currency_scope: str | None = Form(default=None),
    allow_quarantined_rows: bool = Form(default=False),
    principal: AuthenticatedPrincipal = Depends(
        require_permission("ingest_dataset_batch")
    ),
):
    if principal.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role is required for full_refresh operations.")
    parsed_overrides = _parse_json_dict_form(file_mapping_overrides_json, "file_mapping_overrides_json")
    uploaded_items: list[tuple[str, bytes]] = []
    total_bytes = 0
    try:
        for upload in files:
            orig_name, payload_bytes = await _read_bounded_upload_bytes(
                upload,
                allowed_formats=ECOM_STAGE_ALLOWED_FORMATS,
                max_bytes=MAX_ECOM_FILE_BYTES,
            )
            total_bytes += len(payload_bytes)
            if total_bytes > MAX_ECOM_BUNDLE_UPLOAD_BYTES:
                raise HTTPException(status_code=413, detail="Total multi-file upload bundle exceeds 50 MB limit")
            uploaded_items.append((orig_name, payload_bytes))
        return prepare_full_refresh_snapshot(
            uploaded_items=uploaded_items,
            hydrate_parent_entities=hydrate_parent_entities,
            file_mapping_overrides=parsed_overrides,
            currency_scope=currency_scope,
            allow_quarantined_rows=allow_quarantined_rows,
            principal=principal,
        )
    except HTTPException:
        raise
    except EcomSyncForbiddenError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except EcomCanonicalServiceUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except EcomCanonicalConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except EcomStagingSizeLimitError as exc:
        raise HTTPException(status_code=413, detail=str(exc))
    except (EcomSyncValidationError, EcomStagingValidationError, EcomMappingValidationError, EcomAggregationValidationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        for upload in files:
            await upload.close()


@app.post("/dataops/ecom/full-refresh/{snapshot_id}/activate")
def ecom_activate_full_refresh_endpoint(
    snapshot_id: str,
    payload: EcomFullRefreshActivateRequest,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("ingest_dataset_batch")
    ),
):
    if principal.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role is required for full_refresh activation.")
    try:
        return activate_full_refresh_snapshot(
            snapshot_id=snapshot_id,
            confirmation_token=payload.confirmation_token,
            principal=principal,
        )
    except EcomSyncForbiddenError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except EcomSyncNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except EcomCanonicalServiceUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except EcomCanonicalConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except (EcomSyncValidationError, EcomIngestionValidationError, StorageSecurityError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/dataops/ecom/full-refresh/{snapshot_id}/rollback")
def ecom_rollback_full_refresh_endpoint(
    snapshot_id: str,
    principal: AuthenticatedPrincipal = Depends(
        require_permission("ingest_dataset_batch")
    ),
):
    if principal.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role is required for full_refresh rollback.")
    try:
        return rollback_full_refresh_snapshot(snapshot_id=snapshot_id, principal=principal)
    except EcomSyncForbiddenError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except EcomSyncNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except EcomCanonicalServiceUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except EcomCanonicalConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except (EcomSyncValidationError, StorageSecurityError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
