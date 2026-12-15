from __future__ import annotations

import os
from typing import Any


def validate_runtime_environment(*, strict: bool = False) -> dict[str, Any]:
    """Validate deployment environment safety without exposing secret values."""
    from app.core.auth import (
        is_local_token_issuance_active,
        validate_jwt_configuration,
        validate_throttle_hmac_configuration,
    )
    from app.core.rate_limiter import load_rate_limit_settings

    app_env = os.getenv("APP_ENV", "development").strip().lower() or "development"
    is_prod = app_env in {"production", "prod"}
    use_staging_db = os.getenv("USE_STAGING_DATABASE", "false").strip().lower() == "true"

    if use_staging_db:
        db_url = os.getenv("STAGING_DATABASE_URL", "").strip()
        if not db_url:
            from app.database import _read_staging_url_from_env_file

            db_url = _read_staging_url_from_env_file()
    else:
        db_url = os.getenv("DATABASE_URL", "").strip()
    auto_create = os.getenv("AUTO_CREATE_TABLES", "false").strip().lower() == "true"
    allow_internal_webhook = (
        os.getenv("ALLOW_INTERNAL_WEBHOOK_POLICY", "false").strip().lower() == "true"
    )

    warnings: list[str] = []
    errors: list[str] = []

    if use_staging_db and is_prod:
        errors.append("USE_STAGING_DATABASE=true is prohibited when APP_ENV=production.")
    if not db_url:
        errors.append(
            "STAGING_DATABASE_URL is not set."
            if use_staging_db
            else "DATABASE_URL is not set."
        )

    jwt_cfg = validate_jwt_configuration(is_prod=is_prod, strict=strict)
    has_jwt_key = jwt_cfg["jwt_configured"]
    warnings.extend(jwt_cfg["warnings"])
    errors.extend(jwt_cfg["errors"])

    hmac_cfg = validate_throttle_hmac_configuration(is_prod=is_prod, strict=strict)
    throttle_hmac_configured = hmac_cfg["throttle_hmac_configured"]
    local_token_issuance = is_local_token_issuance_active()
    login_ready = bool(
        has_jwt_key
        and local_token_issuance
        and throttle_hmac_configured
        and not hmac_cfg["errors"]
        and not jwt_cfg["errors"]
    )
    warnings.extend(hmac_cfg["warnings"])
    errors.extend(hmac_cfg["errors"])

    ttl_raw = os.getenv("JWT_ACCESS_TOKEN_EXPIRE_MINUTES", "").strip()
    if ttl_raw:
        try:
            ttl_val = int(ttl_raw)
            if ttl_val < 1 or ttl_val > 1440:
                errors.append("JWT_ACCESS_TOKEN_EXPIRE_MINUTES must be between 1 and 1440.")
        except ValueError:
            errors.append("JWT_ACCESS_TOKEN_EXPIRE_MINUTES must be a positive integer.")

    if is_prod and auto_create:
        warnings.append("AUTO_CREATE_TABLES=true ignored in production; apply SQL migrations explicitly.")

    if is_prod and allow_internal_webhook:
        errors.append("ALLOW_INTERNAL_WEBHOOK_POLICY=true is prohibited in production.")

    allowed_hosts_raw = os.getenv("ALLOWED_HOSTS", "").strip()
    allowed_hosts = [h.strip() for h in allowed_hosts_raw.split(",") if h.strip()]
    if is_prod and "*" in allowed_hosts:
        errors.append("ALLOWED_HOSTS cannot contain wildcard '*' in production.")
    elif is_prod and not allowed_hosts:
        warnings.append(
            "ALLOWED_HOSTS is empty in production; enforce Host validation at reverse proxy or set ALLOWED_HOSTS."
        )

    cors_raw = os.getenv("CORS_ALLOW_ORIGINS", "").strip()
    cors_origins = [o.strip() for o in cors_raw.split(",") if o.strip()]
    if is_prod and "*" in cors_origins:
        errors.append("CORS_ALLOW_ORIGINS cannot contain wildcard '*' in production.")

    docs_raw = os.getenv("ENABLE_API_DOCS", "").strip().lower()
    if docs_raw in {"1", "true", "yes", "on"}:
        api_docs_enabled = True
    elif docs_raw in {"0", "false", "no", "off"}:
        api_docs_enabled = False
    else:
        api_docs_enabled = not is_prod

    rl_enabled = True
    rl_backend = "memory"
    rl_edge_enforced = False
    try:
        rl_settings = load_rate_limit_settings(strict=is_prod or strict)
        rl_enabled = rl_settings.enabled
        rl_backend = rl_settings.backend
        rl_edge_enforced = rl_settings.edge_enforced
        if is_prod and rl_backend == "memory" and rl_edge_enforced:
            warnings.append(
                "Rate limiting uses in-memory backend; relies on edge/WAF enforcement across workers."
            )
    except ValueError as exc:
        errors.append(str(exc))
        rl_enabled = False

    if strict and errors:
        raise RuntimeError(
            "Startup runtime configuration validation failed: " + " | ".join(errors)
        )

    return {
        "app_env": app_env,
        "is_production": is_prod,
        "use_staging_database": use_staging_db,
        "api_docs_enabled": api_docs_enabled,
        "allowed_hosts_configured": bool(allowed_hosts),
        "cors_origins_configured": bool(cors_origins),
        "auto_create_tables_requested": auto_create,
        "auto_create_tables_allowed": auto_create and not is_prod,
        "jwt_configured": has_jwt_key,
        "throttle_hmac_configured": throttle_hmac_configured,
        "throttle_hmac_key_count": hmac_cfg["active_key_count"],
        "throttle_hmac_diagnostic": hmac_cfg["diagnostic_code"],
        "local_token_issuance_active": local_token_issuance,
        "login_ready": login_ready,
        "internal_webhook_policy_enabled": allow_internal_webhook,
        "rate_limit_enabled": rl_enabled,
        "rate_limit_backend": rl_backend,
        "rate_limit_edge_enforced": rl_edge_enforced,
        "login_rate_limit_rpm": rl_settings.login_limit if "rl_settings" in locals() else None,
        "login_account_window_seconds": rl_settings.login_account_window_seconds if "rl_settings" in locals() else None,
        "login_account_max_failures": rl_settings.login_account_max_failures if "rl_settings" in locals() else None,
        "login_account_lockout_seconds": rl_settings.login_account_lockout_seconds if "rl_settings" in locals() else None,
        "worker_enabled": os.getenv("ENABLE_BACKGROUND_WORKER", "false").strip().lower() == "true",
        "scheduler_enabled": os.getenv("ENABLE_JOB_SCHEDULER", "false").strip().lower() == "true",
        "dispatcher_enabled": os.getenv("ENABLE_NOTIFICATION_DISPATCHER", "false").strip().lower() == "true",
        "warnings": warnings,
        "errors": errors,
        "valid": len(errors) == 0,
    }
