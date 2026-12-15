from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import os
import time
from typing import Any
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from fastapi import Depends, HTTPException, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer


VALID_ROLES = {"admin", "data_steward", "reviewer", "viewer"}

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "admin": {
        "view_dataops_telemetry",
        "run_dataops_pipeline",
        "upload_profile_dataset",
        "run_quality_checks",
        "recover_dataops_runs",
        "view_approvals",
        "view_audit_history",
        "approve_recommendations",
        "reject_recommendations",
        "manage_reviewer_roles",
        "generate_remediation_plan",
        "preview_remediation",
        "validate_remediation",
        "view_remediation_approvals",
        "submit_remediation_approval",
        "approve_remediation_plan",
        "reject_remediation_plan",
        "execute_staging_remediation",
        "view_remediation_executions",
        "inspect_remediation_artifacts",
        "view_pipeline_monitoring",
        "view_background_jobs",
        "submit_background_jobs",
        "cancel_background_jobs",
        "retry_background_jobs",
        "manage_job_schedules",
        "recover_background_jobs",
        "cleanup_job_artifacts",
        "view_notifications",
        "manage_notification_state",
        "manage_alert_rules",
        "manage_notification_deliveries",
        "view_storage_inventory",
        "verify_artifact_integrity",
        "manage_storage_retention",
        "discard_staging_artifact",
        "archive_staging_artifact",
        "recover_remediation_execution",
        "manage_remediation_retention",
        "view_bi_datasets",
        "view_sensitive_columns",
        "ingest_dataset_batch",
        "manage_cleaning_rules",
        "preview_cleaning",
        "approve_cleaning_rules",
        "manage_charts",
    },
    "data_steward": {
        "view_dataops_telemetry",
        "run_dataops_pipeline",
        "upload_profile_dataset",
        "run_quality_checks",
        "view_approvals",
        "view_audit_history",
        "approve_recommendations",
        "reject_recommendations",
        "generate_remediation_plan",
        "preview_remediation",
        "validate_remediation",
        "view_remediation_approvals",
        "submit_remediation_approval",
        "approve_remediation_plan",
        "reject_remediation_plan",
        "view_remediation_executions",
        "inspect_remediation_artifacts",
        "view_pipeline_monitoring",
        "view_background_jobs",
        "cancel_background_jobs",
        "view_notifications",
        "manage_notification_state",
        "view_storage_inventory",
        "verify_artifact_integrity",
        "archive_staging_artifact",
        "view_bi_datasets",
        "view_sensitive_columns",
        "ingest_dataset_batch",
        "manage_cleaning_rules",
        "preview_cleaning",
        "approve_cleaning_rules",
        "manage_charts",
    },
    "reviewer": {
        "view_dataops_telemetry",
        "view_approvals",
        "view_audit_history",
        "approve_recommendations",
        "reject_recommendations",
        "generate_remediation_plan",
        "preview_remediation",
        "validate_remediation",
        "view_remediation_approvals",
        "submit_remediation_approval",
        "approve_remediation_plan",
        "reject_remediation_plan",
        "view_remediation_executions",
        "inspect_remediation_artifacts",
        "view_pipeline_monitoring",
        "view_background_jobs",
        "view_notifications",
        "manage_notification_state",
        "view_storage_inventory",
        "verify_artifact_integrity",
        "view_bi_datasets",
        "preview_cleaning",
        "approve_cleaning_rules",
        "manage_charts",
    },
    "viewer": {
        "view_dataops_telemetry",
        "view_approvals",
        "view_audit_history",
        "view_remediation_approvals",
        "view_remediation_executions",
        "inspect_remediation_artifacts",
        "view_pipeline_monitoring",
        "view_background_jobs",
        "view_notifications",
        "view_storage_inventory",
        "view_bi_datasets",
    },
}

_SUPPORTED_ALGORITHMS = {"HS256", "RS256", "ES256"}
MIN_HS256_SECRET_BYTES = 32
MIN_THROTTLE_HMAC_KEY_BYTES = 32
DEFAULT_ACCESS_TOKEN_EXPIRE_MINUTES = 60
MAX_ACCESS_TOKEN_EXPIRE_MINUTES = 1440
_bearer_scheme = HTTPBearer(auto_error=False)


class AuthenticationError(Exception):
    """Raised when JWT configuration or bearer token validation fails."""

    def __init__(self, message: str, *, diagnostic_code: str | None = None) -> None:
        super().__init__(message)
        self.diagnostic_code = diagnostic_code


class RevocationStoreUnavailableError(Exception):
    """Raised when the authoritative database state/revocation store cannot be reached."""


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    reviewer_id: str
    role: str
    issuer: str | None = None
    user_id: int | None = None
    token_version: int | None = None
    token_hash: str | None = None
    expires_at: int | None = None


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    if not isinstance(segment, str) or not segment:
        raise AuthenticationError("Empty JWT segment")
    padded = segment + "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise AuthenticationError("Invalid base64url encoding in JWT") from exc


def validate_hs256_secret(secret: str) -> bytes:
    """Validate minimum 32 UTF-8 bytes for HS256 keys and return encoded secret bytes."""
    secret_bytes = secret.encode("utf-8")
    if len(secret_bytes) < MIN_HS256_SECRET_BYTES:
        raise AuthenticationError(
            f"JWT_SECRET must be at least {MIN_HS256_SECRET_BYTES} UTF-8 bytes for HS256."
        )
    return secret_bytes


def _secrets_equal(first: str, second: str) -> bool:
    """Constant-time equality check via SHA-256 digests without leaking secrets."""
    if not first or not second:
        return False
    return hmac.compare_digest(
        hashlib.sha256(first.encode("utf-8")).digest(),
        hashlib.sha256(second.encode("utf-8")).digest(),
    )


def _validate_single_hmac_key(
    raw_key: str,
    *,
    env_name: str,
    jwt_secret: str,
    other_key: str = "",
    other_name: str = "",
) -> bytes:
    if len(raw_key.encode("utf-8")) < MIN_THROTTLE_HMAC_KEY_BYTES:
        raise AuthenticationError(
            f"{env_name} must be at least {MIN_THROTTLE_HMAC_KEY_BYTES} UTF-8 bytes."
        )
    if jwt_secret and _secrets_equal(raw_key, jwt_secret):
        raise AuthenticationError(f"{env_name} must not equal JWT_SECRET.")
    if other_key and _secrets_equal(raw_key, other_key):
        raise AuthenticationError(f"{env_name} must differ from {other_name}.")
    return raw_key.encode("utf-8")


def _evaluate_throttle_hmac_config(*, is_prod: bool, strict: bool) -> dict[str, Any]:
    """Single canonical evaluator for per-account throttle HMAC keys used by startup and /auth/login."""
    jwt_secret = os.getenv("JWT_SECRET", "").strip()
    cur_raw = os.getenv("AUTH_THROTTLE_HMAC_KEY", "").strip()
    prev_raw = os.getenv("AUTH_THROTTLE_HMAC_KEY_PREVIOUS", "").strip()
    warnings: list[str] = []
    errors: list[str] = []
    cur_bytes: bytes | None = None
    prev_bytes: bytes | None = None
    diagnostic_code: str | None = None

    if not cur_raw:
        diagnostic_code = "hmac_key_missing"
        msg = (
            "AUTH_THROTTLE_HMAC_KEY is not set; per-account login throttling requires a "
            f"dedicated key of at least {MIN_THROTTLE_HMAC_KEY_BYTES} UTF-8 bytes distinct from JWT_SECRET. "
            "POST /auth/login will fail closed (HTTP 503) until configured in this process environment or .env."
        )
        if is_prod or strict:
            errors.append(msg)
        else:
            warnings.append(msg)
    else:
        try:
            cur_bytes = _validate_single_hmac_key(
                cur_raw,
                env_name="AUTH_THROTTLE_HMAC_KEY",
                jwt_secret=jwt_secret,
            )
        except AuthenticationError as exc:
            if len(cur_raw.encode("utf-8")) < MIN_THROTTLE_HMAC_KEY_BYTES:
                diagnostic_code = "hmac_key_length_below_min"
            elif jwt_secret and _secrets_equal(cur_raw, jwt_secret):
                diagnostic_code = "hmac_equals_jwt_secret"
            else:
                diagnostic_code = "hmac_key_invalid"
            errors.append(str(exc))

    if prev_raw:
        try:
            prev_bytes = _validate_single_hmac_key(
                prev_raw,
                env_name="AUTH_THROTTLE_HMAC_KEY_PREVIOUS",
                jwt_secret=jwt_secret,
                other_key=cur_raw,
                other_name="AUTH_THROTTLE_HMAC_KEY",
            )
        except AuthenticationError as exc:
            if diagnostic_code is None:
                if len(prev_raw.encode("utf-8")) < MIN_THROTTLE_HMAC_KEY_BYTES:
                    diagnostic_code = "previous_hmac_key_length_below_min"
                elif jwt_secret and _secrets_equal(prev_raw, jwt_secret):
                    diagnostic_code = "previous_hmac_equals_jwt_secret"
                elif cur_raw and _secrets_equal(prev_raw, cur_raw):
                    diagnostic_code = "previous_hmac_equals_current"
                else:
                    diagnostic_code = "previous_hmac_key_invalid"
            errors.append(str(exc))

    current_valid = cur_bytes is not None
    previous_valid = prev_bytes is not None
    configured = current_valid and not errors
    active_key_count = (1 if current_valid else 0) + (1 if previous_valid else 0)
    return {
        "throttle_hmac_configured": configured,
        "current_configured": current_valid,
        "previous_configured": previous_valid,
        "active_key_count": active_key_count,
        "diagnostic_code": diagnostic_code,
        "cur_bytes": cur_bytes,
        "prev_bytes": prev_bytes,
        "warnings": warnings,
        "errors": errors,
    }


def get_throttle_hmac_key_status() -> dict[str, Any]:
    """Return safe, non-secret HMAC throttle configuration status for diagnostics."""
    res = _evaluate_throttle_hmac_config(is_prod=False, strict=False)
    return {
        "configured": res["throttle_hmac_configured"],
        "current_configured": res["current_configured"],
        "previous_configured": res["previous_configured"],
        "active_key_count": res["active_key_count"],
        "diagnostic_code": res["diagnostic_code"],
        "valid": res["throttle_hmac_configured"] and not res["errors"],
    }


def load_throttle_hmac_keys() -> tuple[bytes, bytes | None]:
    """Load current and optional previous per-account throttle HMAC-SHA256 keys."""
    cfg = _evaluate_throttle_hmac_config(is_prod=True, strict=True)
    if cfg["errors"] or cfg["cur_bytes"] is None:
        if cfg["diagnostic_code"] == "hmac_key_missing":
            raise AuthenticationError(
                f"AUTH_THROTTLE_HMAC_KEY must be configured with at least {MIN_THROTTLE_HMAC_KEY_BYTES} UTF-8 bytes.",
                diagnostic_code="hmac_key_missing",
            )
        raise AuthenticationError(
            cfg["errors"][0],
            diagnostic_code=cfg["diagnostic_code"] or "hmac_configuration_error",
        )
    return cfg["cur_bytes"], cfg["prev_bytes"]


def validate_throttle_hmac_configuration(*, is_prod: bool, strict: bool) -> dict[str, Any]:
    """Validate dedicated per-account login throttle HMAC keys for startup diagnostics."""
    cfg = _evaluate_throttle_hmac_config(is_prod=is_prod, strict=strict)
    return {
        "throttle_hmac_configured": cfg["current_configured"] and not cfg["errors"],
        "previous_hmac_configured": cfg["previous_configured"],
        "active_key_count": cfg["active_key_count"],
        "diagnostic_code": cfg["diagnostic_code"],
        "warnings": cfg["warnings"],
        "errors": cfg["errors"],
    }


def is_local_token_issuance_active() -> bool:
    """Return True when the server uses local HS256 or holds an asymmetric private signing key."""
    public_key_pem = os.getenv("JWT_PUBLIC_KEY", "").strip()
    private_key_pem = os.getenv("JWT_PRIVATE_KEY", "").strip()
    configured_alg = os.getenv("JWT_ALGORITHM", "").strip().upper()
    try:
        alg = _resolve_jwt_algorithm(
            configured_alg,
            has_asymmetric_key=bool(public_key_pem or private_key_pem),
        )
    except AuthenticationError:
        return True
    if alg == "HS256":
        return True
    return bool(private_key_pem)


def compute_token_identifier_hash(raw_token: str, payload: dict[str, Any]) -> str:
    """Compute unambiguous canonical SHA-256 digest for JWT revocation lookups."""
    raw_jti = payload.get("jti")
    if raw_jti is not None and not isinstance(raw_jti, str):
        raise AuthenticationError("Invalid 'jti' claim type.")

    raw_iss = payload.get("iss")
    if raw_iss is not None and not isinstance(raw_iss, str):
        raise AuthenticationError("Invalid 'iss' claim type.")

    if isinstance(raw_jti, str) and raw_jti.strip():
        issuer = raw_iss if isinstance(raw_iss, str) and raw_iss.strip() else None
        canonical = json.dumps(
            ["jti_v1", issuer, raw_jti],
            separators=(",", ":"),
            ensure_ascii=True,
        )
    else:
        canonical = json.dumps(
            ["raw_jwt_v1", raw_token],
            separators=(",", ":"),
            ensure_ascii=True,
        )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _reject_non_finite_json(constant: str) -> None:
    raise AuthenticationError(f"Invalid non-finite constant in JWT: {constant!r}")


def _parse_jwt_json(raw_bytes: bytes) -> Any:
    return json.loads(
        raw_bytes.decode("utf-8"),
        parse_constant=_reject_non_finite_json,
    )


def _validate_numeric_timestamp(
    payload: dict[str, Any],
    claim: str,
    *,
    required: bool,
) -> float | None:
    val = payload.get(claim)
    if val is None:
        if required:
            raise AuthenticationError(f"JWT is missing required '{claim}' claim.")
        return None
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise AuthenticationError(f"Invalid '{claim}' claim.")
    num = float(val)
    if not math.isfinite(num):
        raise AuthenticationError(f"Invalid non-finite '{claim}' claim.")
    return num


def _resolve_jwt_algorithm(configured_alg: str, *, has_asymmetric_key: bool) -> str:
    """Resolve and allowlist-check the effective JWT algorithm without silent fallback."""
    if configured_alg == "NONE":
        raise AuthenticationError("Insecure JWT algorithm 'none' is not permitted.")
    if configured_alg and configured_alg not in _SUPPORTED_ALGORITHMS:
        raise AuthenticationError(
            f"Unsupported JWT algorithm {configured_alg!r}; supported: HS256, RS256, ES256."
        )
    if configured_alg:
        return configured_alg
    return "RS256" if has_asymmetric_key else "HS256"


def _load_asymmetric_public_key(public_key_pem: str, alg: str) -> Any:
    normalized_pem = public_key_pem.replace("\\n", "\n").encode("utf-8")
    try:
        key_obj = serialization.load_pem_public_key(normalized_pem)
    except Exception as exc:
        raise AuthenticationError("Invalid JWT_PUBLIC_KEY configuration.") from exc

    if alg == "RS256" and not isinstance(key_obj, rsa.RSAPublicKey):
        raise AuthenticationError("JWT_PUBLIC_KEY must be an RSA public key for RS256.")
    if alg == "ES256" and not (
        isinstance(key_obj, ec.EllipticCurvePublicKey)
        and isinstance(key_obj.curve, ec.SECP256R1)
    ):
        raise AuthenticationError("JWT_PUBLIC_KEY must be a P-256 EC public key for ES256.")
    return key_obj


def _load_asymmetric_private_key(private_key_pem: str, alg: str, pub_key_obj: Any = None) -> Any:
    normalized_priv = private_key_pem.replace("\\n", "\n").encode("utf-8")
    try:
        priv_key = serialization.load_pem_private_key(normalized_priv, password=None)
    except Exception as exc:
        raise AuthenticationError("Invalid JWT_PRIVATE_KEY configuration.") from exc

    if alg == "RS256" and not isinstance(priv_key, rsa.RSAPrivateKey):
        raise AuthenticationError("JWT_PRIVATE_KEY must be an RSA private key for RS256.")
    if alg == "ES256" and not (
        isinstance(priv_key, ec.EllipticCurvePrivateKey)
        and isinstance(priv_key.curve, ec.SECP256R1)
    ):
        raise AuthenticationError("JWT_PRIVATE_KEY must be a P-256 EC private key for ES256.")

    if pub_key_obj is not None and priv_key.public_key().public_numbers() != pub_key_obj.public_numbers():
        raise AuthenticationError("JWT_PRIVATE_KEY does not match configured JWT_PUBLIC_KEY.")
    return priv_key


def validate_jwt_configuration(*, is_prod: bool, strict: bool) -> dict[str, Any]:
    """Validate algorithm-specific JWT environment configuration cleanly without exposing secrets."""
    secret = os.getenv("JWT_SECRET", "").strip()
    public_key_pem = os.getenv("JWT_PUBLIC_KEY", "").strip()
    private_key_pem = os.getenv("JWT_PRIVATE_KEY", "").strip()
    configured_alg = os.getenv("JWT_ALGORITHM", "").strip().upper()
    warnings: list[str] = []
    errors: list[str] = []

    if configured_alg == "NONE":
        errors.append("JWT_ALGORITHM='none' is prohibited.")
        return {"jwt_configured": False, "warnings": warnings, "errors": errors}

    if configured_alg and configured_alg not in _SUPPORTED_ALGORITHMS:
        errors.append(
            f"Unsupported JWT_ALGORITHM {configured_alg!r}; supported algorithms: HS256, RS256, ES256."
        )
        return {"jwt_configured": False, "warnings": warnings, "errors": errors}

    if not configured_alg and not secret and not public_key_pem and not private_key_pem:
        msg = (
            "JWT signing configuration is missing (JWT_SECRET or JWT_PUBLIC_KEY); "
            "protected endpoints will fail closed with 401."
        )
        if is_prod or strict:
            errors.append(msg)
        else:
            warnings.append(msg)
        return {"jwt_configured": False, "warnings": warnings, "errors": errors}

    effective_alg = _resolve_jwt_algorithm(
        configured_alg,
        has_asymmetric_key=bool(public_key_pem or private_key_pem),
    )

    if effective_alg == "HS256":
        jwt_configured = False
        if not secret:
            errors.append("JWT_SECRET is required for HS256 authentication.")
        else:
            try:
                validate_hs256_secret(secret)
                jwt_configured = True
            except AuthenticationError as exc:
                errors.append(str(exc))

        if public_key_pem:
            errors.append("Asymmetric JWT_PUBLIC_KEY requires RS256 or ES256 algorithm.")
            jwt_configured = False
        return {"jwt_configured": jwt_configured, "warnings": warnings, "errors": errors}

    if not public_key_pem:
        errors.append(f"JWT_PUBLIC_KEY is required for {effective_alg} authentication.")
        return {"jwt_configured": False, "warnings": warnings, "errors": errors}

    try:
        pub_key = _load_asymmetric_public_key(public_key_pem, effective_alg)
    except AuthenticationError as exc:
        errors.append(str(exc))
        return {"jwt_configured": False, "warnings": warnings, "errors": errors}

    jwt_configured = True
    if private_key_pem:
        try:
            _load_asymmetric_private_key(private_key_pem, effective_alg, pub_key)
        except AuthenticationError as exc:
            errors.append(str(exc))
    else:
        warnings.append(
            "JWT_PUBLIC_KEY is configured without JWT_PRIVATE_KEY; external IdP Bearer tokens remain accepted, while local /auth/login issuance is disabled."
        )
        if not os.getenv("JWT_ISSUER", "").strip() or not os.getenv("JWT_AUDIENCE", "").strip():
            warnings.append(
                "External JWT_PUBLIC_KEY verification mode should configure JWT_ISSUER and JWT_AUDIENCE to restrict accepted IdP tokens."
            )

    return {"jwt_configured": jwt_configured, "warnings": warnings, "errors": errors}


def _load_auth_config() -> dict[str, Any]:
    """Load JWT verification config from environment; fail closed if unconfigured."""
    secret = os.getenv("JWT_SECRET", "").strip()
    public_key_pem = os.getenv("JWT_PUBLIC_KEY", "").strip()
    configured_alg = os.getenv("JWT_ALGORITHM", "").strip().upper()
    issuer = os.getenv("JWT_ISSUER", "").strip() or None
    audience = os.getenv("JWT_AUDIENCE", "").strip() or None

    if not secret and not public_key_pem:
        raise AuthenticationError(
            "Authentication configuration is missing: JWT_SECRET or JWT_PUBLIC_KEY must be set."
        )

    alg = _resolve_jwt_algorithm(configured_alg, has_asymmetric_key=bool(public_key_pem))
    if alg == "HS256":
        if not secret:
            raise AuthenticationError("JWT_SECRET is required for HS256 authentication.")
        secret_bytes = validate_hs256_secret(secret)
        if public_key_pem:
            raise AuthenticationError(
                "Asymmetric JWT_PUBLIC_KEY requires RS256 or ES256 algorithm."
            )
        return {
            "alg": alg,
            "key": secret_bytes,
            "mode": "hmac",
            "issuer": issuer,
            "audience": audience,
        }

    if not public_key_pem:
        raise AuthenticationError(f"JWT_PUBLIC_KEY is required for {alg} authentication.")
    key_obj = _load_asymmetric_public_key(public_key_pem, alg)
    return {
        "alg": alg,
        "key": key_obj,
        "mode": "asymmetric",
        "issuer": issuer,
        "audience": audience,
    }


def _load_access_token_ttl_seconds() -> int:
    raw = os.getenv("JWT_ACCESS_TOKEN_EXPIRE_MINUTES", "").strip()
    if not raw:
        return DEFAULT_ACCESS_TOKEN_EXPIRE_MINUTES * 60
    try:
        minutes = int(raw)
    except ValueError as exc:
        raise AuthenticationError(
            "JWT_ACCESS_TOKEN_EXPIRE_MINUTES must be a positive integer."
        ) from exc
    if minutes < 1 or minutes > MAX_ACCESS_TOKEN_EXPIRE_MINUTES:
        raise AuthenticationError(
            f"JWT_ACCESS_TOKEN_EXPIRE_MINUTES must be between 1 and {MAX_ACCESS_TOKEN_EXPIRE_MINUTES}."
        )
    return minutes * 60


def _load_signing_config() -> dict[str, Any]:
    """Load JWT signing configuration compatible with _load_auth_config() verification."""
    secret = os.getenv("JWT_SECRET", "").strip()
    public_key_pem = os.getenv("JWT_PUBLIC_KEY", "").strip()
    private_key_pem = os.getenv("JWT_PRIVATE_KEY", "").strip()
    configured_alg = os.getenv("JWT_ALGORITHM", "").strip().upper()
    issuer = os.getenv("JWT_ISSUER", "").strip() or None
    audience = os.getenv("JWT_AUDIENCE", "").strip() or None

    if not secret and not public_key_pem and not private_key_pem:
        raise AuthenticationError(
            "Authentication signing configuration is missing: JWT_SECRET or JWT_PRIVATE_KEY must be set."
        )

    alg = _resolve_jwt_algorithm(
        configured_alg,
        has_asymmetric_key=bool(public_key_pem or private_key_pem),
    )
    if alg == "HS256":
        if not secret:
            raise AuthenticationError("JWT_SECRET is required for HS256 authentication.")
        secret_bytes = validate_hs256_secret(secret)
        if public_key_pem:
            raise AuthenticationError(
                "Asymmetric JWT_PUBLIC_KEY requires RS256 or ES256 algorithm."
            )
        return {
            "alg": alg,
            "key": secret_bytes,
            "mode": "hmac",
            "issuer": issuer,
            "audience": audience,
        }

    if not public_key_pem:
        raise AuthenticationError(f"JWT_PUBLIC_KEY is required for {alg} authentication.")
    pub_key = _load_asymmetric_public_key(public_key_pem, alg)
    if not private_key_pem:
        raise AuthenticationError(
            "JWT signing requires JWT_PRIVATE_KEY when asymmetric RS256/ES256 authentication is configured."
        )
    priv_key = _load_asymmetric_private_key(private_key_pem, alg, pub_key)
    return {
        "alg": alg,
        "key": priv_key,
        "mode": "asymmetric",
        "issuer": issuer,
        "audience": audience,
    }


def create_access_token(
    *,
    subject: str,
    role: str,
    user_id: int | None = None,
    username: str | None = None,
    email: str | None = None,
    token_version: int | None = None,
    expires_seconds: int | None = None,
) -> tuple[str, int]:
    """Mint a signed JWT fully compatible with verify_jwt_token()."""
    if not isinstance(subject, str) or not subject.strip():
        raise AuthenticationError("Token subject identity cannot be empty.")
    normalized_role = str(role or "").strip().lower()
    if normalized_role not in VALID_ROLES:
        raise AuthenticationError(f"Unsupported role for token issuance: {role!r}")
    if (user_id is None) != (token_version is None):
        raise AuthenticationError(
            "user_id and token_version must either both be provided or both be omitted."
        )
    if user_id is not None and (
        isinstance(user_id, bool) or not isinstance(user_id, int) or user_id < 1
    ):
        raise AuthenticationError("Token user_id must be a positive integer.")
    if token_version is not None and (
        isinstance(token_version, bool) or not isinstance(token_version, int) or token_version < 1
    ):
        raise AuthenticationError("Token version must be a positive integer.")

    cfg = _load_signing_config()
    ttl = int(expires_seconds) if expires_seconds is not None else _load_access_token_ttl_seconds()
    if ttl < 1:
        raise AuthenticationError("Token expiration TTL must be positive.")

    now_ts = int(time.time())
    header = {"alg": cfg["alg"], "typ": "JWT"}
    payload: dict[str, Any] = {
        "sub": subject.strip(),
        "role": normalized_role,
        "iat": now_ts,
        "exp": now_ts + ttl,
        "jti": uuid.uuid4().hex,
    }
    if user_id is not None:
        payload["uid"] = int(user_id)
    if token_version is not None:
        payload["tv"] = int(token_version)
    if username:
        payload["username"] = str(username).strip().lower()
    if email:
        payload["email"] = str(email).strip().lower()
    if cfg["issuer"] is not None:
        payload["iss"] = cfg["issuer"]
    if cfg["audience"] is not None:
        payload["aud"] = cfg["audience"]

    header_b64 = _b64url_encode(
        json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    payload_b64 = _b64url_encode(
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")

    if cfg["mode"] == "hmac":
        sig = hmac.new(cfg["key"], signing_input, hashlib.sha256).digest()
    elif cfg["alg"] == "RS256":
        sig = cfg["key"].sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    elif cfg["alg"] == "ES256":
        der_sig = cfg["key"].sign(signing_input, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der_sig)
        if r.bit_length() > 256 or s.bit_length() > 256:
            raise AuthenticationError("ES256 key curve size must be P-256 (256 bits).")
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    else:
        raise AuthenticationError("Unsupported JWT signing algorithm.")

    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}", ttl


def _verify_signature(
    *,
    header: dict[str, Any],
    signing_input: bytes,
    signature: bytes,
    config: dict[str, Any],
) -> None:
    token_alg = str(header.get("alg") or "").upper()
    expected_alg = config["alg"]

    if not token_alg or token_alg == "NONE" or token_alg not in _SUPPORTED_ALGORITHMS:
        raise AuthenticationError("Unsupported or insecure JWT algorithm.")

    if token_alg != expected_alg:
        raise AuthenticationError("JWT algorithm does not match configured algorithm.")

    if config["mode"] == "hmac":
        expected_sig = hmac.new(config["key"], signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(expected_sig, signature):
            raise AuthenticationError("Invalid JWT signature.")
        return

    pub_key = config["key"]
    try:
        if expected_alg == "RS256":
            if not isinstance(pub_key, rsa.RSAPublicKey):
                raise AuthenticationError("Configured public key is not an RSA key.")
            pub_key.verify(
                signature,
                signing_input,
                padding.PKCS1v15(),
                hashes.SHA256(),
            )
        elif expected_alg == "ES256":
            if not isinstance(pub_key, ec.EllipticCurvePublicKey) or len(signature) != 64:
                raise AuthenticationError("Invalid ES256 key or signature format.")
            r = int.from_bytes(signature[:32], "big")
            s = int.from_bytes(signature[32:], "big")
            der_sig = encode_dss_signature(r, s)
            pub_key.verify(der_sig, signing_input, ec.ECDSA(hashes.SHA256()))
        else:
            raise AuthenticationError("Unsupported asymmetric JWT algorithm.")
    except InvalidSignature as exc:
        raise AuthenticationError("Invalid JWT signature.") from exc


def _parse_positive_int_claim(payload: dict[str, Any], claim: str) -> int | None:
    val = payload.get(claim)
    if val is None:
        return None
    if isinstance(val, bool) or not isinstance(val, int) or val < 1:
        raise AuthenticationError(f"Invalid '{claim}' claim.")
    return int(val)


def verify_jwt_token(token: str) -> AuthenticatedPrincipal:
    """Verify JWT signature, expiry, issuer/audience, subject, session claims, and role."""
    config = _load_auth_config()

    parts = token.split(".")
    if len(parts) != 3:
        raise AuthenticationError("Malformed JWT token.")

    header_b64, payload_b64, sig_b64 = parts
    try:
        header = _parse_jwt_json(_b64url_decode(header_b64))
        payload = _parse_jwt_json(_b64url_decode(payload_b64))
    except AuthenticationError:
        raise
    except Exception as exc:
        raise AuthenticationError("Malformed JWT JSON payload.") from exc

    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise AuthenticationError("JWT header and payload must be JSON objects.")

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = _b64url_decode(sig_b64)
    _verify_signature(
        header=header,
        signing_input=signing_input,
        signature=signature,
        config=config,
    )

    now_ts = int(time.time())
    exp = _validate_numeric_timestamp(payload, "exp", required=True)
    if now_ts >= exp:
        raise AuthenticationError("JWT token has expired.")

    nbf = _validate_numeric_timestamp(payload, "nbf", required=False)
    if nbf is not None and now_ts < nbf:
        raise AuthenticationError("JWT token is not yet active.")

    _validate_numeric_timestamp(payload, "iat", required=False)

    expected_issuer = config["issuer"]
    if expected_issuer is not None and payload.get("iss") != expected_issuer:
        raise AuthenticationError("JWT issuer mismatch.")

    expected_audience = config["audience"]
    if expected_audience is not None:
        aud = payload.get("aud")
        valid_aud = (
            aud == expected_audience
            if isinstance(aud, str)
            else isinstance(aud, list) and expected_audience in aud
        )
        if not valid_aud:
            raise AuthenticationError("JWT audience mismatch.")

    token_hash = compute_token_identifier_hash(token, payload)
    uid = _parse_positive_int_claim(payload, "uid")
    tv = _parse_positive_int_claim(payload, "tv")
    if (uid is None) != (tv is None):
        raise AuthenticationError("Token session claims ('uid' and 'tv') must both be present.")

    raw_subject = payload.get("sub") or payload.get("email") or payload.get("username")
    if not isinstance(raw_subject, str) or not raw_subject.strip():
        raise AuthenticationError("JWT is missing verified subject identity.")

    raw_role = payload.get("role")
    if raw_role is None and isinstance(payload.get("roles"), list) and payload["roles"]:
        raw_role = payload["roles"][0]

    if not isinstance(raw_role, str) or not raw_role.strip():
        raise AuthenticationError("JWT is missing verified role claim.")

    normalized_role = raw_role.strip().lower()
    if normalized_role not in VALID_ROLES:
        raise HTTPException(
            status_code=403,
            detail="Authenticated user does not hold a recognized reviewer role.",
        )

    return AuthenticatedPrincipal(
        reviewer_id=raw_subject.strip(),
        role=normalized_role,
        issuer=payload.get("iss") if isinstance(payload.get("iss"), str) and payload.get("iss").strip() else None,
        user_id=uid,
        token_version=tv,
        token_hash=token_hash,
        expires_at=int(exp),
    )


def get_current_principal(
    credentials: HTTPAuthorizationCredentials | None = Security(_bearer_scheme),
) -> AuthenticatedPrincipal:
    """FastAPI dependency enforcing valid JWT signature, stateful revocation, and DB user currency."""
    if credentials is None or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise HTTPException(
            status_code=401,
            detail="Authentication required: missing or invalid Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        principal = verify_jwt_token(credentials.credentials)
        from app.services.auth_service import verify_principal_session_state

        verify_principal_session_state(principal)
        return principal
    except HTTPException:
        raise
    except RevocationStoreUnavailableError as exc:
        raise HTTPException(
            status_code=503,
            detail=str(exc),
            headers={"Cache-Control": "no-store"},
        )
    except AuthenticationError as exc:
        raise HTTPException(
            status_code=401,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        )


def require_permission(permission: str):
    """FastAPI dependency factory enforcing RBAC permission checks."""

    def _dependency(
        principal: AuthenticatedPrincipal = Depends(get_current_principal),
    ) -> AuthenticatedPrincipal:
        allowed = ROLE_PERMISSIONS.get(principal.role, set())
        if permission not in allowed:
            raise HTTPException(
                status_code=403,
                detail=(
                    f"Forbidden: role '{principal.role}' lacks permission '{permission}'."
                ),
            )
        return principal

    return _dependency
