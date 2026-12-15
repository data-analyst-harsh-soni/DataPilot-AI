from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import logging
import math
import os
import re
import threading
import time
from typing import Any

from sqlalchemy import DateTime, bindparam, delete, or_, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import sessionmaker

from app.core.auth import (
    AuthenticatedPrincipal,
    AuthenticationError,
    RevocationStoreUnavailableError,
    create_access_token,
    is_local_token_issuance_active,
    load_throttle_hmac_keys,
)
from app.core.password_security import (
    get_dummy_password_hash,
    hash_password,
    normalize_email,
    normalize_username,
    validate_user_role,
    verify_and_maybe_rehash,
)
from app.core.rate_limiter import (
    _sanitize_backend_error,
    close_redis_client_safely,
    load_rate_limit_settings,
)
from app.database import engine
from app.models import LoginThrottleState, RevokedToken, User


SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)

_auth_svc_logger = logging.getLogger("datapilot.auth_service")
_BOOTSTRAP_ADVISORY_LOCK_ID = 910010
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_VALID_REVOCATION_REASONS = {
    "logout",
    "admin_revoke",
    "deactivated",
    "role_changed",
    "password_changed",
}

_REDIS_LOCK = threading.Lock()
_REDIS_URL_CACHED: str | None = None
_REDIS_CLIENT_CACHED: Any | None = None


class InvalidCredentialsError(Exception):
    """Raised on any invalid or inactive authentication attempt with a generic message."""


class AccountLoginThrottledError(Exception):
    """Raised when per-account failed-login throttling blocks a login attempt."""

    def __init__(self, retry_after_seconds: int) -> None:
        self.retry_after_seconds = max(1, int(retry_after_seconds))
        super().__init__("Too many login attempts. Please retry later.")


class AuthConfigurationError(Exception):
    """Raised when backend token issuance or HMAC keying cannot operate due to invalid config."""

    def __init__(self, message: str, *, diagnostic_code: str | None = None) -> None:
        super().__init__(message)
        self.diagnostic_code = diagnostic_code


class DuplicateUserError(Exception):
    """Raised when username or email already exists."""


class BootstrapAdminExistsError(Exception):
    """Raised when attempting to create a duplicate bootstrap/admin account."""


class AdminAuthorizationError(PermissionError):
    """Raised when secondary admin creation lacks a verified active admin principal."""


class UserNotFoundError(Exception):
    """Raised when a target user ID does not exist."""


def _utc_now_epoch() -> int:
    return int(time.time())


def _to_utc(dt: Any) -> datetime | None:
    if dt is None:
        return None
    if isinstance(dt, str):
        parsed = datetime.fromisoformat(dt.replace("Z", "+00:00"))
    elif isinstance(dt, datetime):
        parsed = dt
    else:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _get_redis_client() -> Any | None:
    settings = load_rate_limit_settings(strict=False)
    if settings.backend != "redis" or not settings.redis_url:
        return None
    global _REDIS_URL_CACHED, _REDIS_CLIENT_CACHED
    stale_client: Any | None = None
    with _REDIS_LOCK:
        if _REDIS_CLIENT_CACHED is None or _REDIS_URL_CACHED != settings.redis_url:
            try:
                import redis  # type: ignore import-not-found
            except ImportError as exc:
                _auth_svc_logger.warning(
                    "auth_redis_unavailable error=%s",
                    _sanitize_backend_error(exc),
                )
                return None
            new_client = redis.Redis.from_url(
                settings.redis_url,
                decode_responses=True,
                socket_connect_timeout=0.5,
                socket_timeout=0.5,
            )
            stale_client = _REDIS_CLIENT_CACHED
            _REDIS_CLIENT_CACHED = new_client
            _REDIS_URL_CACHED = settings.redis_url
        client = _REDIS_CLIENT_CACHED
    if stale_client is not None and stale_client is not client:
        close_redis_client_safely(stale_client)
    return client


def _redis_revocation_key(token_hash: str) -> str:
    return f"datapilot:auth:revoked:{token_hash}"


def _redis_acct_lock_key(account_hash: str) -> str:
    return f"datapilot:auth:acct_lock:{account_hash}"


def _redis_acct_fail_key(account_hash: str, bucket_id: int) -> str:
    return f"datapilot:auth:acct_fail:{account_hash}:{bucket_id}"


def _redis_is_token_revoked(token_hash: str) -> bool:
    try:
        client = _get_redis_client()
        if client is None:
            return False
        return bool(client.exists(_redis_revocation_key(token_hash)))
    except Exception as exc:
        _auth_svc_logger.warning(
            "auth_redis_revocation_read_failed error=%s",
            _sanitize_backend_error(exc),
        )
        return False


def _redis_mark_token_revoked(token_hash: str, expires_at_epoch: int) -> None:
    ttl = max(1, int(expires_at_epoch) - _utc_now_epoch())
    try:
        client = _get_redis_client()
        if client is None:
            return
        client.setex(_redis_revocation_key(token_hash), ttl, "1")
    except Exception as exc:
        _auth_svc_logger.warning(
            "auth_redis_revocation_write_failed error=%s",
            _sanitize_backend_error(exc),
        )


def _redis_get_lock_ttl(account_hash: str) -> int:
    try:
        client = _get_redis_client()
        if client is None:
            return 0
        ttl_val = int(client.ttl(_redis_acct_lock_key(account_hash)))
        return ttl_val if ttl_val > 0 else 0
    except Exception as exc:
        _auth_svc_logger.warning(
            "auth_redis_throttle_read_failed error=%s",
            _sanitize_backend_error(exc),
        )
        return 0


def _redis_set_lock_hint(account_hash: str, ttl_seconds: int) -> None:
    try:
        client = _get_redis_client()
        if client is None:
            return
        client.setex(_redis_acct_lock_key(account_hash), max(1, int(ttl_seconds)), "1")
    except Exception as exc:
        _auth_svc_logger.warning(
            "auth_redis_lock_hint_write_failed error=%s",
            _sanitize_backend_error(exc),
        )


def _redis_mirror_failure(
    account_hash: str,
    *,
    bucket_id: int,
    failure_count: int,
    bucket_end_epoch: int,
    locked_until_epoch: int | None,
    now_epoch: int,
) -> None:
    try:
        client = _get_redis_client()
        if client is None:
            return
        fail_ttl = max(1, int(bucket_end_epoch) - int(now_epoch))
        client.setex(
            _redis_acct_fail_key(account_hash, bucket_id),
            fail_ttl,
            str(int(failure_count)),
        )
        if locked_until_epoch is not None and locked_until_epoch > now_epoch:
            client.setex(
                _redis_acct_lock_key(account_hash),
                max(1, int(locked_until_epoch) - int(now_epoch)),
                "1",
            )
    except Exception as exc:
        _auth_svc_logger.warning(
            "auth_redis_throttle_sync_failed error=%s",
            _sanitize_backend_error(exc),
        )


def _redis_delete_throttle_keys(
    account_hashes: list[str],
    *,
    bucket_ids: list[int] | None = None,
) -> None:
    if not account_hashes:
        return
    try:
        client = _get_redis_client()
        if client is None:
            return
        keys: list[str] = []
        for acct_hash in account_hashes:
            keys.append(_redis_acct_lock_key(acct_hash))
            for bid in bucket_ids or ():
                keys.append(_redis_acct_fail_key(acct_hash, bid))
        if keys:
            client.delete(*keys)
    except Exception as exc:
        _auth_svc_logger.warning(
            "auth_redis_throttle_delete_failed error=%s",
            _sanitize_backend_error(exc),
        )


def _compute_hmac_hashes(prefix: str, normalized_value: str) -> tuple[str, str | None]:
    """Compute HMAC-SHA256 digests for current and optional previous throttle keys."""
    cur_key, prev_key = load_throttle_hmac_keys()
    msg = f"{prefix}:{normalized_value}".encode("utf-8")
    current_hash = hmac.new(cur_key, msg, hashlib.sha256).hexdigest()
    previous_hash = (
        hmac.new(prev_key, msg, hashlib.sha256).hexdigest()
        if prev_key is not None
        else None
    )
    return current_hash, previous_hash


def _compute_login_account_hashes(normalized_ident: str) -> tuple[str, str | None]:
    """Compute HMAC-SHA256 digests for submitted username/email throttle keys."""
    return _compute_hmac_hashes("login_acct", normalized_ident)


def _compute_canonical_user_hashes(user_id: int) -> tuple[str, str | None]:
    """Compute canonical per-user HMAC-SHA256 digests linking username and email logins."""
    return _compute_hmac_hashes("login_uid", str(int(user_id)))


def _acquire_admin_creation_lock(db) -> None:
    """Serialize all admin creation operations via transaction-scoped PostgreSQL advisory lock."""
    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        db.execute(
            text("SELECT pg_advisory_xact_lock(:lock_id)"),
            {"lock_id": _BOOTSTRAP_ADVISORY_LOCK_ID},
        )


def _db_dialect_name(db) -> str:
    bind = db.get_bind()
    return bind.dialect.name if bind is not None else ""


def _pg_now_epoch(db) -> int:
    val = db.execute(text("SELECT FLOOR(EXTRACT(EPOCH FROM NOW()))::BIGINT")).scalar()
    return int(val)


def _effective_now_epoch(db) -> int:
    return _pg_now_epoch(db) if _db_dialect_name(db) == "postgresql" else _utc_now_epoch()


def serialize_user_summary(user: User) -> dict[str, Any]:
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "role": user.role,
    }


def revoke_token(
    *,
    token_hash: str,
    expires_at: int,
    reason: str = "logout",
    user_id: int | None = None,
) -> None:
    """Persist SHA-256 token revocation in PostgreSQL first, then populate Redis cache."""
    if not isinstance(token_hash, str) or not _SHA256_HEX_RE.fullmatch(token_hash):
        raise ValueError("token_hash must be a 64-character lowercase SHA-256 hex digest.")
    if reason not in _VALID_REVOCATION_REASONS:
        raise ValueError(f"Unsupported revocation reason: {reason!r}")

    exp_epoch = int(expires_at)
    exp_dt = datetime.fromtimestamp(exp_epoch, tz=timezone.utc)
    now_dt = datetime.fromtimestamp(_utc_now_epoch(), tz=timezone.utc)

    db = None
    try:
        db = SessionLocal()
        values = {
            "token_hash": token_hash,
            "user_id": int(user_id) if user_id is not None else None,
            "reason": reason,
            "token_expires_at": exp_dt,
            "revoked_at": now_dt,
        }
        if _db_dialect_name(db) == "postgresql":
            stmt = (
                pg_insert(RevokedToken)
                .values(**values)
                .on_conflict_do_nothing(index_elements=["token_hash"])
            )
            db.execute(stmt)
        else:
            stmt = (
                sqlite_insert(RevokedToken)
                .values(**values)
                .on_conflict_do_nothing(index_elements=["token_hash"])
            )
            db.execute(stmt)
        db.commit()
    except SQLAlchemyError as exc:
        if db is not None:
            db.rollback()
        _auth_svc_logger.error(
            "auth_revocation_db_commit_failed error=%s",
            type(exc).__name__,
        )
        raise RevocationStoreUnavailableError(
            "Unable to persist token revocation cleanly; failing closed."
        ) from exc
    finally:
        if db is not None:
            db.close()

    _redis_mark_token_revoked(token_hash, exp_epoch)


def verify_principal_session_state(principal: AuthenticatedPrincipal) -> None:
    """Verify revocation state (Redis positive -> PG) and direct PG user state without bypasses."""
    if not principal.token_hash or not _SHA256_HEX_RE.fullmatch(principal.token_hash):
        raise AuthenticationError("Token identifier hash is missing or invalid.")

    if is_local_token_issuance_active() and (
        principal.user_id is None
        or principal.token_version is None
        or principal.token_version < 1
    ):
        raise AuthenticationError(
            "Session token lacks required version claims; please sign in again."
        )

    # Known positive Redis blacklist hit rejects replay even during PostgreSQL outage.
    if _redis_is_token_revoked(principal.token_hash):
        raise AuthenticationError("JWT token has been revoked.")

    db = None
    try:
        db = SessionLocal()
        now_dt = datetime.fromtimestamp(_effective_now_epoch(db), tz=timezone.utc)
        revoked_row = (
            db.query(RevokedToken.id, RevokedToken.token_expires_at)
            .filter(
                RevokedToken.token_hash == principal.token_hash,
                RevokedToken.token_expires_at > now_dt,
            )
            .first()
        )
        if revoked_row is not None:
            exp_ts = principal.expires_at
            if exp_ts is None and revoked_row.token_expires_at is not None:
                exp_utc = _to_utc(revoked_row.token_expires_at)
                if exp_utc is not None:
                    exp_ts = int(exp_utc.timestamp())
            if exp_ts is not None:
                _redis_mark_token_revoked(principal.token_hash, exp_ts)
            raise AuthenticationError("JWT token has been revoked.")

        if principal.user_id is not None:
            user_row = (
                db.query(User.id, User.is_active, User.role, User.token_version)
                .filter(User.id == int(principal.user_id))
                .first()
            )
            if (
                user_row is None
                or not bool(user_row.is_active)
                or int(user_row.token_version) != int(principal.token_version or 0)
                or str(user_row.role).strip().lower() != principal.role
            ):
                raise AuthenticationError("Session is no longer valid.")
        else:
            # External verification-only IdP mode: if a matching local account exists, enforce active status and role currency.
            ident_norm = principal.reviewer_id.strip().lower()
            matched_user = (
                db.query(User.id, User.is_active, User.role)
                .filter(or_(User.username == ident_norm, User.email == ident_norm))
                .first()
            )
            require_local = (
                os.getenv("AUTH_EXTERNAL_REQUIRE_DB_USER", "false").strip().lower() == "true"
            )
            if matched_user is not None:
                if (
                    not bool(matched_user.is_active)
                    or str(matched_user.role).strip().lower() != principal.role
                ):
                    raise AuthenticationError("Session is no longer valid.")
            elif require_local:
                raise AuthenticationError("Authenticated external principal has no active local account.")
    except AuthenticationError:
        raise
    except SQLAlchemyError as exc:
        _auth_svc_logger.error(
            "auth_state_verification_db_unavailable error=%s",
            type(exc).__name__,
        )
        raise RevocationStoreUnavailableError(
            "Authentication state store unavailable; failing closed."
        ) from exc
    finally:
        if db is not None:
            db.close()


def _dedupe_hashes(*hash_groups: str | None) -> list[str]:
    seen: list[str] = []
    for item in hash_groups:
        if item and item not in seen:
            seen.append(item)
    return seen


def check_login_throttle(
    db,
    current_hash: str,
    previous_hash: str | None = None,
    *,
    extra_hashes: list[str] | tuple[str, ...] | None = None,
) -> None:
    """Confirm lockout status strictly from PostgreSQL across current, previous, and linked hashes."""
    candidate_hashes = _dedupe_hashes(current_hash, previous_hash, *(extra_hashes or ()))
    settings = load_rate_limit_settings(strict=False)
    window_sec = settings.login_account_window_seconds

    try:
        now_epoch = _effective_now_epoch(db)
        now_dt = datetime.fromtimestamp(now_epoch, tz=timezone.utc)
        rows = (
            db.query(LoginThrottleState)
            .filter(LoginThrottleState.account_hash.in_(candidate_hashes))
            .all()
        )
    except SQLAlchemyError as exc:
        _auth_svc_logger.error(
            "auth_throttle_check_db_unavailable error=%s",
            type(exc).__name__,
        )
        raise RevocationStoreUnavailableError(
            "Authentication throttle store unavailable; failing closed."
        ) from exc

    rows_by_hash = {r.account_hash: r for r in rows}
    max_retry_after = 0
    bucket_id = now_epoch // window_sec

    for cand_hash in candidate_hashes:
        row = rows_by_hash.get(cand_hash)
        locked_dt = _to_utc(row.locked_until) if row is not None else None
        if locked_dt is not None and locked_dt > now_dt:
            retry_after = max(1, int(math.ceil((locked_dt - now_dt).total_seconds())))
            max_retry_after = max(max_retry_after, retry_after)
            _redis_set_lock_hint(cand_hash, retry_after)
        elif _redis_get_lock_ttl(cand_hash) > 0:
            _redis_delete_throttle_keys([cand_hash], bucket_ids=[bucket_id, max(0, bucket_id - 1)])

    if max_retry_after > 0:
        raise AccountLoginThrottledError(max_retry_after)


def _upsert_login_failure_in_tx(
    db,
    current_hash: str,
    *,
    settings,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Execute the fixed-window failure upsert without committing the transaction."""
    w = settings.login_account_window_seconds
    max_failures = settings.login_account_max_failures
    lockout_sec = settings.login_account_lockout_seconds

    if _db_dialect_name(db) == "postgresql":
        row = db.execute(
            text(
                """
                WITH params AS (
                    SELECT
                        FLOOR(EXTRACT(EPOCH FROM NOW()))::BIGINT AS now_sec,
                        (FLOOR(EXTRACT(EPOCH FROM NOW()))::BIGINT / :w) * :w AS b_start_sec
                ),
                upsert AS (
                    INSERT INTO login_throttle_states (
                        account_hash, failure_count, window_started_at, locked_until, updated_at
                    )
                    SELECT
                        :account_hash,
                        1,
                        TO_TIMESTAMP(b_start_sec),
                        CASE WHEN :max_failures <= 1 THEN TO_TIMESTAMP(now_sec + :lockout_sec) ELSE NULL END,
                        TO_TIMESTAMP(now_sec)
                    FROM params
                    ON CONFLICT (account_hash) DO UPDATE SET
                        failure_count = CASE
                            WHEN login_throttle_states.locked_until IS NOT NULL
                                 AND login_throttle_states.locked_until > TO_TIMESTAMP((SELECT now_sec FROM params))
                                THEN login_throttle_states.failure_count
                            WHEN login_throttle_states.window_started_at < TO_TIMESTAMP((SELECT b_start_sec FROM params))
                                 OR (login_throttle_states.locked_until IS NOT NULL AND login_throttle_states.locked_until <= TO_TIMESTAMP((SELECT now_sec FROM params)))
                                THEN 1
                            ELSE login_throttle_states.failure_count + 1
                        END,
                        window_started_at = CASE
                            WHEN login_throttle_states.locked_until IS NOT NULL
                                 AND login_throttle_states.locked_until > TO_TIMESTAMP((SELECT now_sec FROM params))
                                THEN login_throttle_states.window_started_at
                            WHEN login_throttle_states.window_started_at < TO_TIMESTAMP((SELECT b_start_sec FROM params))
                                 OR (login_throttle_states.locked_until IS NOT NULL AND login_throttle_states.locked_until <= TO_TIMESTAMP((SELECT now_sec FROM params)))
                                THEN TO_TIMESTAMP((SELECT b_start_sec FROM params))
                            ELSE login_throttle_states.window_started_at
                        END,
                        locked_until = CASE
                            WHEN login_throttle_states.locked_until IS NOT NULL
                                 AND login_throttle_states.locked_until > TO_TIMESTAMP((SELECT now_sec FROM params))
                                THEN login_throttle_states.locked_until
                            WHEN (
                                CASE
                                    WHEN login_throttle_states.window_started_at < TO_TIMESTAMP((SELECT b_start_sec FROM params))
                                         OR (login_throttle_states.locked_until IS NOT NULL AND login_throttle_states.locked_until <= TO_TIMESTAMP((SELECT now_sec FROM params)))
                                        THEN 1
                                    ELSE login_throttle_states.failure_count + 1
                                END
                            ) >= :max_failures
                                THEN TO_TIMESTAMP((SELECT now_sec FROM params) + :lockout_sec)
                            ELSE NULL
                        END,
                        updated_at = TO_TIMESTAMP((SELECT now_sec FROM params))
                    RETURNING failure_count, window_started_at, locked_until
                )
                SELECT failure_count, window_started_at, locked_until, (SELECT now_sec FROM params) AS now_sec FROM upsert
                """
            ),
            {
                "account_hash": current_hash,
                "w": int(w),
                "max_failures": int(max_failures),
                "lockout_sec": int(lockout_sec),
            },
        ).fetchone()
        failure_count = int(row.failure_count)
        win_start_dt = _to_utc(row.window_started_at)
        locked_dt = _to_utc(row.locked_until)
        now_epoch = int(row.now_sec)
    else:
        now_epoch = _utc_now_epoch()
        b_start_sec = (now_epoch // w) * w
        now_dt = datetime.fromtimestamp(now_epoch, tz=timezone.utc)
        b_start_dt = datetime.fromtimestamp(b_start_sec, tz=timezone.utc)
        new_lock_dt = datetime.fromtimestamp(now_epoch + lockout_sec, tz=timezone.utc)
        stmt = text(
            """
            INSERT INTO login_throttle_states (
                account_hash, failure_count, window_started_at, locked_until, updated_at
            )
            VALUES (
                :account_hash,
                1,
                :b_start_dt,
                CASE WHEN :max_failures <= 1 THEN :new_lock_dt ELSE NULL END,
                :now_dt
            )
            ON CONFLICT(account_hash) DO UPDATE SET
                failure_count = CASE
                    WHEN login_throttle_states.locked_until IS NOT NULL
                         AND login_throttle_states.locked_until > :now_dt
                        THEN login_throttle_states.failure_count
                    WHEN login_throttle_states.window_started_at < :b_start_dt
                         OR (login_throttle_states.locked_until IS NOT NULL AND login_throttle_states.locked_until <= :now_dt)
                        THEN 1
                    ELSE login_throttle_states.failure_count + 1
                END,
                window_started_at = CASE
                    WHEN login_throttle_states.locked_until IS NOT NULL
                         AND login_throttle_states.locked_until > :now_dt
                        THEN login_throttle_states.window_started_at
                    WHEN login_throttle_states.window_started_at < :b_start_dt
                         OR (login_throttle_states.locked_until IS NOT NULL AND login_throttle_states.locked_until <= :now_dt)
                        THEN :b_start_dt
                    ELSE login_throttle_states.window_started_at
                END,
                locked_until = CASE
                    WHEN login_throttle_states.locked_until IS NOT NULL
                         AND login_throttle_states.locked_until > :now_dt
                        THEN login_throttle_states.locked_until
                    WHEN (
                        CASE
                            WHEN login_throttle_states.window_started_at < :b_start_dt
                                 OR (login_throttle_states.locked_until IS NOT NULL AND login_throttle_states.locked_until <= :now_dt)
                                THEN 1
                            ELSE login_throttle_states.failure_count + 1
                        END
                    ) >= :max_failures
                        THEN :new_lock_dt
                    ELSE NULL
                END,
                updated_at = :now_dt
            """
        ).bindparams(
            bindparam("b_start_dt", type_=DateTime(timezone=True)),
            bindparam("now_dt", type_=DateTime(timezone=True)),
            bindparam("new_lock_dt", type_=DateTime(timezone=True)),
        )
        db.execute(
            stmt,
            {
                "account_hash": current_hash,
                "max_failures": int(max_failures),
                "b_start_dt": b_start_dt,
                "now_dt": now_dt,
                "new_lock_dt": new_lock_dt,
            },
        )
        row_orm = (
            db.query(LoginThrottleState)
            .filter(LoginThrottleState.account_hash == current_hash)
            .first()
        )
        failure_count = int(row_orm.failure_count)
        win_start_dt = _to_utc(row_orm.window_started_at)
        locked_dt = _to_utc(row_orm.locked_until)

    win_start_epoch = int(win_start_dt.timestamp()) if win_start_dt is not None else (now_epoch // w) * w
    bucket_id = win_start_epoch // w
    bucket_end_epoch = win_start_epoch + w
    locked_until_epoch = int(math.ceil(locked_dt.timestamp())) if locked_dt is not None else None
    retry_after = (
        max(1, int(locked_until_epoch - now_epoch))
        if locked_until_epoch is not None and locked_until_epoch > now_epoch
        else 0
    )
    result = {
        "failure_count": failure_count,
        "bucket_id": bucket_id,
        "locked_until": locked_dt.isoformat() if locked_dt is not None else None,
        "retry_after_seconds": retry_after,
    }
    mirror = {
        "account_hash": current_hash,
        "bucket_id": bucket_id,
        "failure_count": failure_count,
        "bucket_end_epoch": bucket_end_epoch,
        "locked_until_epoch": locked_until_epoch,
        "now_epoch": now_epoch,
    }
    return result, mirror


def record_login_failure(db, current_hash: str) -> dict[str, Any]:
    """Atomically increment fixed-window failure counter strictly under current HMAC hash."""
    settings = load_rate_limit_settings(strict=False)
    try:
        result, mirror = _upsert_login_failure_in_tx(db, current_hash, settings=settings)
        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        _auth_svc_logger.error(
            "auth_throttle_record_db_failed error=%s",
            type(exc).__name__,
        )
        raise RevocationStoreUnavailableError(
            "Authentication throttle store unavailable; failing closed."
        ) from exc

    _redis_mirror_failure(**mirror)
    return result


def _record_login_failures_multi(db, account_hashes: list[str]) -> None:
    """Record fixed-window failures across multiple related HMAC hashes atomically."""
    unique_hashes = sorted(_dedupe_hashes(*account_hashes))
    if not unique_hashes:
        return
    settings = load_rate_limit_settings(strict=False)
    mirrors: list[dict[str, Any]] = []
    try:
        for acct_hash in unique_hashes:
            _, mirror = _upsert_login_failure_in_tx(db, acct_hash, settings=settings)
            mirrors.append(mirror)
        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        _auth_svc_logger.error(
            "auth_throttle_record_db_failed error=%s",
            type(exc).__name__,
        )
        raise RevocationStoreUnavailableError(
            "Authentication throttle store unavailable; failing closed."
        ) from exc

    for mirror in mirrors:
        _redis_mirror_failure(**mirror)


def _delete_login_throttle_rows(
    db,
    candidate_hashes: list[str],
) -> list[int]:
    """Delete PostgreSQL throttle rows within the active transaction and compute Redis bucket IDs."""
    settings = load_rate_limit_settings(strict=False)
    w = settings.login_account_window_seconds
    now_epoch = _effective_now_epoch(db)
    bucket_id = now_epoch // w
    bucket_ids = [bucket_id, max(0, bucket_id - 1)]

    if candidate_hashes:
        db.execute(
            delete(LoginThrottleState).where(
                LoginThrottleState.account_hash.in_(candidate_hashes)
            )
        )
    return bucket_ids


def clear_login_throttle(
    db,
    current_hash: str,
    previous_hash: str | None = None,
    *,
    extra_hashes: list[str] | tuple[str, ...] | None = None,
    commit: bool = True,
) -> None:
    """Remove PostgreSQL throttle rows and best-effort clear Redis keys after successful DB commit."""
    candidate_hashes = _dedupe_hashes(current_hash, previous_hash, *(extra_hashes or ()))

    try:
        bucket_ids = _delete_login_throttle_rows(db, candidate_hashes)
        if commit:
            db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        _auth_svc_logger.error(
            "auth_throttle_clear_db_failed error=%s",
            type(exc).__name__,
        )
        raise RevocationStoreUnavailableError(
            "Authentication throttle store unavailable; failing closed."
        ) from exc

    if commit:
        _redis_delete_throttle_keys(
            candidate_hashes,
            bucket_ids=bucket_ids,
        )


def authenticate_user(username_or_email: str, password: str) -> dict[str, Any]:
    """Authenticate a database user against Argon2id, enforce per-account throttle, and mint versioned JWT."""
    generic_msg = "Invalid username/email or password."
    ident = username_or_email.strip().lower() if isinstance(username_or_email, str) else ""

    try:
        current_hash, previous_hash = _compute_login_account_hashes(ident or "__empty__")
    except AuthenticationError as exc:
        raise AuthConfigurationError(
            str(exc),
            diagnostic_code=getattr(exc, "diagnostic_code", None) or "hmac_configuration_error",
        ) from exc

    if not ident or not isinstance(password, str) or not password:
        verify_and_maybe_rehash(password or "invalid", get_dummy_password_hash())
        raise InvalidCredentialsError(generic_msg)

    db = None
    try:
        db = SessionLocal()
        check_login_throttle(db, current_hash, previous_hash=previous_hash)

        user = (
            db.query(User)
            .filter(or_(User.username == ident, User.email == ident))
            .first()
        )
        uid_current_hash: str | None = None
        uid_previous_hash: str | None = None
        if user is not None:
            uid_current_hash, uid_previous_hash = _compute_canonical_user_hashes(int(user.id))
            check_login_throttle(db, uid_current_hash, previous_hash=uid_previous_hash)

        captured_user_id = int(user.id) if user is not None else None
        captured_token_version = int(user.token_version) if user is not None else None
        captured_password_hash = str(user.password_hash) if user is not None else ""
        candidate_hash = captured_password_hash if user is not None else get_dummy_password_hash()
        verified, updated_hash = verify_and_maybe_rehash(password, candidate_hash)

        if user is None or not verified or not user.is_active:
            failure_hashes = (
                [current_hash, uid_current_hash]
                if uid_current_hash is not None
                else [current_hash]
            )
            _record_login_failures_multi(db, failure_hashes)
            raise InvalidCredentialsError(generic_msg)

        try:
            trusted_role = validate_user_role(user.role)
            access_token, expires_in = create_access_token(
                subject=user.username,
                role=trusted_role,
                user_id=user.id,
                username=user.username,
                email=user.email,
                token_version=int(user.token_version),
            )
        except AuthenticationError as exc:
            raise AuthConfigurationError(
                "Authentication service is not configured for local token issuance.",
                diagnostic_code=getattr(exc, "diagnostic_code", None) or "jwt_signing_configuration_error",
            ) from exc

        now_utc = datetime.fromtimestamp(_effective_now_epoch(db), tz=timezone.utc)
        user.last_login_at = now_utc
        user.updated_at = now_utc
        db.flush()

        # Guard Argon2 parameter-upgrade rehashes against concurrent change_user_password().
        if updated_hash and captured_user_id is not None and captured_token_version is not None:
            db.execute(
                update(User)
                .where(
                    User.id == captured_user_id,
                    User.token_version == captured_token_version,
                    User.password_hash == captured_password_hash,
                )
                .values(password_hash=updated_hash, updated_at=now_utc)
            )

        uname_cur, uname_prev = _compute_login_account_hashes(str(user.username).strip().lower())
        email_cur, email_prev = _compute_login_account_hashes(str(user.email).strip().lower())
        all_clear_hashes = _dedupe_hashes(
            current_hash,
            previous_hash,
            uid_current_hash,
            uid_previous_hash,
            uname_cur,
            uname_prev,
            email_cur,
            email_prev,
        )
        clear_bucket_ids = _delete_login_throttle_rows(db, all_clear_hashes)
        db.commit()
        db.refresh(user)
        _redis_delete_throttle_keys(all_clear_hashes, bucket_ids=clear_bucket_ids)

        return {
            "access_token": access_token,
            "token_type": "bearer",
            "expires_in": expires_in,
            "user": serialize_user_summary(user),
        }
    except (InvalidCredentialsError, AccountLoginThrottledError, AuthConfigurationError, RevocationStoreUnavailableError):
        if db is not None:
            db.rollback()
        raise
    except SQLAlchemyError as exc:
        if db is not None:
            db.rollback()
        _auth_svc_logger.error(
            "auth_login_db_unavailable error=%s",
            type(exc).__name__,
        )
        raise RevocationStoreUnavailableError(
            "Authentication database unavailable; failing closed."
        ) from exc
    except Exception:
        if db is not None:
            db.rollback()
        raise
    finally:
        if db is not None:
            db.close()


def _create_user_in_session(
    db,
    *,
    clean_username: str,
    clean_email: str,
    clean_role: str,
    pw_hash: str,
    is_active: bool,
    is_bootstrap_admin: bool,
) -> dict[str, Any]:
    existing = (
        db.query(User.id)
        .filter(or_(User.username == clean_username, User.email == clean_email))
        .first()
    )
    if existing is not None:
        raise DuplicateUserError("Username or email is already registered.")

    now_utc = datetime.fromtimestamp(_effective_now_epoch(db), tz=timezone.utc)
    user = User(
        username=clean_username,
        email=clean_email,
        password_hash=pw_hash,
        role=clean_role,
        is_active=bool(is_active),
        is_bootstrap_admin=bool(is_bootstrap_admin),
        token_version=1,
        created_at=now_utc,
        updated_at=now_utc,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return {
        **serialize_user_summary(user),
        "is_active": user.is_active,
        "is_bootstrap_admin": user.is_bootstrap_admin,
        "token_version": int(user.token_version),
        "created_at": user.created_at.isoformat() if user.created_at else None,
    }


def create_user(
    *,
    username: str,
    email: str,
    password: str,
    role: str,
    is_active: bool = True,
    is_bootstrap_admin: bool = False,
) -> dict[str, Any]:
    """Create a normalized, Argon2id-hashed non-admin database user."""
    clean_username = normalize_username(username)
    clean_email = normalize_email(email)
    clean_role = validate_user_role(role)
    if is_bootstrap_admin:
        raise AdminAuthorizationError(
            "Bootstrap accounts must be provisioned exclusively via create_bootstrap_admin()."
        )
    if clean_role == "admin":
        raise AdminAuthorizationError(
            "Creating additional admin accounts requires a verified active admin principal via create_admin_user()."
        )
    pw_hash = hash_password(password)

    db = None
    try:
        db = SessionLocal()
        return _create_user_in_session(
            db,
            clean_username=clean_username,
            clean_email=clean_email,
            clean_role=clean_role,
            pw_hash=pw_hash,
            is_active=bool(is_active),
            is_bootstrap_admin=False,
        )
    except IntegrityError as exc:
        if db is not None:
            db.rollback()
        err_text = str(exc).lower()
        if "uq_users_single_bootstrap_admin" in err_text or "is_bootstrap_admin" in err_text:
            raise BootstrapAdminExistsError("An initial bootstrap admin already exists.") from exc
        raise DuplicateUserError("Username or email is already registered.") from exc
    except Exception:
        if db is not None:
            db.rollback()
        raise
    finally:
        if db is not None:
            db.close()


def create_bootstrap_admin(*, username: str, email: str, password: str) -> dict[str, Any]:
    """Create the single initial administrator account once inside an advisory-locked transaction."""
    clean_username = normalize_username(username)
    clean_email = normalize_email(email)
    pw_hash = hash_password(password)

    db = None
    try:
        db = SessionLocal()
        _acquire_admin_creation_lock(db)
        existing_admin = (
            db.query(User.id)
            .filter(or_(User.is_bootstrap_admin.is_(True), User.role == "admin"))
            .first()
        )
        if existing_admin is not None:
            raise BootstrapAdminExistsError(
                "Initial admin bootstrap refused: an administrator account already exists."
            )
        return _create_user_in_session(
            db,
            clean_username=clean_username,
            clean_email=clean_email,
            clean_role="admin",
            pw_hash=pw_hash,
            is_active=True,
            is_bootstrap_admin=True,
        )
    except IntegrityError as exc:
        if db is not None:
            db.rollback()
        err_text = str(exc).lower()
        if "uq_users_single_bootstrap_admin" in err_text or "is_bootstrap_admin" in err_text:
            raise BootstrapAdminExistsError("An initial bootstrap admin already exists.") from exc
        raise DuplicateUserError("Username or email is already registered.") from exc
    except Exception:
        if db is not None:
            db.rollback()
        raise
    finally:
        if db is not None:
            db.close()


def create_admin_user(
    *,
    authorizing_principal: AuthenticatedPrincipal,
    username: str,
    email: str,
    password: str,
) -> dict[str, Any]:
    """Create a secondary admin account strictly authorized by a verified active admin principal."""
    if not isinstance(authorizing_principal, AuthenticatedPrincipal):
        raise AdminAuthorizationError(
            "Valid verified AuthenticatedPrincipal is required to create an admin account."
        )
    if (
        authorizing_principal.role != "admin"
        or authorizing_principal.user_id is None
        or authorizing_principal.token_version is None
        or authorizing_principal.token_version < 1
    ):
        raise AdminAuthorizationError(
            "Authorizing principal lacks verified active administrator session claims."
        )

    clean_username = normalize_username(username)
    clean_email = normalize_email(email)
    pw_hash = hash_password(password)

    db = None
    try:
        db = SessionLocal()
        _acquire_admin_creation_lock(db)

        q = db.query(User).filter(User.id == int(authorizing_principal.user_id))
        if _db_dialect_name(db) == "postgresql":
            q = q.with_for_update()
        acting_admin = q.first()
        if (
            acting_admin is None
            or not bool(acting_admin.is_active)
            or str(acting_admin.role).strip().lower() != "admin"
            or int(acting_admin.token_version) != int(authorizing_principal.token_version)
        ):
            raise AdminAuthorizationError(
                "Authorizing administrator is inactive, demoted, or holds a stale session token version."
            )

        bootstrap_present = (
            db.query(User.id)
            .filter(or_(User.is_bootstrap_admin.is_(True), User.role == "admin"))
            .first()
        )
        if bootstrap_present is None:
            raise AdminAuthorizationError(
                "Initial administrator must be bootstrapped before secondary admins are created."
            )

        return _create_user_in_session(
            db,
            clean_username=clean_username,
            clean_email=clean_email,
            clean_role="admin",
            pw_hash=pw_hash,
            is_active=True,
            is_bootstrap_admin=False,
        )
    except IntegrityError as exc:
        if db is not None:
            db.rollback()
        err_text = str(exc).lower()
        if "uq_users_single_bootstrap_admin" in err_text or "is_bootstrap_admin" in err_text:
            raise BootstrapAdminExistsError("An initial bootstrap admin already exists.") from exc
        raise DuplicateUserError("Username or email is already registered.") from exc
    except Exception:
        if db is not None:
            db.rollback()
        raise
    finally:
        if db is not None:
            db.close()


def _serialize_user_record(user: User) -> dict[str, Any]:
    return {
        **serialize_user_summary(user),
        "is_active": bool(user.is_active),
        "is_bootstrap_admin": bool(user.is_bootstrap_admin),
        "token_version": int(user.token_version),
        "password_changed_at": (
            user.password_changed_at.isoformat() if user.password_changed_at else None
        ),
        "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
        "created_at": user.created_at.isoformat() if user.created_at else None,
        "updated_at": user.updated_at.isoformat() if user.updated_at else None,
    }


def list_users(*, page: int = 1, page_size: int = 25) -> dict[str, Any]:
    """List database-backed users without exposing password hashes."""
    eff_page = max(1, int(page))
    eff_size = max(1, min(100, int(page_size)))
    db = None
    try:
        db = SessionLocal()
        total = int(db.query(User.id).count())
        rows = (
            db.query(User)
            .order_by(User.id.asc())
            .offset((eff_page - 1) * eff_size)
            .limit(eff_size)
            .all()
        )
        return {
            "total": total,
            "page": eff_page,
            "page_size": eff_size,
            "items": [_serialize_user_record(row) for row in rows],
        }
    except SQLAlchemyError as exc:
        _auth_svc_logger.error(
            "auth_list_users_db_unavailable error=%s",
            type(exc).__name__,
        )
        raise RevocationStoreUnavailableError(
            "Authentication database unavailable; failing closed."
        ) from exc
    finally:
        if db is not None:
            db.close()


def _lock_user_for_update(db, user_id: int) -> User:
    q = db.query(User).filter(User.id == int(user_id))
    if _db_dialect_name(db) == "postgresql":
        q = q.with_for_update()
    user = q.first()
    if user is None:
        raise UserNotFoundError(f"User {user_id} was not found.")
    return user


def set_user_active(user_id: int, *, is_active: bool) -> dict[str, Any]:
    """Activate or deactivate a user and atomically increment token_version on transition."""
    target_active = bool(is_active)
    db = None
    try:
        db = SessionLocal()
        user = _lock_user_for_update(db, user_id)
        now_utc = datetime.fromtimestamp(_effective_now_epoch(db), tz=timezone.utc)
        if bool(user.is_active) != target_active:
            user.is_active = target_active
            user.token_version = User.token_version + 1
            user.updated_at = now_utc
            db.commit()
            db.refresh(user)
        return {
            **serialize_user_summary(user),
            "is_active": bool(user.is_active),
            "token_version": int(user.token_version),
        }
    except Exception:
        if db is not None:
            db.rollback()
        raise
    finally:
        if db is not None:
            db.close()


def update_user_role(user_id: int, *, role: str) -> dict[str, Any]:
    """Update a user's RBAC role and atomically increment token_version when changed."""
    clean_role = validate_user_role(role)
    db = None
    try:
        db = SessionLocal()
        user = _lock_user_for_update(db, user_id)
        now_utc = datetime.fromtimestamp(_effective_now_epoch(db), tz=timezone.utc)
        if str(user.role).strip().lower() != clean_role:
            user.role = clean_role
            user.token_version = User.token_version + 1
            user.updated_at = now_utc
            db.commit()
            db.refresh(user)
        return {
            **serialize_user_summary(user),
            "is_active": bool(user.is_active),
            "token_version": int(user.token_version),
        }
    except Exception:
        if db is not None:
            db.rollback()
        raise
    finally:
        if db is not None:
            db.close()


def change_user_password(
    user_id: int,
    *,
    new_password: str,
    current_password: str | None = None,
    verify_current: bool = True,
) -> dict[str, Any]:
    """Change user password with Argon2id and atomically increment token_version."""
    new_hash = hash_password(new_password)
    db = None
    try:
        db = SessionLocal()
        user = _lock_user_for_update(db, user_id)
        if verify_current:
            ok, _ = verify_and_maybe_rehash(current_password or "", user.password_hash)
            if not ok:
                raise InvalidCredentialsError("Current password is invalid.")
        now_utc = datetime.fromtimestamp(_effective_now_epoch(db), tz=timezone.utc)
        user.password_hash = new_hash
        user.password_changed_at = now_utc
        user.token_version = User.token_version + 1
        user.updated_at = now_utc
        db.commit()
        db.refresh(user)
        return {
            **serialize_user_summary(user),
            "is_active": bool(user.is_active),
            "token_version": int(user.token_version),
            "password_changed_at": (
                user.password_changed_at.isoformat() if user.password_changed_at else None
            ),
        }
    except Exception:
        if db is not None:
            db.rollback()
        raise
    finally:
        if db is not None:
            db.close()


def purge_expired_revoked_tokens(
    *,
    batch_size: int = 1000,
    max_batches: int = 10,
    grace_seconds: int = 300,
) -> int:
    """Delete expired revoked_tokens rows safely in bounded batches with grace window."""
    eff_batch = max(1, min(int(batch_size), 5000))
    eff_max_batches = max(1, int(max_batches))
    eff_grace = max(0, int(grace_seconds))
    total_deleted = 0

    db = None
    try:
        db = SessionLocal()
        cutoff_dt = datetime.fromtimestamp(_effective_now_epoch(db) - eff_grace, tz=timezone.utc)
        for _ in range(eff_max_batches):
            id_rows = (
                db.query(RevokedToken.id)
                .filter(RevokedToken.token_expires_at <= cutoff_dt)
                .order_by(RevokedToken.token_expires_at.asc())
                .limit(eff_batch)
                .all()
            )
            ids = [r[0] for r in id_rows]
            if not ids:
                break
            res = db.execute(delete(RevokedToken).where(RevokedToken.id.in_(ids)))
            db.commit()
            deleted = int(res.rowcount or 0)
            total_deleted += deleted
            if len(ids) < eff_batch:
                break
        return total_deleted
    except Exception:
        if db is not None:
            db.rollback()
        raise
    finally:
        if db is not None:
            db.close()


def purge_expired_login_throttle_states(
    *,
    batch_size: int = 1000,
    max_batches: int = 10,
    grace_seconds: int = 300,
) -> int:
    """Delete expired unlocked login_throttle_states rows in bounded batches preserving active locks."""
    eff_batch = max(1, min(int(batch_size), 5000))
    eff_max_batches = max(1, int(max_batches))
    eff_grace = max(0, int(grace_seconds))
    settings = load_rate_limit_settings(strict=False)
    eff_window = settings.login_account_window_seconds
    total_deleted = 0

    db = None
    try:
        db = SessionLocal()
        now_epoch = _effective_now_epoch(db)
        lock_cutoff_dt = datetime.fromtimestamp(now_epoch - eff_grace, tz=timezone.utc)
        window_cutoff_dt = datetime.fromtimestamp(now_epoch - eff_window - eff_grace, tz=timezone.utc)
        for _ in range(eff_max_batches):
            hash_rows = (
                db.query(LoginThrottleState.account_hash)
                .filter(
                    or_(
                        LoginThrottleState.locked_until.is_(None),
                        LoginThrottleState.locked_until <= lock_cutoff_dt,
                    ),
                    LoginThrottleState.window_started_at <= window_cutoff_dt,
                    LoginThrottleState.updated_at <= lock_cutoff_dt,
                )
                .order_by(LoginThrottleState.updated_at.asc())
                .limit(eff_batch)
                .all()
            )
            hashes = [r[0] for r in hash_rows]
            if not hashes:
                break
            res = db.execute(
                delete(LoginThrottleState).where(LoginThrottleState.account_hash.in_(hashes))
            )
            db.commit()
            deleted = int(res.rowcount or 0)
            total_deleted += deleted
            if len(hashes) < eff_batch:
                break
        return total_deleted
    except Exception:
        if db is not None:
            db.rollback()
        raise
    finally:
        if db is not None:
            db.close()
