from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import importlib.util
import ipaddress
import logging
import os
import re
import threading
import time
from typing import Callable, Protocol
import uuid
import weakref

from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from app.core.auth import AuthenticationError, RevocationStoreUnavailableError, verify_jwt_token


_rl_logger = logging.getLogger("datapilot.rate_limiter")

_AUTH_POSTGRES_FALLBACK_ROUTES: frozenset[tuple[str, str]] = frozenset(
    {
        ("POST", "/auth/login"),
        ("POST", "/auth/logout"),
        ("GET", "/auth/me"),
    }
)


def close_redis_client_safely(client: object | None) -> None:
    """Close a superseded Redis client and disconnect its connection pool without raising."""
    if client is None:
        return
    for target, method in (
        (client, "close"),
        (getattr(client, "connection_pool", None), "disconnect"),
    ):
        if target is None:
            continue
        try:
            fn = getattr(target, method, None)
            if callable(fn):
                fn()
        except Exception:
            pass

RESTRICTIVE_CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)

BASELINE_SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": RESTRICTIVE_CONTENT_SECURITY_POLICY,
}


def _sanitize_backend_error(exc: Exception) -> str:
    text = re.sub(r"rediss?://[^\s'\"]+", "[REDACTED_REDIS_URL]", str(exc))
    return text.splitlines()[0][:200] if text else type(exc).__name__


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None or not str(raw).strip():
        return default
    norm = str(raw).strip().lower()
    if norm in {"1", "true", "yes", "on"}:
        return True
    if norm in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"Invalid boolean setting value: {raw!r}")


def _parse_positive_int(env_name: str, default: int) -> int:
    raw = os.getenv(env_name)
    if raw is None or not str(raw).strip():
        return default
    try:
        val = int(str(raw).strip())
    except ValueError as exc:
        raise ValueError(f"{env_name} must be a positive integer, got {raw!r}") from exc
    if val < 1:
        raise ValueError(f"{env_name} must be >= 1, got {val}")
    return val


def _parse_bounded_int(
    env_name: str,
    default: int,
    *,
    min_value: int,
    max_value: int,
) -> int:
    raw = os.getenv(env_name)
    if raw is None or not str(raw).strip():
        val = default
    else:
        try:
            val = int(str(raw).strip())
        except ValueError as exc:
            raise ValueError(f"{env_name} must be an integer, got {raw!r}") from exc
    if val < min_value or val > max_value:
        raise ValueError(
            f"{env_name} must be between {min_value} and {max_value}, got {val}"
        )
    return val


@dataclass(frozen=True)
class RateLimitSettings:
    enabled: bool
    backend: str
    window_seconds: int
    upload_limit: int
    pipeline_limit: int
    auth_sensitive_limit: int
    db_health_limit: int
    default_limit: int
    trust_proxy_headers: bool
    trusted_proxy_networks: tuple[ipaddress._BaseNetwork, ...]
    redis_url: str | None
    edge_enforced: bool
    login_limit: int = 10
    login_account_window_seconds: int = 300
    login_account_max_failures: int = 5
    login_account_lockout_seconds: int = 300
    login_outage_fallback_enabled: bool = True

    def limit_for_bucket(self, bucket: str) -> int:
        return {
            "login": self.login_limit,
            "upload": self.upload_limit,
            "pipeline": self.pipeline_limit,
            "auth_sensitive": self.auth_sensitive_limit,
            "db_health": self.db_health_limit,
            "default": self.default_limit,
        }.get(bucket, self.default_limit)


def _parse_trusted_networks(raw: str | None) -> tuple[ipaddress._BaseNetwork, ...]:
    if not raw or not raw.strip():
        return ()
    nets: list[ipaddress._BaseNetwork] = []
    for item in raw.split(","):
        token = item.strip()
        if not token:
            continue
        if token in {"*", "0.0.0.0/0", "::/0"}:
            raise ValueError(
                "TRUSTED_PROXY_IPS cannot contain wildcard '*' or 0.0.0.0/0 / ::/0"
            )
        try:
            nets.append(ipaddress.ip_network(token, strict=False))
        except ValueError as exc:
            raise ValueError(f"Invalid CIDR or IP in TRUSTED_PROXY_IPS: {token!r}") from exc
    return tuple(nets)


def load_rate_limit_settings(*, strict: bool = False) -> RateLimitSettings:
    app_env = os.getenv("APP_ENV", "development").strip().lower()
    is_prod = strict or app_env in {"prod", "production"}

    enabled = _parse_bool(os.getenv("RATE_LIMIT_ENABLED"), True)
    if is_prod and not enabled:
        raise ValueError(
            "RATE_LIMIT_ENABLED cannot be false when APP_ENV=production or strict validation is enabled."
        )

    backend = os.getenv("RATE_LIMIT_BACKEND", "memory").strip().lower() or "memory"
    if backend not in {"memory", "redis"}:
        raise ValueError(
            f"Unsupported RATE_LIMIT_BACKEND={backend!r}; expected 'memory' or 'redis'."
        )

    redis_url = (os.getenv("RATE_LIMIT_REDIS_URL") or "").strip() or None
    if backend == "redis" and not redis_url:
        raise ValueError(
            "RATE_LIMIT_REDIS_URL is required when RATE_LIMIT_BACKEND=redis."
        )
    if backend == "redis" and strict and importlib.util.find_spec("redis") is None:
        raise ValueError(
            "RATE_LIMIT_BACKEND=redis requires the 'redis' Python package to be installed."
        )

    edge_enforced = _parse_bool(os.getenv("RATE_LIMIT_EDGE_ENFORCED"), False)
    workers_raw = (
        os.getenv("WEB_CONCURRENCY")
        or os.getenv("UVICORN_WORKERS")
        or "1"
    ).strip()
    try:
        workers = int(workers_raw)
    except ValueError as exc:
        raise ValueError(f"Invalid worker count value: {workers_raw!r}") from exc
    if is_prod and workers > 1 and backend == "memory" and not edge_enforced:
        raise ValueError(
            "Multi-worker production deployment with RATE_LIMIT_BACKEND=memory requires "
            "either RATE_LIMIT_BACKEND=redis or RATE_LIMIT_EDGE_ENFORCED=true."
        )

    trust_proxy_headers = _parse_bool(os.getenv("TRUST_PROXY_HEADERS"), False)
    trusted_networks = _parse_trusted_networks(os.getenv("TRUSTED_PROXY_IPS"))
    if trust_proxy_headers and not trusted_networks:
        if is_prod:
            raise ValueError(
                "TRUSTED_PROXY_IPS must explicitly list reverse proxy IPs/CIDRs when TRUST_PROXY_HEADERS=true."
            )
        trusted_networks = (
            ipaddress.ip_network("127.0.0.1/32"),
            ipaddress.ip_network("::1/128"),
        )

    acct_min_secs = 10 if is_prod else 1
    return RateLimitSettings(
        enabled=enabled,
        backend=backend,
        window_seconds=_parse_positive_int("RATE_LIMIT_WINDOW_SECONDS", 60),
        upload_limit=_parse_positive_int("RATE_LIMIT_UPLOAD_RPM", 30),
        pipeline_limit=_parse_positive_int("RATE_LIMIT_PIPELINE_RPM", 20),
        auth_sensitive_limit=_parse_positive_int("RATE_LIMIT_AUTH_SENSITIVE_RPM", 60),
        db_health_limit=_parse_positive_int("RATE_LIMIT_DB_HEALTH_RPM", 60),
        default_limit=_parse_positive_int("RATE_LIMIT_DEFAULT_RPM", 600),
        trust_proxy_headers=trust_proxy_headers,
        trusted_proxy_networks=trusted_networks,
        redis_url=redis_url,
        edge_enforced=edge_enforced,
        login_limit=_parse_positive_int("RATE_LIMIT_LOGIN_RPM", 10),
        login_account_window_seconds=_parse_bounded_int(
            "LOGIN_ACCOUNT_WINDOW_SECONDS",
            300,
            min_value=acct_min_secs,
            max_value=3600,
        ),
        login_account_max_failures=_parse_bounded_int(
            "LOGIN_ACCOUNT_MAX_FAILURES",
            5,
            min_value=1,
            max_value=100,
        ),
        login_account_lockout_seconds=_parse_bounded_int(
            "LOGIN_ACCOUNT_LOCKOUT_SECONDS",
            300,
            min_value=acct_min_secs,
            max_value=3600,
        ),
        login_outage_fallback_enabled=_parse_bool(
            os.getenv("RATE_LIMIT_LOGIN_REDIS_FALLBACK"),
            True,
        ),
    )


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    limit: int
    remaining: int
    reset_after_seconds: int
    retry_after_seconds: int


class RateLimitBackend(Protocol):
    def consume(self, key: str, limit: int, window_seconds: int) -> RateLimitDecision:
        ...


class InMemorySlidingWindowBackend:
    """Thread-safe sliding-window rate limiter backend for single-worker deployments and tests."""

    _instances: "weakref.WeakSet[InMemorySlidingWindowBackend]" = weakref.WeakSet()

    def __init__(self, clock: Callable[[], float] = time.monotonic, max_keys: int = 10000) -> None:
        self._clock = clock
        self._max_keys = max_keys
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}
        InMemorySlidingWindowBackend._instances.add(self)

    def clear(self) -> None:
        with self._lock:
            self._buckets.clear()

    @classmethod
    def clear_all(cls) -> None:
        for instance in list(cls._instances):
            instance.clear()

    def _evict_if_needed(self, now: float, cutoff_default: float) -> None:
        if len(self._buckets) < self._max_keys:
            return
        stale_keys = [
            k for k, dq in self._buckets.items() if not dq or dq[-1] <= cutoff_default
        ]
        for k in stale_keys:
            self._buckets.pop(k, None)
        if len(self._buckets) >= self._max_keys:
            # Drop oldest arbitrary entries as bounded memory safety valve
            overflow = len(self._buckets) - (self._max_keys // 2)
            for k in list(self._buckets.keys())[:overflow]:
                self._buckets.pop(k, None)

    def consume(self, key: str, limit: int, window_seconds: int) -> RateLimitDecision:
        now = self._clock()
        cutoff = now - float(window_seconds)
        with self._lock:
            self._evict_if_needed(now, cutoff)
            dq = self._buckets.setdefault(key, deque())
            while dq and dq[0] <= cutoff:
                dq.popleft()

            if len(dq) >= limit:
                oldest = dq[0]
                retry_after = max(1, int((oldest + window_seconds - now) + 0.999999))
                return RateLimitDecision(
                    allowed=False,
                    limit=limit,
                    remaining=0,
                    reset_after_seconds=retry_after,
                    retry_after_seconds=retry_after,
                )

            dq.append(now)
            remaining = max(0, limit - len(dq))
            reset_after = max(1, int((dq[0] + window_seconds - now) + 0.999999))
            return RateLimitDecision(
                allowed=True,
                limit=limit,
                remaining=remaining,
                reset_after_seconds=reset_after,
                retry_after_seconds=0,
            )


class RedisSlidingWindowBackend:
    """Distributed sliding-window rate limiter backed by Redis atomic ZSET evaluation."""

    _LUA_SLIDING_WINDOW = """
    local key = KEYS[1]
    local now_ms = tonumber(ARGV[1])
    local window_ms = tonumber(ARGV[2])
    local limit = tonumber(ARGV[3])
    local seq_member = ARGV[4]

    redis.call('ZREMRANGEBYSCORE', key, '-inf', now_ms - window_ms)
    local current = redis.call('ZCARD', key)
    if current >= limit then
        local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
        local retry_ms = window_ms
        if oldest and #oldest >= 2 then
            retry_ms = math.max(1000, (tonumber(oldest[2]) + window_ms) - now_ms)
        end
        return {0, 0, retry_ms}
    end
    redis.call('ZADD', key, now_ms, seq_member)
    redis.call('PEXPIRE', key, window_ms)
    return {1, limit - (current + 1), window_ms}
    """

    def __init__(self, redis_url: str) -> None:
        try:
            import redis  # type: ignore import-not-found
        except ImportError as exc:
            raise RuntimeError(
                "RATE_LIMIT_BACKEND=redis requires the 'redis' Python package to be installed."
            ) from exc
        self._client = redis.Redis.from_url(
            redis_url,
            decode_responses=True,
            socket_connect_timeout=0.5,
            socket_timeout=0.5,
        )
        self._script = self._client.register_script(self._LUA_SLIDING_WINDOW)
        self._counter = 0
        self._lock = threading.Lock()

    def consume(self, key: str, limit: int, window_seconds: int) -> RateLimitDecision:
        now_ms = int(time.time() * 1000)
        window_ms = int(window_seconds * 1000)
        with self._lock:
            self._counter += 1
            member = f"{now_ms}:{os.getpid()}:{self._counter}:{uuid.uuid4().hex[:8]}"
        res = self._script(keys=[f"datapilot:rl:{key}"], args=[now_ms, window_ms, limit, member])
        allowed = bool(int(res[0]))
        remaining = max(0, int(res[1]))
        retry_seconds = max(1, (int(res[2]) + 999) // 1000)
        return RateLimitDecision(
            allowed=allowed,
            limit=limit,
            remaining=remaining,
            reset_after_seconds=retry_seconds,
            retry_after_seconds=0 if allowed else retry_seconds,
        )

    def close(self) -> None:
        close_redis_client_safely(getattr(self, "_client", None))


def _is_ip_in_networks(ip_str: str, networks: tuple[ipaddress._BaseNetwork, ...]) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in networks)


def _normalize_ip_candidate(raw: str) -> str | None:
    candidate = raw.strip()
    if not candidate:
        return None
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def resolve_client_ip(request: Request, settings: RateLimitSettings) -> str:
    peer_host = request.client.host if request.client and request.client.host else "unknown"
    if not settings.trust_proxy_headers or not settings.trusted_proxy_networks:
        return peer_host

    if not _is_ip_in_networks(peer_host, settings.trusted_proxy_networks):
        return peer_host

    xff = request.headers.get("x-forwarded-for", "")
    if xff.strip():
        hops = [part.strip() for part in xff.split(",") if part.strip()]
        for hop in reversed(hops):
            norm = _normalize_ip_candidate(hop)
            if not norm:
                return peer_host
            if not _is_ip_in_networks(norm, settings.trusted_proxy_networks):
                return norm
        return _normalize_ip_candidate(hops[0]) or peer_host

    x_real = _normalize_ip_candidate(request.headers.get("x-real-ip", ""))
    if x_real:
        return x_real
    return peer_host


_REVOCATION_REDIS_LOCK = threading.Lock()
_REVOCATION_REDIS_URL: str | None = None
_REVOCATION_REDIS_CLIENT: object | None = None


def _is_token_revoked_in_redis(settings: RateLimitSettings, token_hash: str | None) -> bool:
    """Check positive Redis blacklist cache safely so revoked tokens fall back to IP throttling."""
    if not token_hash or settings.backend != "redis" or not settings.redis_url:
        return False
    global _REVOCATION_REDIS_URL, _REVOCATION_REDIS_CLIENT
    stale_client: object | None = None
    try:
        with _REVOCATION_REDIS_LOCK:
            if _REVOCATION_REDIS_CLIENT is None or _REVOCATION_REDIS_URL != settings.redis_url:
                import redis  # type: ignore import-not-found

                new_client = redis.Redis.from_url(
                    settings.redis_url,
                    decode_responses=True,
                    socket_connect_timeout=0.5,
                    socket_timeout=0.5,
                )
                stale_client = _REVOCATION_REDIS_CLIENT
                _REVOCATION_REDIS_CLIENT = new_client
                _REVOCATION_REDIS_URL = settings.redis_url
            client = _REVOCATION_REDIS_CLIENT
        if stale_client is not None and stale_client is not client:
            close_redis_client_safely(stale_client)
        return bool(client.exists(f"datapilot:auth:revoked:{token_hash}"))
    except Exception as exc:
        _rl_logger.warning(
            "rate_limiter_revocation_cache_check_failed error=%s",
            _sanitize_backend_error(exc),
        )
        return False


def resolve_rate_limit_identity(
    request: Request,
    settings: RateLimitSettings,
    *,
    bucket: str | None = None,
) -> str:
    if bucket == "login":
        return f"ip:{resolve_client_ip(request, settings)}"
    auth_header = request.headers.get("authorization", "").strip()
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        if token:
            try:
                principal = verify_jwt_token(token)
                if _is_token_revoked_in_redis(settings, principal.token_hash):
                    return f"ip:{resolve_client_ip(request, settings)}"
                from app.services.auth_service import verify_principal_session_state

                verify_principal_session_state(principal)
                return f"user:{principal.reviewer_id}"
            except (AuthenticationError, RevocationStoreUnavailableError, StarletteHTTPException):
                pass
    return f"ip:{resolve_client_ip(request, settings)}"


def classify_rate_limit_bucket(method: str, path: str) -> str | None:
    m = method.upper()
    # Lightweight liveness & static frontend shell stay exempt so UI assets & liveness checks remain unobstructed
    if m == "GET" and (path in {"/", "/health", "/dashboard"} or path.startswith("/dashboard/")):
        return None

    if m == "GET" and path == "/health/db":
        return "db_health"

    if m == "POST" and path == "/auth/login":
        return "login"

    if (m == "POST" and path == "/auth/logout") or (m == "GET" and path == "/auth/me"):
        return "auth_sensitive"

    if m == "POST" and path in {
        "/profile/upload",
        "/dataops/jobs/submit",
        "/dataops/ingestion/upload",
        "/dataops/ingestion/connector",
        "/dataops/automation/daily/trigger",
    }:
        return "upload"

    if m == "POST" and (
        path in {"/dataops/run", "/quality/sales", "/dataops/recovery"}
        or path.startswith("/dataops/remediation-executions/")
        or path.startswith("/dataops/ingestion/batches/")
        or path.startswith("/dataops/insights/batches/")
        or path.startswith("/dataops/cleaning/batches/")
    ):
        return "pipeline"

    if m in {"POST", "PUT", "PATCH", "DELETE"} and (
        path.startswith("/auth/maintenance")
        or path.startswith("/auth/users")
        or path == "/auth/me/password"
        or path.startswith("/dataops/approvals")
        or path.startswith("/dataops/remediation-approvals")
        or path.startswith("/dataops/remediation-previews")
        or path.startswith("/dataops/remediation-validations")
        or path.startswith("/dataops/remediation-artifacts")
        or path.startswith("/dataops/alert-rules")
        or path.startswith("/dataops/notifications")
        or path.startswith("/dataops/schedules")
        or path.startswith("/dataops/storage")
        or path.startswith("/dataops/jobs")
        or path.startswith("/dataops/cleaning")
        or path == "/dataops/bi/charts"
        or (m in {"PATCH", "DELETE"} and path.startswith("/dataops/bi/charts/"))
    ):
        return "auth_sensitive"

    return "default"


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Configurable request throttling middleware returning 429 + Retry-After when exceeded."""

    def __init__(self, app, backend: RateLimitBackend | None = None) -> None:
        super().__init__(app)
        self._explicit_backend = backend
        self._default_backend = backend or InMemorySlidingWindowBackend()
        self._login_outage_fallback = InMemorySlidingWindowBackend()
        self._redis_backend: RedisSlidingWindowBackend | None = None
        self._redis_url_cached: str | None = None
        self._backend_lock = threading.Lock()

    def _get_backend(self, settings: RateLimitSettings) -> RateLimitBackend:
        if self._explicit_backend is not None:
            return self._explicit_backend
        if settings.backend == "redis" and settings.redis_url:
            stale_backend: RedisSlidingWindowBackend | None = None
            with self._backend_lock:
                if self._redis_backend is None or self._redis_url_cached != settings.redis_url:
                    stale_backend = self._redis_backend
                    self._redis_backend = RedisSlidingWindowBackend(settings.redis_url)
                    self._redis_url_cached = settings.redis_url
                backend = self._redis_backend
            if stale_backend is not None and stale_backend is not backend:
                stale_backend.close()
            return backend
        return self._default_backend

    async def dispatch(self, request: Request, call_next) -> Response:
        settings = load_rate_limit_settings(strict=False)
        if not settings.enabled:
            return await call_next(request)

        bucket = classify_rate_limit_bucket(request.method, request.url.path)
        if bucket is None:
            return await call_next(request)

        limit = settings.limit_for_bucket(bucket)
        identity = resolve_rate_limit_identity(request, settings, bucket=bucket)
        key = f"{bucket}:{identity}"

        try:
            decision = self._get_backend(settings).consume(
                key=key,
                limit=limit,
                window_seconds=settings.window_seconds,
            )
        except Exception as exc:
            sanitized_err = _sanitize_backend_error(exc)
            method_path = (request.method.upper(), request.url.path)
            if settings.backend == "redis" and method_path in _AUTH_POSTGRES_FALLBACK_ROUTES:
                if method_path == ("POST", "/auth/login"):
                    if settings.edge_enforced:
                        _rl_logger.warning(
                            "rate_limiter_redis_unavailable_login_edge_ip_throttle path=%s error=%s",
                            method_path[1],
                            sanitized_err,
                        )
                        response = await call_next(request)
                        response.headers["X-Auth-Fallback"] = "postgres-authoritative"
                        response.headers["X-Auth-IP-Throttle"] = "edge-enforced"
                        return response

                    if settings.login_outage_fallback_enabled:
                        fb_decision = self._login_outage_fallback.consume(
                            key=f"login_fallback:{resolve_client_ip(request, settings)}",
                            limit=settings.login_limit,
                            window_seconds=settings.window_seconds,
                        )
                        fb_headers = {
                            "X-Auth-Fallback": "postgres-authoritative",
                            "X-Auth-IP-Throttle": "process-fallback",
                            "X-RateLimit-Limit": str(fb_decision.limit),
                            "X-RateLimit-Remaining": str(fb_decision.remaining),
                            "X-RateLimit-Reset": str(fb_decision.reset_after_seconds),
                            "X-RateLimit-Policy": f"login-fallback;w={settings.window_seconds}",
                        }
                        if not fb_decision.allowed:
                            fb_headers["Retry-After"] = str(fb_decision.retry_after_seconds)
                            for hdr_name, hdr_val in BASELINE_SECURITY_HEADERS.items():
                                fb_headers[hdr_name] = hdr_val
                            fb_headers["Cache-Control"] = "no-store"
                            _rl_logger.warning(
                                "rate_limiter_login_process_fallback_throttled path=%s",
                                method_path[1],
                            )
                            return JSONResponse(
                                status_code=429,
                                content={
                                    "detail": (
                                        f"Rate limit exceeded. Retry after {fb_decision.retry_after_seconds} seconds."
                                    ),
                                    "bucket": "login",
                                    "limit": fb_decision.limit,
                                    "window_seconds": settings.window_seconds,
                                    "retry_after_seconds": fb_decision.retry_after_seconds,
                                },
                                headers=fb_headers,
                            )
                        _rl_logger.warning(
                            "rate_limiter_redis_unavailable_login_process_fallback path=%s error=%s",
                            method_path[1],
                            sanitized_err,
                        )
                        response = await call_next(request)
                        for header_name, header_val in fb_headers.items():
                            response.headers[header_name] = header_val
                        return response

                _rl_logger.warning(
                    "rate_limiter_redis_unavailable_auth_pg_fallback method=%s path=%s error=%s",
                    method_path[0],
                    method_path[1],
                    sanitized_err,
                )
                response = await call_next(request)
                response.headers["X-Auth-Fallback"] = "postgres-authoritative"
                return response

            _rl_logger.error(
                "rate_limiter_backend_unavailable backend=%s path=%s error=%s",
                settings.backend,
                request.url.path,
                sanitized_err,
            )
            return JSONResponse(
                status_code=503,
                content={
                    "detail": "Rate limiter backend unavailable; failing closed.",
                    "backend": settings.backend,
                },
                headers={
                    **BASELINE_SECURITY_HEADERS,
                    "Cache-Control": "no-store",
                },
            )

        rl_headers = {
            "X-RateLimit-Limit": str(decision.limit),
            "X-RateLimit-Remaining": str(decision.remaining),
            "X-RateLimit-Reset": str(decision.reset_after_seconds),
            "X-RateLimit-Policy": f"{bucket};w={settings.window_seconds}",
        }

        if not decision.allowed:
            rl_headers["Retry-After"] = str(decision.retry_after_seconds)
            for hdr_name, hdr_val in BASELINE_SECURITY_HEADERS.items():
                rl_headers[hdr_name] = hdr_val
            rl_headers["Cache-Control"] = "no-store"
            return JSONResponse(
                status_code=429,
                content={
                    "detail": f"Rate limit exceeded. Retry after {decision.retry_after_seconds} seconds.",
                    "bucket": bucket,
                    "limit": decision.limit,
                    "window_seconds": settings.window_seconds,
                    "retry_after_seconds": decision.retry_after_seconds,
                },
                headers=rl_headers,
            )

        response = await call_next(request)
        for header_name, header_val in rl_headers.items():
            response.headers[header_name] = header_val
        return response
