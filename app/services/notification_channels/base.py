from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import os
import socket
from typing import Any, Callable
from urllib.parse import urlparse


BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata",
    }
)


class SSRFSecurityError(Exception):
    """Raised when a webhook destination violates HTTPS/SSRF network restrictions."""


@dataclass(frozen=True)
class DeliveryAttemptResult:
    status: str  # "delivered" | "retry_wait" | "failed" | "skipped_unconfigured"
    retryable: bool = False
    error_category: str | None = None
    safe_error_summary: str | None = None
    configured: bool = True


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or str(ip_obj) == "169.254.169.254"
    )


def validate_outbound_webhook_url(
    raw_url: str,
    *,
    allow_internal_override: bool | None = None,
    resolver: Callable[..., list[Any]] | None = None,
) -> str:
    """Validate an outbound webhook URL strictly against SSRF & non-HTTPS threats."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise SSRFSecurityError("Webhook destination URL is empty.")

    cleaned = raw_url.strip()
    parsed = urlparse(cleaned)
    internal_allowed = (
        allow_internal_override
        if allow_internal_override is not None
        else os.getenv("ALLOW_INTERNAL_WEBHOOK_POLICY", "false").strip().lower() == "true"
    )

    if parsed.scheme.lower() != "https":
        if not (internal_allowed and parsed.scheme.lower() == "http"):
            raise SSRFSecurityError("Webhook URL must use HTTPS.")

    if parsed.username or parsed.password:
        raise SSRFSecurityError("Embedded URL credentials are not permitted in webhook URLs.")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise SSRFSecurityError("Webhook URL is missing a hostname.")

    if not internal_allowed and (
        hostname in BLOCKED_HOSTNAMES or hostname.endswith(".localhost") or hostname.endswith(".local")
    ):
        raise SSRFSecurityError(f"Blocked internal/metadata webhook host: '{hostname}'.")

    # Direct IP literal check
    try:
        ip_literal = ipaddress.ip_address(hostname)
        if not internal_allowed and _is_forbidden_ip(ip_literal):
            raise SSRFSecurityError("Webhook destination resolves to a blocked private/loopback/metadata IP.")
        return cleaned
    except ValueError:
        pass

    # DNS resolution check to prevent internal hostnames or DNS rebinding
    resolve_fn = resolver or socket.getaddrinfo
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    try:
        infos = resolve_fn(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        if internal_allowed:
            return cleaned
        raise SSRFSecurityError(f"Unable to resolve webhook hostname '{hostname}'.") from exc

    for entry in infos:
        sockaddr = entry[4]
        if not sockaddr:
            continue
        addr_str = str(sockaddr[0]).split("%")[0]
        try:
            ip_obj = ipaddress.ip_address(addr_str)
        except ValueError:
            continue
        if not internal_allowed and _is_forbidden_ip(ip_obj):
            raise SSRFSecurityError(
                "Webhook hostname resolved to a blocked private, loopback, link-local, or metadata IP."
            )

    return cleaned


def mask_recipient_reference(channel: str, raw_target: str | None) -> str:
    """Return a non-secret display reference suitable for database storage and API output."""
    if not raw_target or not str(raw_target).strip():
        return f"{channel}:unconfigured"
    target = str(raw_target).strip()
    if channel in {"webhook", "slack"}:
        parsed = urlparse(target)
        host = parsed.hostname or "webhook"
        return f"https://{host}/***" if parsed.scheme else f"{channel}:***"
    if channel == "email":
        parts = [p.strip() for p in target.split(",") if p.strip()]
        masked = []
        for p in parts[:3]:
            if "@" in p:
                local, dom = p.split("@", 1)
                masked.append(f"{local[:2]}***@{dom}")
            else:
                masked.append("***")
        suffix = f" (+{len(parts) - 3})" if len(parts) > 3 else ""
        return ", ".join(masked) + suffix
    return target[:80]


def get_all_channel_statuses() -> dict[str, dict[str, Any]]:
    from app.services.notification_channels.email import get_email_channel_status
    from app.services.notification_channels.in_app import get_in_app_channel_status
    from app.services.notification_channels.slack import get_slack_channel_status
    from app.services.notification_channels.webhook import get_webhook_channel_status

    return {
        "in_app": get_in_app_channel_status(),
        "webhook": get_webhook_channel_status(),
        "slack": get_slack_channel_status(),
        "email": get_email_channel_status(),
    }
