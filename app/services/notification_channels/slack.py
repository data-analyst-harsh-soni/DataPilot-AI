from __future__ import annotations

import os
from typing import Any

import httpx

from app.services.failure_analyzer import sanitize_error_summary
from app.services.notification_channels.base import (
    DeliveryAttemptResult,
    SSRFSecurityError,
    mask_recipient_reference,
    validate_outbound_webhook_url,
)


DEFAULT_SLACK_TIMEOUT_SECONDS = 5.0


def get_slack_webhook_url() -> str | None:
    return os.getenv("SLACK_WEBHOOK_URL", "").strip() or None


def get_slack_channel_status() -> dict[str, Any]:
    url = get_slack_webhook_url()
    return {
        "channel": "slack",
        "configured": bool(url),
        "available": bool(url),
        "recipient_preview": mask_recipient_reference("slack", url) if url else None,
    }


def format_slack_message(notification_payload: dict[str, Any]) -> dict[str, Any]:
    sev = str(notification_payload.get("severity") or "info").upper()
    title = str(notification_payload.get("title") or "DataPilot AI Alert")
    message = sanitize_error_summary(notification_payload.get("message") or "") or ""
    event_type = str(notification_payload.get("event_type") or "unknown")
    source_id = str(notification_payload.get("source_id") or "")
    return {
        "text": f"[{sev}] {title} ({event_type} / {source_id}): {message}".strip(),
    }


def deliver_slack(
    *,
    notification_payload: dict[str, Any],
    webhook_url_override: str | None = None,
    http_client: httpx.Client | None = None,
    resolver=None,
) -> DeliveryAttemptResult:
    raw_url = (webhook_url_override or get_slack_webhook_url() or "").strip()
    if not raw_url:
        return DeliveryAttemptResult(
            status="skipped_unconfigured",
            retryable=False,
            error_category="channel_unconfigured",
            safe_error_summary="Slack webhook is not configured (SLACK_WEBHOOK_URL missing).",
            configured=False,
        )

    try:
        validated_url = validate_outbound_webhook_url(raw_url, resolver=resolver)
    except SSRFSecurityError as exc:
        return DeliveryAttemptResult(
            status="failed",
            retryable=False,
            error_category="ssrf_blocked",
            safe_error_summary=sanitize_error_summary(exc) or "Slack webhook rejected by SSRF guard.",
            configured=True,
        )

    payload = format_slack_message(notification_payload)
    owns_client = http_client is None
    client = http_client or httpx.Client(
        timeout=DEFAULT_SLACK_TIMEOUT_SECONDS,
        follow_redirects=False,
    )
    try:
        resp = client.post(validated_url, json=payload)
        if 200 <= resp.status_code < 300:
            return DeliveryAttemptResult(status="delivered", retryable=False, configured=True)
        if 300 <= resp.status_code < 400:
            return DeliveryAttemptResult(
                status="failed",
                retryable=False,
                error_category="redirect_blocked",
                safe_error_summary=f"Slack redirect rejected (HTTP {resp.status_code}).",
                configured=True,
            )
        if resp.status_code in {408, 429} or resp.status_code >= 500:
            return DeliveryAttemptResult(
                status="retry_wait",
                retryable=True,
                error_category="transient_http_error",
                safe_error_summary=f"Slack endpoint returned transient HTTP {resp.status_code}.",
                configured=True,
            )
        return DeliveryAttemptResult(
            status="failed",
            retryable=False,
            error_category="permanent_http_error",
            safe_error_summary=f"Slack rejected payload (HTTP {resp.status_code}).",
            configured=True,
        )
    except (httpx.TimeoutException, httpx.TransportError) as exc:
        return DeliveryAttemptResult(
            status="retry_wait",
            retryable=True,
            error_category="transient_network_error",
            safe_error_summary=sanitize_error_summary(exc) or "Slack network timeout.",
            configured=True,
        )
    finally:
        if owns_client:
            client.close()
