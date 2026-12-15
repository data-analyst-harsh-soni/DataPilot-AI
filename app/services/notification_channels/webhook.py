from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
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


DEFAULT_WEBHOOK_TIMEOUT_SECONDS = 5.0


def get_webhook_config() -> dict[str, str | None]:
    url = os.getenv("ALERT_WEBHOOK_URL", "").strip() or None
    secret = os.getenv("WEBHOOK_SIGNING_SECRET", "").strip() or None
    return {"url": url, "secret": secret}


def get_webhook_channel_status() -> dict[str, Any]:
    cfg = get_webhook_config()
    configured = bool(cfg["url"] and cfg["secret"])
    return {
        "channel": "webhook",
        "configured": configured,
        "available": configured,
        "recipient_preview": mask_recipient_reference("webhook", cfg["url"]) if configured else None,
        "signing_algorithm": "hmac-sha256",
    }


def compute_webhook_signature(*, secret: str, timestamp: str, event_id: str, body_bytes: bytes) -> str:
    signed_payload = f"{timestamp}.{event_id}.".encode("utf-8") + body_bytes
    digest = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def deliver_webhook(
    *,
    notification_payload: dict[str, Any],
    delivery_id: str,
    idempotency_key: str,
    target_url_override: str | None = None,
    signing_secret_override: str | None = None,
    http_client: httpx.Client | None = None,
    resolver=None,
) -> DeliveryAttemptResult:
    cfg = get_webhook_config()
    raw_url = (target_url_override or cfg["url"] or "").strip()
    secret = (signing_secret_override or cfg["secret"] or "").strip()

    if not raw_url or not secret:
        return DeliveryAttemptResult(
            status="skipped_unconfigured",
            retryable=False,
            error_category="channel_unconfigured",
            safe_error_summary="Webhook channel is not configured (ALERT_WEBHOOK_URL / WEBHOOK_SIGNING_SECRET missing).",
            configured=False,
        )

    try:
        validated_url = validate_outbound_webhook_url(raw_url, resolver=resolver)
    except SSRFSecurityError as exc:
        return DeliveryAttemptResult(
            status="failed",
            retryable=False,
            error_category="ssrf_blocked",
            safe_error_summary=sanitize_error_summary(exc) or "Webhook URL rejected by SSRF guard.",
            configured=True,
        )

    timestamp = datetime.now(timezone.utc).isoformat()
    event_id = str(notification_payload.get("notification_id") or delivery_id)
    body_obj = {
        "event_id": event_id,
        "delivery_id": delivery_id,
        "idempotency_key": idempotency_key,
        "timestamp": timestamp,
        "notification": notification_payload,
    }
    body_bytes = json.dumps(body_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    signature = compute_webhook_signature(
        secret=secret,
        timestamp=timestamp,
        event_id=event_id,
        body_bytes=body_bytes,
    )

    headers = {
        "Content-Type": "application/json",
        "X-DataPilot-Event-Id": event_id,
        "X-DataPilot-Delivery-Id": delivery_id,
        "X-DataPilot-Idempotency-Key": idempotency_key,
        "X-DataPilot-Timestamp": timestamp,
        "X-DataPilot-Signature": signature,
    }

    owns_client = http_client is None
    client = http_client or httpx.Client(
        timeout=DEFAULT_WEBHOOK_TIMEOUT_SECONDS,
        follow_redirects=False,
    )
    try:
        resp = client.post(validated_url, content=body_bytes, headers=headers)
        if 200 <= resp.status_code < 300:
            return DeliveryAttemptResult(status="delivered", retryable=False, configured=True)
        if 300 <= resp.status_code < 400:
            return DeliveryAttemptResult(
                status="failed",
                retryable=False,
                error_category="redirect_blocked",
                safe_error_summary=f"Webhook redirect rejected (HTTP {resp.status_code}).",
                configured=True,
            )
        if resp.status_code in {408, 429} or resp.status_code >= 500:
            return DeliveryAttemptResult(
                status="retry_wait",
                retryable=True,
                error_category="transient_http_error",
                safe_error_summary=f"Webhook endpoint returned transient HTTP {resp.status_code}.",
                configured=True,
            )
        return DeliveryAttemptResult(
            status="failed",
            retryable=False,
            error_category="permanent_http_error",
            safe_error_summary=f"Webhook endpoint rejected payload (HTTP {resp.status_code}).",
            configured=True,
        )
    except (httpx.TimeoutException, httpx.TransportError) as exc:
        safe = sanitize_error_summary(exc) or "Webhook transport timeout/network error"
        return DeliveryAttemptResult(
            status="retry_wait",
            retryable=True,
            error_category="transient_network_error",
            safe_error_summary=safe,
            configured=True,
        )
    except Exception as exc:
        safe = sanitize_error_summary(exc) or "Unexpected webhook delivery error"
        return DeliveryAttemptResult(
            status="failed",
            retryable=False,
            error_category="webhook_delivery_error",
            safe_error_summary=safe,
            configured=True,
        )
    finally:
        if owns_client:
            client.close()
