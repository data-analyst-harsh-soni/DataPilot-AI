from __future__ import annotations

from email.message import EmailMessage
import html
import os
import smtplib
from typing import Any

from app.services.failure_analyzer import sanitize_error_summary
from app.services.notification_channels.base import (
    DeliveryAttemptResult,
    mask_recipient_reference,
)


def get_email_config() -> dict[str, Any]:
    host = os.getenv("SMTP_HOST", "").strip() or None
    try:
        port = int(os.getenv("SMTP_PORT", "587"))
    except ValueError:
        port = 587
    user = os.getenv("SMTP_USER", "").strip() or None
    password = os.getenv("SMTP_PASSWORD", "").strip() or None
    use_tls = os.getenv("SMTP_USE_TLS", "true").strip().lower() == "true"
    sender = os.getenv("ALERT_EMAIL_FROM", "").strip() or None
    recipients = [
        r.strip()
        for r in os.getenv("ALERT_EMAIL_TO", "").split(",")
        if r.strip()
    ]
    return {
        "host": host,
        "port": port,
        "user": user,
        "password": password,
        "use_tls": use_tls,
        "sender": sender,
        "recipients": recipients,
    }


def get_email_channel_status() -> dict[str, Any]:
    cfg = get_email_config()
    configured = bool(cfg["host"] and cfg["sender"] and cfg["recipients"])
    return {
        "channel": "email",
        "configured": configured,
        "available": configured,
        "use_tls": cfg["use_tls"],
        "recipient_preview": (
            mask_recipient_reference("email", ",".join(cfg["recipients"]))
            if configured
            else None
        ),
    }


def build_email_message(
    *,
    sender: str,
    recipients: list[str],
    notification_payload: dict[str, Any],
) -> EmailMessage:
    sev = str(notification_payload.get("severity") or "info").upper()
    title = str(notification_payload.get("title") or "DataPilot AI Alert")
    message = sanitize_error_summary(notification_payload.get("message") or "") or ""
    event_type = str(notification_payload.get("event_type") or "")
    source_id = str(notification_payload.get("source_id") or "")

    msg = EmailMessage()
    msg["Subject"] = f"[DataPilot AI][{sev}] {title}"
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg.set_content(
        f"Severity: {sev}\n"
        f"Event: {event_type}\n"
        f"Source: {source_id}\n\n"
        f"{message}\n"
    )
    msg.add_alternative(
        (
            "<html><body>"
            f"<h3>[{html.escape(sev)}] {html.escape(title)}</h3>"
            f"<p><strong>Event:</strong> {html.escape(event_type)} &middot; "
            f"<strong>Source:</strong> {html.escape(source_id)}</p>"
            f"<p>{html.escape(message)}</p>"
            "</body></html>"
        ),
        subtype="html",
    )
    return msg


def deliver_email(
    *,
    notification_payload: dict[str, Any],
    recipients_override: list[str] | None = None,
    smtp_factory=None,
) -> DeliveryAttemptResult:
    cfg = get_email_config()
    recipients = recipients_override if recipients_override is not None else cfg["recipients"]
    if not cfg["host"] or not cfg["sender"] or not recipients:
        return DeliveryAttemptResult(
            status="skipped_unconfigured",
            retryable=False,
            error_category="channel_unconfigured",
            safe_error_summary="Email channel is not configured (SMTP_HOST / ALERT_EMAIL_FROM / ALERT_EMAIL_TO missing).",
            configured=False,
        )

    msg = build_email_message(
        sender=cfg["sender"],
        recipients=recipients,
        notification_payload=notification_payload,
    )

    factory = smtp_factory or (lambda h, p: smtplib.SMTP(h, p, timeout=5.0))
    try:
        with factory(cfg["host"], cfg["port"]) as client:
            if cfg["use_tls"]:
                client.starttls()
            if cfg["user"] and cfg["password"]:
                client.login(cfg["user"], cfg["password"])
            client.send_message(msg)
        return DeliveryAttemptResult(status="delivered", retryable=False, configured=True)
    except smtplib.SMTPAuthenticationError:
        return DeliveryAttemptResult(
            status="failed",
            retryable=False,
            error_category="smtp_auth_failed",
            safe_error_summary="SMTP authentication failed (credentials redacted).",
            configured=True,
        )
    except (TimeoutError, OSError, smtplib.SMTPConnectError, smtplib.SMTPServerDisconnected) as exc:
        return DeliveryAttemptResult(
            status="retry_wait",
            retryable=True,
            error_category="transient_smtp_error",
            safe_error_summary=sanitize_error_summary(exc) or "Transient SMTP network/connection error.",
            configured=True,
        )
    except smtplib.SMTPException as exc:
        return DeliveryAttemptResult(
            status="failed",
            retryable=False,
            error_category="smtp_delivery_error",
            safe_error_summary=sanitize_error_summary(exc) or "SMTP delivery failed.",
            configured=True,
        )
