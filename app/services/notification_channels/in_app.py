from __future__ import annotations

from typing import Any

from app.services.notification_channels.base import DeliveryAttemptResult


def get_in_app_channel_status() -> dict[str, Any]:
    return {
        "channel": "in_app",
        "configured": True,
        "available": True,
        "mode": "database_feed",
    }


def deliver_in_app(*, notification_id: str, **_kwargs: Any) -> DeliveryAttemptResult:
    """In-app feed record already exists durably in notifications table."""
    return DeliveryAttemptResult(
        status="delivered",
        retryable=False,
        configured=True,
    )
