from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from app.models import NotificationAuditLog, NotificationDelivery
from app.services.job_retry import compute_backoff_seconds


def _to_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def recover_stale_deliveries(
    db,
    *,
    now_utc: datetime | None = None,
    base_delay_seconds: float = 5.0,
    max_delay_seconds: float = 300.0,
    actor_id: str = "delivery_recovery",
) -> dict[str, Any]:
    """Recover deliveries stuck in 'processing' past lease expiry safely & idempotently."""
    current_time = now_utc or datetime.now(timezone.utc)

    in_flight = (
        db.query(NotificationDelivery)
        .filter(NotificationDelivery.delivery_status == "processing")
        .all()
    )

    requeued_ids: list[str] = []
    failed_ids: list[str] = []
    active_untouched = 0

    for d in in_flight:
        lease_exp = _to_utc(d.lease_expires_at)
        if lease_exp is not None and lease_exp > current_time:
            active_untouched += 1
            continue

        prev_worker = d.worker_id
        updated = (
            db.query(NotificationDelivery)
            .filter(
                NotificationDelivery.delivery_id == d.delivery_id,
                NotificationDelivery.delivery_status == "processing",
            )
            .update(
                {
                    NotificationDelivery.worker_id: None,
                    NotificationDelivery.lease_expires_at: None,
                    NotificationDelivery.updated_at: current_time,
                },
                synchronize_session=False,
            )
        )
        if updated != 1:
            continue

        db.refresh(d)
        if d.attempt_count < d.max_attempts:
            delay = compute_backoff_seconds(
                max(1, d.attempt_count),
                base_delay_seconds=base_delay_seconds,
                max_delay_seconds=max_delay_seconds,
            )
            new_status = "retry_wait"
            d.delivery_status = new_status
            d.next_retry_at = current_time + timedelta(seconds=delay)
            d.last_error_category = "delivery_lease_expired"
            d.safe_error_summary = "Dispatcher lease expired during delivery; scheduled for retry."
            requeued_ids.append(d.delivery_id)
        else:
            new_status = "failed"
            d.delivery_status = new_status
            d.next_retry_at = None
            d.last_error_category = "delivery_lease_expired"
            d.safe_error_summary = "Dispatcher lease expired after reaching maximum delivery attempts."
            failed_ids.append(d.delivery_id)

        db.add(
            NotificationAuditLog(
                audit_id=f"naud-{uuid4().hex[:16]}",
                notification_id=d.notification_id,
                delivery_id=d.delivery_id,
                action="delivery_recovered",
                actor_id=actor_id,
                actor_role="system",
                previous_status="processing",
                new_status=new_status,
                safe_details=f"Recovered from crashed/stalled dispatcher '{prev_worker}': {d.safe_error_summary}",
                created_at=current_time,
            )
        )

    db.commit()
    return {
        "recovered_count": len(requeued_ids) + len(failed_ids),
        "requeued_delivery_ids": requeued_ids,
        "failed_delivery_ids": failed_ids,
        "active_untouched_count": active_untouched,
    }
