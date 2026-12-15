from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
import threading
from typing import Any
from uuid import uuid4

from sqlalchemy import and_, or_

from app.models import (
    Notification,
    NotificationAuditLog,
    NotificationDelivery,
)
from app.services import notification_service
from app.services.job_retry import compute_backoff_seconds
from app.services.notification_channels import (
    DeliveryAttemptResult,
    deliver_email,
    deliver_in_app,
    deliver_slack,
    deliver_webhook,
)
from app.services.notification_recovery import recover_stale_deliveries


DEFAULT_DISPATCHER_POLL_SECONDS = max(
    0.5, float(os.getenv("NOTIFICATION_DISPATCHER_POLL_SECONDS", "5"))
)
DEFAULT_DELIVERY_LEASE_SECONDS = max(
    10, int(os.getenv("NOTIFICATION_DELIVERY_LEASE_SECONDS", "60"))
)


def is_dispatcher_enabled() -> bool:
    return os.getenv("ENABLE_NOTIFICATION_DISPATCHER", "false").strip().lower() == "true"


def claim_next_delivery(
    db,
    *,
    dispatcher_id: str,
    lease_seconds: int = DEFAULT_DELIVERY_LEASE_SECONDS,
    now_utc: datetime | None = None,
) -> str | None:
    """Atomically claim one pending or due retry_wait delivery outbox row."""
    current_time = now_utc or datetime.now(timezone.utc)
    lease_exp = current_time + timedelta(seconds=lease_seconds)

    due_filter = or_(
        NotificationDelivery.delivery_status == "pending",
        and_(
            NotificationDelivery.delivery_status == "retry_wait",
            or_(
                NotificationDelivery.next_retry_at.is_(None),
                NotificationDelivery.next_retry_at <= current_time,
            ),
        ),
    )

    dialect_name = db.get_bind().dialect.name if db.get_bind() is not None else ""

    if dialect_name == "postgresql":
        row = (
            db.query(NotificationDelivery)
            .filter(due_filter)
            .order_by(NotificationDelivery.created_at.asc(), NotificationDelivery.id.asc())
            .with_for_update(skip_locked=True)
            .first()
        )
        if row is None:
            return None

        prev_status = row.delivery_status
        row.delivery_status = "processing"
        row.worker_id = dispatcher_id
        row.lease_expires_at = lease_exp
        row.next_retry_at = None
        row.attempt_count = (row.attempt_count or 0) + 1
        row.updated_at = current_time

        db.add(
            NotificationAuditLog(
                audit_id=f"naud-{uuid4().hex[:16]}",
                notification_id=row.notification_id,
                delivery_id=row.delivery_id,
                action="delivery_attempted",
                actor_id=dispatcher_id,
                actor_role="dispatcher",
                previous_status=prev_status,
                new_status="processing",
                safe_details=f"Claimed delivery on channel '{row.channel}' (attempt {row.attempt_count}).",
                created_at=current_time,
            )
        )
        db.commit()
        return row.delivery_id

    # Conditional optimistic fallback for SQLite unit tests
    candidates = (
        db.query(
            NotificationDelivery.delivery_id,
            NotificationDelivery.delivery_status,
            NotificationDelivery.notification_id,
            NotificationDelivery.channel,
            NotificationDelivery.attempt_count,
        )
        .filter(due_filter)
        .order_by(NotificationDelivery.created_at.asc(), NotificationDelivery.id.asc())
        .limit(5)
        .all()
    )
    for cand in candidates:
        updated = (
            db.query(NotificationDelivery)
            .filter(
                NotificationDelivery.delivery_id == cand.delivery_id,
                NotificationDelivery.delivery_status == cand.delivery_status,
            )
            .update(
                {
                    NotificationDelivery.delivery_status: "processing",
                    NotificationDelivery.worker_id: dispatcher_id,
                    NotificationDelivery.lease_expires_at: lease_exp,
                    NotificationDelivery.next_retry_at: None,
                    NotificationDelivery.attempt_count: (cand.attempt_count or 0) + 1,
                    NotificationDelivery.updated_at: current_time,
                },
                synchronize_session=False,
            )
        )
        if updated == 1:
            db.add(
                NotificationAuditLog(
                    audit_id=f"naud-{uuid4().hex[:16]}",
                    notification_id=cand.notification_id,
                    delivery_id=cand.delivery_id,
                    action="delivery_attempted",
                    actor_id=dispatcher_id,
                    actor_role="dispatcher",
                    previous_status=cand.delivery_status,
                    new_status="processing",
                    safe_details=f"Claimed delivery on channel '{cand.channel}' (attempt {(cand.attempt_count or 0) + 1}).",
                    created_at=current_time,
                )
            )
            db.commit()
            return cand.delivery_id
    return None


def execute_claimed_delivery(
    delivery_id: str,
    *,
    dispatcher_id: str,
    http_client=None,
    smtp_factory=None,
    resolver=None,
    base_retry_delay_seconds: float = 5.0,
    max_retry_delay_seconds: float = 300.0,
) -> dict[str, Any]:
    """Send a claimed delivery through its channel adapter and record outcome/retry."""
    db = notification_service.SessionLocal()
    try:
        deliv = (
            db.query(NotificationDelivery)
            .filter(NotificationDelivery.delivery_id == delivery_id)
            .first()
        )
        if not deliv or deliv.delivery_status != "processing" or deliv.worker_id != dispatcher_id:
            return {"delivery_id": delivery_id, "outcome": "skipped_not_owner"}

        notif = (
            db.query(Notification)
            .filter(Notification.notification_id == deliv.notification_id)
            .first()
        )
        if not notif:
            return {"delivery_id": delivery_id, "outcome": "notification_missing"}

        channel = deliv.channel
        attempt_no = deliv.attempt_count
        max_att = deliv.max_attempts
        idem_key = deliv.idempotency_key
        notif_payload = notification_service.serialize_notification(notif)
    finally:
        db.close()

    # Dispatch outside DB lock/transaction
    if channel == "in_app":
        result = deliver_in_app(notification_id=notif_payload["notification_id"])
    elif channel == "webhook":
        result = deliver_webhook(
            notification_payload=notif_payload,
            delivery_id=delivery_id,
            idempotency_key=idem_key,
            http_client=http_client,
            resolver=resolver,
        )
    elif channel == "slack":
        result = deliver_slack(
            notification_payload=notif_payload,
            http_client=http_client,
            resolver=resolver,
        )
    elif channel == "email":
        result = deliver_email(
            notification_payload=notif_payload,
            smtp_factory=smtp_factory,
        )
    else:
        result = DeliveryAttemptResult(
            status="failed",
            retryable=False,
            error_category="unsupported_channel",
            safe_error_summary=f"Unsupported channel '{channel}'.",
        )

    now_utc = datetime.now(timezone.utc)
    db2 = notification_service.SessionLocal()
    try:
        deliv = (
            db2.query(NotificationDelivery)
            .filter(NotificationDelivery.delivery_id == delivery_id)
            .first()
        )
        if not deliv or deliv.delivery_status != "processing" or deliv.worker_id != dispatcher_id:
            return {"delivery_id": delivery_id, "outcome": "lease_lost"}

        deliv.worker_id = None
        deliv.lease_expires_at = None
        deliv.updated_at = now_utc

        if result.status == "delivered":
            deliv.delivery_status = "delivered"
            deliv.sent_at = now_utc
            deliv.next_retry_at = None
            deliv.last_error_category = None
            deliv.safe_error_summary = None
            audit_action = "delivery_succeeded"
            audit_detail = f"Delivered via {channel}."
        elif result.status == "skipped_unconfigured":
            deliv.delivery_status = "skipped_unconfigured"
            deliv.next_retry_at = None
            deliv.last_error_category = result.error_category
            deliv.safe_error_summary = result.safe_error_summary
            audit_action = "delivery_failed"
            audit_detail = result.safe_error_summary or f"Channel '{channel}' unconfigured."
        elif result.retryable and attempt_no < max_att:
            delay = compute_backoff_seconds(
                attempt_no,
                base_delay_seconds=base_retry_delay_seconds,
                max_delay_seconds=max_retry_delay_seconds,
            )
            deliv.delivery_status = "retry_wait"
            deliv.next_retry_at = now_utc + timedelta(seconds=delay)
            deliv.last_error_category = result.error_category
            deliv.safe_error_summary = result.safe_error_summary
            audit_action = "delivery_failed"
            audit_detail = f"Retry scheduled in {delay}s: {result.safe_error_summary}"
        else:
            deliv.delivery_status = "failed"
            deliv.next_retry_at = None
            deliv.last_error_category = result.error_category
            deliv.safe_error_summary = result.safe_error_summary
            audit_action = "delivery_failed"
            audit_detail = result.safe_error_summary or "Delivery failed permanently."

        db2.add(
            NotificationAuditLog(
                audit_id=f"naud-{uuid4().hex[:16]}",
                notification_id=deliv.notification_id,
                delivery_id=deliv.delivery_id,
                action=audit_action,
                actor_id=dispatcher_id,
                actor_role="dispatcher",
                previous_status="processing",
                new_status=deliv.delivery_status,
                safe_details=audit_detail,
                created_at=now_utc,
            )
        )
        db2.commit()
        return {
            "delivery_id": delivery_id,
            "channel": channel,
            "outcome": deliv.delivery_status,
            "attempt_count": attempt_no,
        }
    finally:
        db2.close()


def run_dispatcher_once(
    *,
    dispatcher_id: str | None = None,
    lease_seconds: int = DEFAULT_DELIVERY_LEASE_SECONDS,
    http_client=None,
    smtp_factory=None,
    resolver=None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    d_id = dispatcher_id or f"disp-{os.getpid()}-{uuid4().hex[:6]}"
    db = notification_service.SessionLocal()
    try:
        recover_stale_deliveries(db, now_utc=now_utc)
        claimed_id = claim_next_delivery(
            db,
            dispatcher_id=d_id,
            lease_seconds=lease_seconds,
            now_utc=now_utc,
        )
        if claimed_id is None:
            return {"dispatcher_id": d_id, "claimed": False}
    finally:
        db.close()

    res = execute_claimed_delivery(
        claimed_id,
        dispatcher_id=d_id,
        http_client=http_client,
        smtp_factory=smtp_factory,
        resolver=resolver,
    )
    return {"dispatcher_id": d_id, "claimed": True, **res}


def retry_failed_delivery(*, delivery_id: str, actor_id: str, actor_role: str | None) -> dict[str, Any]:
    db = notification_service.SessionLocal()
    try:
        deliv = (
            db.query(NotificationDelivery)
            .filter(NotificationDelivery.delivery_id == delivery_id)
            .first()
        )
        if not deliv:
            raise notification_service.NotificationNotFoundError(
                f"Notification delivery not found: {delivery_id}"
            )
        if deliv.delivery_status != "failed":
            raise notification_service.NotificationConflictError(
                f"Only 'failed' deliveries can be manually retried (current: '{deliv.delivery_status}')."
            )
        now_utc = datetime.now(timezone.utc)
        deliv.delivery_status = "pending"
        deliv.next_retry_at = None
        deliv.max_attempts = max(deliv.max_attempts, deliv.attempt_count + 1)
        deliv.updated_at = now_utc
        db.add(
            NotificationAuditLog(
                audit_id=f"naud-{uuid4().hex[:16]}",
                notification_id=deliv.notification_id,
                delivery_id=deliv.delivery_id,
                action="delivery_retry_requested",
                actor_id=actor_id,
                actor_role=actor_role,
                previous_status="failed",
                new_status="pending",
                safe_details=f"Manual delivery retry queued by {actor_id}.",
                created_at=now_utc,
            )
        )
        db.commit()
        db.refresh(deliv)
        return notification_service.serialize_delivery(deliv)
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


class NotificationDispatcherRunner:
    """Controlled daemon delivery dispatcher disabled by default."""

    def __init__(
        self,
        *,
        dispatcher_id: str | None = None,
        poll_interval_seconds: float = DEFAULT_DISPATCHER_POLL_SECONDS,
        lease_seconds: int = DEFAULT_DELIVERY_LEASE_SECONDS,
    ) -> None:
        self.dispatcher_id = dispatcher_id or f"disp-{os.getpid()}-{uuid4().hex[:6]}"
        self.poll_interval_seconds = max(0.5, float(poll_interval_seconds))
        self.lease_seconds = max(10, int(lease_seconds))
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> bool:
        if self.is_running():
            return False
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._loop,
            name=f"DataPilot-{self.dispatcher_id}",
            daemon=True,
        )
        self._thread.start()
        return True

    def stop(self, timeout_seconds: float = 5.0) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout_seconds)
            self._thread = None

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                res = run_dispatcher_once(
                    dispatcher_id=self.dispatcher_id,
                    lease_seconds=self.lease_seconds,
                )
                if res.get("claimed"):
                    continue
            except Exception:
                pass
            self._stop_event.wait(self.poll_interval_seconds)


_GLOBAL_DISPATCHER_RUNNER = NotificationDispatcherRunner()


def get_dispatcher_runner() -> NotificationDispatcherRunner:
    return _GLOBAL_DISPATCHER_RUNNER
