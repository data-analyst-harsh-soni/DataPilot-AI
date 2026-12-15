from __future__ import annotations

from datetime import date, datetime, time, timedelta, timezone
from typing import Any
from uuid import uuid4

from sqlalchemy import func, inspect as sa_inspect, or_
from sqlalchemy.orm import sessionmaker

from app.database import engine
from app.models import (
    Notification,
    NotificationAuditLog,
    NotificationDelivery,
    QualityRun,
)
from app.services.alert_rule_engine import (
    VALID_ALERT_EVENT_TYPES,
    VALID_SEVERITIES,
    evaluate_event_against_rules,
)
from app.services.failure_analyzer import sanitize_error_summary
from app.services.notification_channels.base import mask_recipient_reference
from app.services.notification_channels.email import get_email_config
from app.services.notification_channels.slack import get_slack_webhook_url
from app.services.notification_channels.webhook import get_webhook_config


_DEFAULT_ENGINE = engine
SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)

VALID_NOTIFICATION_STATUSES = {"unread", "read", "acknowledged", "resolved"}
ALLOWED_STATUS_TRANSITIONS: dict[str, set[str]] = {
    "unread": {"read", "acknowledged", "resolved"},
    "read": {"acknowledged", "resolved"},
    "acknowledged": {"resolved"},
    "resolved": set(),
}

_SECRET_METADATA_KEYS = {
    "password",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "webhook_url",
    "signing_secret",
    "smtp_password",
    "database_url",
    "staging_database_url",
}


class NotificationNotFoundError(Exception):
    """Raised when a notification cannot be found."""


class NotificationConflictError(Exception):
    """Raised when an invalid notification state transition is requested."""


class NotificationOwnershipError(Exception):
    """Raised when a user tries to view or mutate another user's private notification."""


def _to_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _iso_utc(dt: datetime | None) -> str | None:
    utc_dt = _to_utc(dt)
    return utc_dt.isoformat() if utc_dt is not None else None


def sanitize_metadata(obj: Any) -> Any:
    """Recursively strip secrets/tokens/raw URLs from metadata before persistence."""
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            key_str = str(k)
            if any(s in key_str.lower() for s in _SECRET_METADATA_KEYS):
                cleaned[key_str] = "[REDACTED]"
            else:
                cleaned[key_str] = sanitize_metadata(v)
        return cleaned
    if isinstance(obj, list):
        return [sanitize_metadata(item) for item in obj[:50]]
    if isinstance(obj, str):
        return sanitize_error_summary(obj, max_length=300) or ""
    if isinstance(obj, (int, float, bool)) or obj is None:
        return obj
    return sanitize_error_summary(str(obj), max_length=300) or ""


def serialize_notification(n: Notification) -> dict[str, Any]:
    return {
        "notification_id": n.notification_id,
        "rule_id": n.rule_id,
        "event_type": n.event_type,
        "title": n.title,
        "message": sanitize_error_summary(n.message, max_length=500) or "",
        "severity": n.severity,
        "source_type": n.source_type,
        "source_id": n.source_id,
        "status": n.status,
        "occurrence_count": n.occurrence_count,
        "owner_id": n.owner_id,
        "created_at": _iso_utc(n.created_at),
        "last_occurred_at": _iso_utc(n.last_occurred_at),
        "read_at": _iso_utc(n.read_at),
        "read_by": n.read_by,
        "acknowledged_at": _iso_utc(n.acknowledged_at),
        "acknowledged_by": n.acknowledged_by,
        "resolved_at": _iso_utc(n.resolved_at),
        "resolved_by": n.resolved_by,
        "metadata_json": sanitize_metadata(n.metadata_json or {}),
    }


def serialize_delivery(d: NotificationDelivery) -> dict[str, Any]:
    return {
        "delivery_id": d.delivery_id,
        "notification_id": d.notification_id,
        "channel": d.channel,
        "recipient_reference": d.recipient_reference,
        "delivery_status": d.delivery_status,
        "idempotency_key": d.idempotency_key,
        "attempt_count": d.attempt_count,
        "max_attempts": d.max_attempts,
        "next_retry_at": _iso_utc(d.next_retry_at),
        "sent_at": _iso_utc(d.sent_at),
        "worker_id": d.worker_id,
        "lease_expires_at": _iso_utc(d.lease_expires_at),
        "last_error_category": d.last_error_category,
        "safe_error_summary": sanitize_error_summary(d.safe_error_summary),
        "created_at": _iso_utc(d.created_at),
        "updated_at": _iso_utc(d.updated_at),
    }


def _resolve_recipient_ref(channel: str, rule_ch_cfg: dict[str, Any]) -> str:
    if channel == "in_app":
        return "in_app:platform_feed"
    if channel == "webhook":
        return mask_recipient_reference("webhook", get_webhook_config().get("url"))
    if channel == "slack":
        return mask_recipient_reference("slack", get_slack_webhook_url())
    if channel == "email":
        recips = rule_ch_cfg.get("email_recipients") or get_email_config().get("recipients") or []
        return mask_recipient_reference("email", ",".join(recips))
    return f"{channel}:configured"


def emit_alert_event_in_session(
    db,
    *,
    event_type: str,
    title: str,
    message: str,
    source_type: str,
    source_id: str,
    metrics: dict[str, Any] | None = None,
    metadata: dict[str, Any] | None = None,
    owner_id: str | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Evaluate rules, create deduped Notification + outbox deliveries + audit log."""
    current_time = now_utc or datetime.now(timezone.utc)
    eval_res = evaluate_event_against_rules(
        db,
        event_type=event_type,
        source_type=source_type,
        source_id=source_id,
        metrics=metrics,
        now_utc=current_time,
    )

    created_notifications: list[str] = []
    created_deliveries: list[str] = []
    safe_title = (sanitize_error_summary(title, max_length=250) or title)[:250]
    safe_msg = sanitize_error_summary(message, max_length=500) or "Operational alert triggered."
    safe_meta = sanitize_metadata(metadata or {})

    for rule in eval_res["triggered_rules"]:
        notif_id = f"ntf-{uuid4().hex[:16]}"
        dedup_key = f"{rule.rule_id}:{source_type}:{source_id}"
        notif = Notification(
            notification_id=notif_id,
            rule_id=rule.rule_id,
            event_type=event_type,
            title=safe_title,
            message=safe_msg,
            severity=rule.severity,
            source_type=source_type,
            source_id=source_id,
            status="unread",
            dedup_key=dedup_key,
            occurrence_count=1,
            owner_id=owner_id,
            created_at=current_time,
            last_occurred_at=current_time,
            metadata_json=safe_meta,
        )
        db.add(notif)
        db.flush()
        created_notifications.append(notif_id)

        db.add(
            NotificationAuditLog(
                audit_id=f"naud-{uuid4().hex[:16]}",
                notification_id=notif_id,
                rule_id=rule.rule_id,
                action="notification_created",
                actor_id="alert_rule_engine",
                actor_role="system",
                new_status="unread",
                safe_details=f"Triggered by rule '{rule.rule_name}' ({rule.severity}).",
                created_at=current_time,
            )
        )

        ch_cfg = rule.channel_configuration or {"channels": ["in_app"]}
        channels = ch_cfg.get("channels") or ["in_app"]
        for ch in channels:
            deliv_id = f"dlv-{uuid4().hex[:16]}"
            is_in_app = ch == "in_app"
            db.add(
                NotificationDelivery(
                    delivery_id=deliv_id,
                    notification_id=notif_id,
                    channel=ch,
                    recipient_reference=_resolve_recipient_ref(ch, ch_cfg),
                    delivery_status="delivered" if is_in_app else "pending",
                    idempotency_key=f"dlv:{notif_id}:{ch}",
                    attempt_count=1 if is_in_app else 0,
                    max_attempts=3,
                    sent_at=current_time if is_in_app else None,
                    created_at=current_time,
                    updated_at=current_time,
                )
            )
            created_deliveries.append(deliv_id)

    db.commit()
    return {
        "created_notification_ids": created_notifications,
        "created_delivery_ids": created_deliveries,
        "aggregated_count": len(eval_res["dedup_aggregated"]) + len(eval_res["cooldown_suppressed"]),
        "decisions": eval_res["decisions"],
    }


def emit_alert_event_safe(
    *,
    event_type: str,
    title: str,
    message: str,
    source_type: str,
    source_id: str,
    metrics: dict[str, Any] | None = None,
    metadata: dict[str, Any] | None = None,
    owner_id: str | None = None,
    preferred_session_factory=None,
) -> dict[str, Any] | None:
    """Non-blocking alert emitter that never breaks primary pipeline/worker execution."""
    factory = SessionLocal
    if factory.kw.get("bind") is _DEFAULT_ENGINE and preferred_session_factory is not None:
        pref_bind = getattr(preferred_session_factory, "kw", {}).get("bind")
        if pref_bind is not None and pref_bind is not _DEFAULT_ENGINE:
            factory = preferred_session_factory

    bind = getattr(factory, "kw", {}).get("bind")
    try:
        if bind is None or not sa_inspect(bind).has_table("notifications"):
            return None
    except Exception:
        return None

    db = factory()
    try:
        return emit_alert_event_in_session(
            db,
            event_type=event_type,
            title=title,
            message=message,
            source_type=source_type,
            source_id=source_id,
            metrics=metrics,
            metadata=metadata,
            owner_id=owner_id,
        )
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        return None
    finally:
        db.close()


def evaluate_post_pipeline_observability_alerts(
    *,
    run_id: str,
    dataset: str,
    status: str,
    duration_ms: float | None = None,
    quality_score: float | None = None,
    owner_id: str | None = None,
    preferred_session_factory=None,
) -> None:
    """Evaluate SLA duration and quality degradation rules cleanly after pipeline completion."""
    if duration_ms is not None and duration_ms >= 0:
        emit_alert_event_safe(
            event_type="pipeline_sla_breach",
            title=f"Pipeline SLA breach: {dataset}",
            message=f"Run {run_id} on '{dataset}' took {duration_ms} ms.",
            source_type="dataops_run",
            source_id=f"{run_id}:sla",
            metrics={"actual_duration_ms": duration_ms},
            metadata={"run_id": run_id, "dataset": dataset, "actual_duration_ms": duration_ms},
            owner_id=owner_id,
            preferred_session_factory=preferred_session_factory,
        )

    if status == "completed" and quality_score is not None:
        factory = SessionLocal
        if factory.kw.get("bind") is _DEFAULT_ENGINE and preferred_session_factory is not None:
            pref_bind = getattr(preferred_session_factory, "kw", {}).get("bind")
            if pref_bind is not None and pref_bind is not _DEFAULT_ENGINE:
                factory = preferred_session_factory

        bind = getattr(factory, "kw", {}).get("bind")
        try:
            if bind is None or not sa_inspect(bind).has_table("quality_runs"):
                return
        except Exception:
            return

        db = factory()
        score_drop: float | None = None
        try:
            prev_scores = (
                db.query(QualityRun.quality_score)
                .filter(QualityRun.dataset == dataset)
                .order_by(QualityRun.created_at.desc(), QualityRun.id.desc())
                .limit(3)
                .all()
            )
            if len(prev_scores) >= 2:
                prev_val = float(prev_scores[1][0])
                score_drop = round(prev_val - float(quality_score), 2)
        except Exception:
            pass
        finally:
            db.close()

        emit_alert_event_safe(
            event_type="quality_degradation",
            title=f"Data quality alert: {dataset}",
            message=(
                f"Dataset '{dataset}' scored {quality_score:.2f}% in run {run_id}"
                + (f" (drop of {score_drop:.2f}%)." if score_drop and score_drop > 0 else ".")
            ),
            source_type="quality_run",
            source_id=run_id,
            metrics={"quality_score": quality_score, "score_drop": score_drop},
            metadata={"run_id": run_id, "dataset": dataset, "quality_score": quality_score, "score_drop": score_drop},
            owner_id=owner_id,
            preferred_session_factory=preferred_session_factory,
        )


def _assert_notification_access(
    n: Notification,
    *,
    principal_id: str | None,
    principal_role: str | None,
) -> None:
    if n.owner_id and n.owner_id not in {"", "system"}:
        if (principal_role or "").lower() != "admin" and principal_id != n.owner_id:
            raise NotificationOwnershipError(
                "Forbidden: you do not own this user-scoped notification."
            )


def list_notifications(
    *,
    page: int = 1,
    page_size: int = 10,
    severity: str | None = None,
    status: str | None = None,
    event_type: str | None = None,
    start_date: date | None = None,
    end_date: date | None = None,
    principal_id: str | None = None,
    principal_role: str | None = None,
) -> dict[str, Any]:
    db = SessionLocal()
    try:
        query = db.query(Notification)
        if principal_id and (principal_role or "").lower() != "admin":
            query = query.filter(
                or_(
                    Notification.owner_id.is_(None),
                    Notification.owner_id == "system",
                    Notification.owner_id == principal_id,
                )
            )
        if severity:
            query = query.filter(Notification.severity == severity.strip().lower())
        if status:
            query = query.filter(Notification.status == status.strip().lower())
        if event_type:
            query = query.filter(Notification.event_type == event_type.strip().lower())
        if start_date is not None:
            query = query.filter(
                Notification.created_at >= datetime.combine(start_date, time.min, tzinfo=timezone.utc)
            )
        if end_date is not None:
            query = query.filter(
                Notification.created_at < datetime.combine(end_date + timedelta(days=1), time.min, tzinfo=timezone.utc)
            )

        total = query.count()
        rows = (
            query.order_by(Notification.created_at.desc(), Notification.id.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
            .all()
        )
        total_pages = (total + page_size - 1) // page_size if total else 0
        return {
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": total_pages,
            "notifications": [serialize_notification(n) for n in rows],
        }
    finally:
        db.close()


def get_notifications_summary() -> dict[str, Any]:
    db = SessionLocal()
    try:
        st_rows = (
            db.query(Notification.status, func.count(Notification.id))
            .group_by(Notification.status)
            .all()
        )
        st_counts = {s: c for s, c in st_rows}

        sev_rows = (
            db.query(Notification.severity, func.count(Notification.id))
            .group_by(Notification.severity)
            .all()
        )
        sev_counts = {s: c for s, c in sev_rows}

        unack_crit_high = (
            db.query(Notification)
            .filter(
                Notification.severity.in_(("critical", "high")),
                Notification.status.in_(("unread", "read")),
            )
            .count()
        )
        failed_deliveries = (
            db.query(NotificationDelivery)
            .filter(NotificationDelivery.delivery_status == "failed")
            .count()
        )

        return {
            "total_notifications": sum(st_counts.values()),
            "unread_notifications": st_counts.get("unread", 0),
            "read_notifications": st_counts.get("read", 0),
            "acknowledged_alerts": st_counts.get("acknowledged", 0),
            "resolved_alerts": st_counts.get("resolved", 0),
            "unacknowledged_critical_high": unack_crit_high,
            "critical_alerts": sev_counts.get("critical", 0),
            "high_severity_alerts": sev_counts.get("high", 0),
            "failed_deliveries": failed_deliveries,
        }
    finally:
        db.close()


def get_notification_detail(
    notification_id: str,
    *,
    principal_id: str | None = None,
    principal_role: str | None = None,
) -> dict[str, Any] | None:
    db = SessionLocal()
    try:
        n = (
            db.query(Notification)
            .filter(Notification.notification_id == notification_id)
            .first()
        )
        if not n:
            return None
        if principal_id is not None or principal_role is not None:
            _assert_notification_access(
                n, principal_id=principal_id, principal_role=principal_role
            )
        deliveries = (
            db.query(NotificationDelivery)
            .filter(NotificationDelivery.notification_id == notification_id)
            .order_by(NotificationDelivery.created_at.asc())
            .all()
        )
        audits = (
            db.query(NotificationAuditLog)
            .filter(NotificationAuditLog.notification_id == notification_id)
            .order_by(NotificationAuditLog.created_at.asc(), NotificationAuditLog.id.asc())
            .all()
        )
        out = serialize_notification(n)
        out["deliveries"] = [serialize_delivery(d) for d in deliveries]
        out["audit_history"] = [
            {
                "audit_id": a.audit_id,
                "action": a.action,
                "actor_id": a.actor_id,
                "actor_role": a.actor_role,
                "previous_status": a.previous_status,
                "new_status": a.new_status,
                "delivery_id": a.delivery_id,
                "safe_details": sanitize_error_summary(a.safe_details),
                "created_at": _iso_utc(a.created_at),
            }
            for a in audits
        ]
        return out
    finally:
        db.close()


def transition_notification_status(
    *,
    notification_id: str,
    target_status: str,
    actor_id: str,
    actor_role: str | None,
    comment: str | None = None,
) -> dict[str, Any]:
    db = SessionLocal()
    try:
        n = (
            db.query(Notification)
            .filter(Notification.notification_id == notification_id)
            .first()
        )
        if not n:
            raise NotificationNotFoundError(f"Notification not found: {notification_id}")

        _assert_notification_access(n, principal_id=actor_id, principal_role=actor_role)

        prev_status = n.status
        if target_status not in ALLOWED_STATUS_TRANSITIONS.get(prev_status, set()):
            raise NotificationConflictError(
                f"Invalid transition from '{prev_status}' to '{target_status}'."
            )

        now_utc = datetime.now(timezone.utc)
        n.status = target_status
        action_name = f"notification_{target_status}"
        if target_status == "read":
            n.read_at = now_utc
            n.read_by = actor_id
        elif target_status == "acknowledged":
            n.acknowledged_at = now_utc
            n.acknowledged_by = actor_id
            action_name = "notification_acknowledged"
        elif target_status == "resolved":
            n.resolved_at = now_utc
            n.resolved_by = actor_id

        db.add(
            NotificationAuditLog(
                audit_id=f"naud-{uuid4().hex[:16]}",
                notification_id=n.notification_id,
                rule_id=n.rule_id,
                action=action_name,
                actor_id=actor_id,
                actor_role=actor_role,
                previous_status=prev_status,
                new_status=target_status,
                safe_details=sanitize_error_summary(comment) or f"Marked {target_status} by {actor_id}.",
                created_at=now_utc,
            )
        )
        db.commit()
        return get_notification_detail(notification_id)
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def list_notification_deliveries(
    *,
    page: int = 1,
    page_size: int = 20,
    channel: str | None = None,
    delivery_status: str | None = None,
) -> dict[str, Any]:
    db = SessionLocal()
    try:
        query = db.query(NotificationDelivery)
        if channel:
            query = query.filter(NotificationDelivery.channel == channel.strip().lower())
        if delivery_status:
            query = query.filter(NotificationDelivery.delivery_status == delivery_status.strip().lower())
        total = query.count()
        rows = (
            query.order_by(NotificationDelivery.created_at.desc(), NotificationDelivery.id.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
            .all()
        )
        total_pages = (total + page_size - 1) // page_size if total else 0
        return {
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": total_pages,
            "deliveries": [serialize_delivery(d) for d in rows],
        }
    finally:
        db.close()
