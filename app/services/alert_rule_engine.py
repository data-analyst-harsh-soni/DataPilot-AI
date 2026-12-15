from __future__ import annotations

from datetime import datetime, timedelta, timezone
import re
from typing import Any
from uuid import uuid4

from app.models import AlertRule, Notification, NotificationAuditLog


VALID_ALERT_EVENT_TYPES = {
    "pipeline_failure",
    "job_failure",
    "retry_exhaustion",
    "worker_stale",
    "worker_recovered",
    "scheduler_failure",
    "pipeline_sla_breach",
    "quality_degradation",
    "platform_health_critical",
    "ecom_anomaly_detected",
}

VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}
VALID_CHANNELS = {"in_app", "webhook", "email", "slack"}

_FORBIDDEN_CHANNEL_KEYS = {
    "webhook_url",
    "url",
    "signing_secret",
    "secret",
    "password",
    "smtp_password",
    "token",
    "api_key",
}


class AlertRuleValidationError(Exception):
    """Raised when an alert rule configuration fails validation."""


class AlertRuleNotFoundError(Exception):
    """Raised when a requested alert rule cannot be found."""


class AlertRuleConflictError(Exception):
    """Raised when an alert rule name conflicts with an existing rule."""


DEFAULT_ALERT_RULES: tuple[dict[str, Any], ...] = (
    {
        "rule_name": "default_pipeline_failure",
        "event_type": "pipeline_failure",
        "severity": "high",
        "enabled": True,
        "cooldown_seconds": 300,
        "threshold_configuration": {"failure_streak": 1},
        "channel_configuration": {"channels": ["in_app"]},
    },
    {
        "rule_name": "default_job_failure",
        "event_type": "job_failure",
        "severity": "high",
        "enabled": True,
        "cooldown_seconds": 300,
        "threshold_configuration": {"failure_streak": 1},
        "channel_configuration": {"channels": ["in_app"]},
    },
    {
        "rule_name": "default_retry_exhaustion",
        "event_type": "retry_exhaustion",
        "severity": "critical",
        "enabled": True,
        "cooldown_seconds": 300,
        "threshold_configuration": {},
        "channel_configuration": {"channels": ["in_app"]},
    },
    {
        "rule_name": "default_worker_stale",
        "event_type": "worker_stale",
        "severity": "high",
        "enabled": True,
        "cooldown_seconds": 600,
        "threshold_configuration": {},
        "channel_configuration": {"channels": ["in_app"]},
    },
    {
        "rule_name": "default_worker_recovered",
        "event_type": "worker_recovered",
        "severity": "info",
        "enabled": True,
        "cooldown_seconds": 300,
        "threshold_configuration": {},
        "channel_configuration": {"channels": ["in_app"]},
    },
    {
        "rule_name": "default_scheduler_failure",
        "event_type": "scheduler_failure",
        "severity": "high",
        "enabled": True,
        "cooldown_seconds": 600,
        "threshold_configuration": {"consecutive_failures": 2},
        "channel_configuration": {"channels": ["in_app"]},
    },
    {
        "rule_name": "default_pipeline_sla_breach",
        "event_type": "pipeline_sla_breach",
        "severity": "medium",
        "enabled": True,
        "cooldown_seconds": 600,
        "threshold_configuration": {"max_duration_ms": 30000.0, "max_running_minutes": 30.0},
        "channel_configuration": {"channels": ["in_app"]},
    },
    {
        "rule_name": "default_quality_degradation",
        "event_type": "quality_degradation",
        "severity": "high",
        "enabled": True,
        "cooldown_seconds": 600,
        "threshold_configuration": {"min_quality_score": 80.0, "max_score_drop": 15.0},
        "channel_configuration": {"channels": ["in_app"]},
    },
    {
        "rule_name": "default_platform_health_critical",
        "event_type": "platform_health_critical",
        "severity": "critical",
        "enabled": True,
        "cooldown_seconds": 300,
        "threshold_configuration": {},
        "channel_configuration": {"channels": ["in_app"]},
    },
    {
        "rule_name": "default_ecom_anomaly",
        "event_type": "ecom_anomaly_detected",
        "severity": "high",
        "enabled": True,
        "cooldown_seconds": 300,
        "threshold_configuration": {
            "min_z_score": 2.0,
            "min_abs_pct_delta": 35.0,
            "min_oversell_count": 1,
            "min_low_stock_count": 1,
        },
        "channel_configuration": {"channels": ["in_app"]},
    },
)


def _to_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _iso_utc(dt: datetime | None) -> str | None:
    utc_dt = _to_utc(dt)
    return utc_dt.isoformat() if utc_dt is not None else None


def validate_rule_config(
    *,
    rule_name: str,
    event_type: str,
    severity: str,
    cooldown_seconds: int = 300,
    threshold_configuration: dict[str, Any] | None = None,
    channel_configuration: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate and normalize alert rule fields safely."""
    clean_name = (rule_name or "").strip()
    if not clean_name or len(clean_name) > 120 or not re.fullmatch(r"[A-Za-z0-9._ -]+", clean_name):
        raise AlertRuleValidationError("rule_name must be 1..120 alphanumeric/._- characters.")

    norm_event = (event_type or "").strip().lower()
    if norm_event not in VALID_ALERT_EVENT_TYPES:
        raise AlertRuleValidationError(f"Unsupported event_type: {event_type}")

    norm_sev = (severity or "").strip().lower()
    if norm_sev not in VALID_SEVERITIES:
        raise AlertRuleValidationError(f"Unsupported severity: {severity}")

    if not isinstance(cooldown_seconds, int) or isinstance(cooldown_seconds, bool) or cooldown_seconds < 0 or cooldown_seconds > 86400:
        raise AlertRuleValidationError("cooldown_seconds must be an integer between 0 and 86400.")

    thresholds = dict(threshold_configuration or {})
    for key in ("max_duration_ms", "max_running_minutes", "min_quality_score", "max_score_drop", "consecutive_failures", "failure_streak", "evaluation_window_minutes"):
        if key in thresholds and thresholds[key] is not None:
            val = thresholds[key]
            if isinstance(val, bool) or not isinstance(val, (int, float)) or float(val) < 0:
                raise AlertRuleValidationError(f"Threshold '{key}' must be a non-negative number.")

    if "min_quality_score" in thresholds and thresholds["min_quality_score"] is not None:
        if float(thresholds["min_quality_score"]) > 100.0:
            raise AlertRuleValidationError("min_quality_score cannot exceed 100.")

    ch_cfg_in = dict(channel_configuration or {})
    for forbidden_k in list(ch_cfg_in.keys()):
        if forbidden_k.lower() in _FORBIDDEN_CHANNEL_KEYS:
            raise AlertRuleValidationError(
                f"Credentials or raw URLs ('{forbidden_k}') must not be stored in rule configuration; use server environment variables."
            )

    raw_channels = ch_cfg_in.get("channels", ["in_app"])
    if not isinstance(raw_channels, list) or not raw_channels:
        raise AlertRuleValidationError("channel_configuration.channels must be a non-empty list.")
    clean_channels = []
    for ch in raw_channels:
        c = str(ch).strip().lower()
        if c not in VALID_CHANNELS:
            raise AlertRuleValidationError(f"Unsupported notification channel: '{ch}'")
        if c not in clean_channels:
            clean_channels.append(c)

    ch_cfg_out = {"channels": clean_channels}
    if isinstance(ch_cfg_in.get("email_recipients"), list):
        ch_cfg_out["email_recipients"] = [
            str(r).strip() for r in ch_cfg_in["email_recipients"] if isinstance(r, str) and "@" in r
        ][:10]

    return {
        "rule_name": clean_name,
        "event_type": norm_event,
        "severity": norm_sev,
        "cooldown_seconds": cooldown_seconds,
        "threshold_configuration": thresholds,
        "channel_configuration": ch_cfg_out,
    }


def ensure_default_alert_rules(db) -> None:
    """Populate sensible default alert rules lazily when table is completely empty."""
    if db.query(AlertRule.id).first() is not None:
        return
    now_utc = datetime.now(timezone.utc)
    for spec in DEFAULT_ALERT_RULES:
        db.add(
            AlertRule(
                rule_id=f"rule-{uuid4().hex[:14]}",
                rule_name=spec["rule_name"],
                event_type=spec["event_type"],
                enabled=spec["enabled"],
                severity=spec["severity"],
                threshold_configuration=spec["threshold_configuration"],
                channel_configuration=spec["channel_configuration"],
                cooldown_seconds=spec["cooldown_seconds"],
                created_by="system_defaults",
                created_at=now_utc,
                updated_at=now_utc,
            )
        )
    db.flush()


def serialize_alert_rule(rule: AlertRule) -> dict[str, Any]:
    return {
        "rule_id": rule.rule_id,
        "rule_name": rule.rule_name,
        "event_type": rule.event_type,
        "enabled": rule.enabled,
        "severity": rule.severity,
        "threshold_configuration": rule.threshold_configuration or {},
        "channel_configuration": rule.channel_configuration or {"channels": ["in_app"]},
        "cooldown_seconds": rule.cooldown_seconds,
        "created_by": rule.created_by,
        "created_at": _iso_utc(rule.created_at),
        "updated_at": _iso_utc(rule.updated_at),
    }


def rule_matches_event_thresholds(
    rule: AlertRule,
    metrics: dict[str, Any],
) -> tuple[bool, str]:
    """Evaluate persisted thresholds honestly against observed event metrics."""
    thresholds = rule.threshold_configuration or {}
    ev = rule.event_type

    if ev == "pipeline_sla_breach":
        actual_ms = metrics.get("actual_duration_ms")
        running_mins = metrics.get("running_minutes")
        max_ms = thresholds.get("max_duration_ms")
        max_run_mins = thresholds.get("max_running_minutes")
        duration_breach = (
            actual_ms is not None and max_ms is not None and float(actual_ms) > float(max_ms)
        )
        running_breach = (
            running_mins is not None and max_run_mins is not None and float(running_mins) > float(max_run_mins)
        )
        if not (duration_breach or running_breach):
            return False, "Observed duration and running time are within SLA thresholds."
        return True, "Observed execution duration or running duration exceeded SLA threshold."

    if ev == "quality_degradation":
        score = metrics.get("quality_score")
        drop = metrics.get("score_drop")
        min_score = thresholds.get("min_quality_score")
        max_drop = thresholds.get("max_score_drop")
        score_breach = score is not None and min_score is not None and float(score) < float(min_score)
        drop_breach = drop is not None and max_drop is not None and float(drop) > float(max_drop)
        if not (score_breach or drop_breach):
            return False, "Quality score and delta remain within configured bounds."
        return True, "Quality score fell below threshold or degraded sharply."

    if ev == "scheduler_failure":
        failures = int(metrics.get("consecutive_failures", 1) or 1)
        min_failures = int(thresholds.get("consecutive_failures", 1) or 1)
        if failures < min_failures:
            return False, f"Consecutive scheduler failures ({failures}) below threshold ({min_failures})."
        return True, f"Consecutive scheduler failures ({failures}) reached threshold ({min_failures})."

    if ev in {"pipeline_failure", "job_failure"}:
        streak = int(metrics.get("failure_streak", 1) or 1)
        req_streak = int(thresholds.get("failure_streak", 1) or 1)
        if streak < req_streak:
            return False, f"Failure count ({streak}) below configured streak ({req_streak})."
        return True, "Failure threshold satisfied."

    if ev == "ecom_anomaly_detected":
        max_z = float(metrics.get("max_z_score") or 0.0)
        max_pct = float(metrics.get("max_abs_pct_delta") or 0.0)
        oversell_cnt = int(metrics.get("oversell_count") or 0)
        low_stock_cnt = int(metrics.get("low_stock_count") or 0)
        min_z = thresholds.get("min_z_score")
        min_pct = thresholds.get("min_abs_pct_delta")
        min_over = thresholds.get("min_oversell_count")
        min_low = thresholds.get("min_low_stock_count")
        matched_conds = []
        if min_z is not None and max_z >= float(min_z):
            matched_conds.append(f"Z-score={max_z:.2f} >= {min_z}")
        if min_pct is not None and max_pct >= float(min_pct):
            matched_conds.append(f"|delta|={max_pct:.1f}% >= {min_pct}%")
        if min_over is not None and oversell_cnt >= int(min_over):
            matched_conds.append(f"oversell={oversell_cnt} >= {min_over}")
        if min_low is not None and low_stock_cnt >= int(min_low):
            matched_conds.append(f"low_stock={low_stock_cnt} >= {min_low}")
        if not matched_conds:
            return False, "E-commerce anomaly metrics did not breach configured alert thresholds."
        return True, f"E-commerce alert threshold matched ({'; '.join(matched_conds)})."

    return True, "Event rule matched."


def evaluate_event_against_rules(
    db,
    *,
    event_type: str,
    source_type: str,
    source_id: str,
    metrics: dict[str, Any] | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Evaluate all rules for event_type, enforcing enablement, thresholds, dedup & cooldown."""
    ensure_default_alert_rules(db)
    current_time = now_utc or datetime.now(timezone.utc)
    obs_metrics = metrics or {}

    rules = (
        db.query(AlertRule)
        .filter(AlertRule.event_type == event_type)
        .order_by(AlertRule.created_at.asc())
        .all()
    )

    triggered_rules: list[AlertRule] = []
    dedup_aggregated: list[Notification] = []
    cooldown_suppressed: list[dict[str, Any]] = []
    decisions: list[dict[str, Any]] = []

    for rule in rules:
        if not rule.enabled:
            decisions.append({"rule_id": rule.rule_id, "triggered": False, "reason": "Rule disabled."})
            continue

        matched, reason = rule_matches_event_thresholds(rule, obs_metrics)
        if not matched:
            decisions.append({"rule_id": rule.rule_id, "triggered": False, "reason": reason})
            continue

        dedup_key = f"{rule.rule_id}:{source_type}:{source_id}"
        existing_exact = (
            db.query(Notification)
            .filter(Notification.dedup_key == dedup_key)
            .first()
        )
        if existing_exact is not None:
            existing_exact.occurrence_count = (existing_exact.occurrence_count or 1) + 1
            existing_exact.last_occurred_at = current_time
            dedup_aggregated.append(existing_exact)
            decisions.append(
                {
                    "rule_id": rule.rule_id,
                    "triggered": False,
                    "reason": f"Duplicate suppressed for same source event ({dedup_key}); aggregated count={existing_exact.occurrence_count}.",
                }
            )
            continue

        if (rule.cooldown_seconds or 0) > 0:
            window_start = current_time - timedelta(seconds=rule.cooldown_seconds)
            recent = (
                db.query(Notification)
                .filter(
                    Notification.rule_id == rule.rule_id,
                    Notification.source_type == source_type,
                    Notification.created_at >= window_start,
                )
                .order_by(Notification.created_at.desc())
                .first()
            )
            if recent is not None:
                recent.occurrence_count = (recent.occurrence_count or 1) + 1
                recent.last_occurred_at = current_time
                cooldown_suppressed.append({"rule_id": rule.rule_id, "notification_id": recent.notification_id})
                decisions.append(
                    {
                        "rule_id": rule.rule_id,
                        "triggered": False,
                        "reason": f"Cooldown ({rule.cooldown_seconds}s) active; aggregated onto {recent.notification_id}.",
                    }
                )
                continue

        triggered_rules.append(rule)
        decisions.append({"rule_id": rule.rule_id, "triggered": True, "reason": reason})

    return {
        "triggered_rules": triggered_rules,
        "dedup_aggregated": dedup_aggregated,
        "cooldown_suppressed": cooldown_suppressed,
        "decisions": decisions,
    }


def list_alert_rules(db) -> list[dict[str, Any]]:
    ensure_default_alert_rules(db)
    db.commit()
    rows = db.query(AlertRule).order_by(AlertRule.event_type.asc(), AlertRule.rule_name.asc()).all()
    return [serialize_alert_rule(r) for r in rows]


def create_alert_rule(
    db,
    *,
    rule_name: str,
    event_type: str,
    severity: str,
    enabled: bool = True,
    cooldown_seconds: int = 300,
    threshold_configuration: dict[str, Any] | None = None,
    channel_configuration: dict[str, Any] | None = None,
    actor_id: str,
    actor_role: str | None = None,
) -> dict[str, Any]:
    ensure_default_alert_rules(db)
    clean = validate_rule_config(
        rule_name=rule_name,
        event_type=event_type,
        severity=severity,
        cooldown_seconds=cooldown_seconds,
        threshold_configuration=threshold_configuration,
        channel_configuration=channel_configuration,
    )
    if db.query(AlertRule).filter(AlertRule.rule_name == clean["rule_name"]).first():
        raise AlertRuleConflictError(f"Alert rule name already exists: '{clean['rule_name']}'")

    now_utc = datetime.now(timezone.utc)
    rule = AlertRule(
        rule_id=f"rule-{uuid4().hex[:14]}",
        rule_name=clean["rule_name"],
        event_type=clean["event_type"],
        enabled=bool(enabled),
        severity=clean["severity"],
        threshold_configuration=clean["threshold_configuration"],
        channel_configuration=clean["channel_configuration"],
        cooldown_seconds=clean["cooldown_seconds"],
        created_by=actor_id,
        created_at=now_utc,
        updated_at=now_utc,
    )
    db.add(rule)
    db.flush()
    db.add(
        NotificationAuditLog(
            audit_id=f"naud-{uuid4().hex[:16]}",
            rule_id=rule.rule_id,
            action="rule_created",
            actor_id=actor_id,
            actor_role=actor_role,
            new_status="enabled" if rule.enabled else "disabled",
            safe_details=f"Created alert rule '{rule.rule_name}' ({rule.event_type}).",
            created_at=now_utc,
        )
    )
    db.commit()
    db.refresh(rule)
    return serialize_alert_rule(rule)


def update_alert_rule(
    db,
    *,
    rule_id: str,
    enabled: bool | None = None,
    severity: str | None = None,
    cooldown_seconds: int | None = None,
    threshold_configuration: dict[str, Any] | None = None,
    channel_configuration: dict[str, Any] | None = None,
    actor_id: str,
    actor_role: str | None = None,
) -> dict[str, Any]:
    ensure_default_alert_rules(db)
    rule = db.query(AlertRule).filter(AlertRule.rule_id == rule_id).first()
    if not rule:
        raise AlertRuleNotFoundError(f"Alert rule not found: {rule_id}")

    prev_state = "enabled" if rule.enabled else "disabled"
    clean = validate_rule_config(
        rule_name=rule.rule_name,
        event_type=rule.event_type,
        severity=severity if severity is not None else rule.severity,
        cooldown_seconds=cooldown_seconds if cooldown_seconds is not None else rule.cooldown_seconds,
        threshold_configuration=(
            threshold_configuration
            if threshold_configuration is not None
            else (rule.threshold_configuration or {})
        ),
        channel_configuration=(
            channel_configuration
            if channel_configuration is not None
            else (rule.channel_configuration or {"channels": ["in_app"]})
        ),
    )

    if enabled is not None:
        rule.enabled = bool(enabled)
    rule.severity = clean["severity"]
    rule.cooldown_seconds = clean["cooldown_seconds"]
    rule.threshold_configuration = clean["threshold_configuration"]
    rule.channel_configuration = clean["channel_configuration"]
    rule.updated_at = datetime.now(timezone.utc)

    db.add(
        NotificationAuditLog(
            audit_id=f"naud-{uuid4().hex[:16]}",
            rule_id=rule.rule_id,
            action="rule_updated",
            actor_id=actor_id,
            actor_role=actor_role,
            previous_status=prev_state,
            new_status="enabled" if rule.enabled else "disabled",
            safe_details=f"Updated alert rule '{rule.rule_name}'.",
            created_at=rule.updated_at,
        )
    )
    db.commit()
    db.refresh(rule)
    return serialize_alert_rule(rule)
