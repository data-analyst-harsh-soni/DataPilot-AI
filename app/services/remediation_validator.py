from __future__ import annotations

import hashlib
from typing import Any

import pandas as pd

from app.services import remediation_preview
from app.services.data_quality import evaluate_dataframe_quality
from app.services.recommendation_engine import (
    _RECOMMENDATION_CATALOG,
    _resolve_quality_rule_name,
)
from app.services.remediation_preview import (
    DEFAULT_MAX_CHANGED_CELLS,
    DEFAULT_MAX_CHANGED_ROWS,
    DEFAULT_MAX_PREVIEW_RECORDS,
    _row_identifier,
    _to_json_safe,
)
from app.services.root_cause_analyzer import investigate_anomalies


DEFAULT_MAX_ROW_IMPACT = DEFAULT_MAX_CHANGED_ROWS
_SEVERITY_LEVELS = ("critical", "high", "medium", "low")

_DEFAULT_RULE_COLUMNS: dict[str, str] = {
    rule: str(meta.get("default_column") or "unknown")
    for rule, meta in _RECOMMENDATION_CATALOG.items()
}


def _json_safe(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    if isinstance(value, set):
        return [_json_safe(v) for v in sorted(value)]
    return _to_json_safe(value)


def _dedup_warnings(*warning_lists: list[str] | None) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for items in warning_lists:
        if not items:
            continue
        for item in items:
            text = str(item).strip()
            if text and text not in seen:
                seen.add(text)
                result.append(text)
    return result


def _deterministic_validation_id(
    *,
    preview_id: str,
    plan_id: str,
    approval_id: str,
    validation_status: str,
    before_score: float | None,
    after_score: float | None,
) -> str:
    seed = (
        f"{preview_id}|{plan_id}|{approval_id}|"
        f"{validation_status}|{before_score}|{after_score}"
    )
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:24]
    return f"val-{digest}"


def _rule_severity(rule_name: str, fallback: str | None = None) -> str:
    if fallback:
        norm = str(fallback).strip().lower()
        if norm in _SEVERITY_LEVELS:
            return norm
    catalog_entry = _RECOMMENDATION_CATALOG.get(rule_name)
    if catalog_entry and catalog_entry.get("default_severity"):
        return str(catalog_entry["default_severity"]).strip().lower()
    return "medium"


def _evaluate_dataframe_state(
    df: pd.DataFrame,
    *,
    dataset_name: str,
    expected_schema: str | None = None,
) -> dict[str, Any]:
    """Run existing schema-aware quality and root-cause engines independently in-memory."""
    dq_eval = evaluate_dataframe_quality(df, dataset_name=dataset_name)
    dq_report = dq_eval["report"]
    detected_schema = str(dq_report["schema"])

    rca_schema = expected_schema if expected_schema and expected_schema == detected_schema else detected_schema
    rca_report = investigate_anomalies(
        dataset_name,
        df=df,
        schema=rca_schema,
    )

    canonical_rules: dict[str, dict[str, Any]] = {}

    def _merge_rule(
        *,
        rule_name: str,
        row_indices: list[int],
        explicit_count: int | None = None,
        severity: str | None = None,
        column: str | None = None,
        source: str,
    ) -> None:
        entry = canonical_rules.get(rule_name)
        row_set = set(row_indices)
        resolved_sev = _rule_severity(rule_name, severity)
        resolved_col = column or _DEFAULT_RULE_COLUMNS.get(rule_name, "unknown")

        if entry is None:
            canonical_rules[rule_name] = {
                "rule_name": rule_name,
                "severity": resolved_sev,
                "affected_column": resolved_col,
                "row_indices": row_set,
                "explicit_count": explicit_count if not row_set and explicit_count else None,
                "sources": {source},
            }
        else:
            entry["row_indices"].update(row_set)
            if not entry["row_indices"] and explicit_count is not None:
                entry["explicit_count"] = max(entry.get("explicit_count") or 0, explicit_count)
            else:
                entry["explicit_count"] = None
            if severity and resolved_sev in _SEVERITY_LEVELS:
                if _SEVERITY_LEVELS.index(resolved_sev) < _SEVERITY_LEVELS.index(entry["severity"]):
                    entry["severity"] = resolved_sev
            if column and entry["affected_column"] == "unknown":
                entry["affected_column"] = column
            entry["sources"].add(source)

    # 1. Canonicalize DataQuality rules without double-counting
    dq_issue_rows = dq_eval.get("issue_row_indices") or {}
    for dq_key, count in (dq_report.get("issues") or {}).items():
        if not count:
            continue
        canonical_name = _resolve_quality_rule_name(dq_key, detected_schema)
        rows = dq_issue_rows.get(dq_key) or []
        _merge_rule(
            rule_name=canonical_name,
            row_indices=rows,
            explicit_count=int(count),
            column=_DEFAULT_RULE_COLUMNS.get(canonical_name),
            source="data_quality",
        )

    # 2. Merge Root Cause findings onto the same canonical keys
    for finding in rca_report.get("findings") or []:
        rule_name = str(finding.get("rule_name") or "").strip()
        if not rule_name:
            continue
        rows = [
            int(r) for r in (finding.get("affected_row_numbers") or [])
            if isinstance(r, int) and 0 <= r < len(df)
        ]
        _merge_rule(
            rule_name=rule_name,
            row_indices=rows,
            explicit_count=int(finding.get("affected_records") or len(rows)),
            severity=finding.get("severity"),
            column=finding.get("affected_column"),
            source="root_cause_analyzer",
        )

    # Finalize counts, severity totals, affected columns, and per-row rules
    active_rules: dict[str, dict[str, Any]] = {}
    rule_issue_counts: dict[str, int] = {}
    severity_issue_counts: dict[str, int] = {lvl: 0 for lvl in _SEVERITY_LEVELS}
    affected_columns_set: set[str] = set()
    row_rules_map: dict[int, set[str]] = {}

    for rule_name in sorted(canonical_rules):
        entry = canonical_rules[rule_name]
        row_set = entry["row_indices"]
        count = len(row_set) if row_set else int(entry.get("explicit_count") or 0)
        if count <= 0:
            continue

        sev = entry["severity"]
        col = entry["affected_column"]
        active_rules[rule_name] = {
            "rule_name": rule_name,
            "severity": sev,
            "affected_column": col,
            "row_indices": row_set,
            "count": count,
            "sources": sorted(entry["sources"]),
        }
        rule_issue_counts[rule_name] = count
        severity_issue_counts[sev] = severity_issue_counts.get(sev, 0) + count

        for part in str(col).split(","):
            cleaned = part.strip()
            if cleaned and cleaned not in {"unknown", "all_columns", "multiple_columns", "schema_columns"}:
                affected_columns_set.add(cleaned)

        for r_idx in row_set:
            row_rules_map.setdefault(r_idx, set()).add(rule_name)

    dq_issues = dq_report.get("issues") or {}
    if detected_schema == "sales":
        duplicate_count = int(dq_issues.get("duplicate_orders", 0))
    elif detected_schema in {"retail_sales_basic", "retail_sales_complete"}:
        duplicate_count = int(
            (active_rules.get("duplicate_order_id") or {}).get(
                "count", dq_issues.get("duplicate_orders", 0)
            )
        )
    elif detected_schema == "employee":
        duplicate_count = int(
            (active_rules.get("duplicate_employee_id") or {}).get(
                "count", dq_issues.get("duplicate_employee_ids", 0)
            )
        )
    else:
        duplicate_count = int(dq_eval.get("exact_duplicate_rows", 0))

    metrics = {
        "total_records": int(dq_report["total_records"]),
        "valid_records": int(dq_report["valid_records"]),
        "invalid_records": int(dq_report["invalid_records"]),
        "quality_score": float(dq_report["quality_score"]),
        "missing_value_count": int(dq_eval["missing_cell_count"]),
        "rows_with_missing_values": int(dq_eval["rows_with_missing_values"]),
        "duplicate_count": duplicate_count,
        "exact_duplicate_rows": int(dq_eval["exact_duplicate_rows"]),
        "rule_issue_counts": rule_issue_counts,
        "severity_issue_counts": severity_issue_counts,
        "affected_columns": sorted(affected_columns_set),
        "schema": detected_schema,
        "schema_validation_status": str(dq_report["validation_status"]),
        "root_cause_status": str(rca_report.get("status") or "unknown"),
        "quality_warnings": {k: int(v) for k, v in (dq_report.get("warnings") or {}).items()},
    }

    return {
        "metrics": metrics,
        "dq_eval": dq_eval,
        "rca_report": rca_report,
        "active_rules": active_rules,
        "row_rules_map": row_rules_map,
    }


def _unavailable_metrics() -> dict[str, Any]:
    return {
        "total_records": None,
        "valid_records": None,
        "invalid_records": None,
        "quality_score": None,
        "missing_value_count": None,
        "rows_with_missing_values": None,
        "duplicate_count": None,
        "exact_duplicate_rows": None,
        "rule_issue_counts": {},
        "severity_issue_counts": {lvl: None for lvl in _SEVERITY_LEVELS},
        "affected_columns": [],
        "schema": None,
        "schema_validation_status": None,
        "root_cause_status": None,
        "quality_warnings": {},
    }


def _empty_record_impact(max_row_impact: int) -> dict[str, Any]:
    return {
        "comparison_available": False,
        "total_evaluated_rows": 0,
        "resolved_count": 0,
        "remaining_count": 0,
        "new_issue_count": 0,
        "deteriorated_count": 0,
        "unaffected_count": 0,
        "resolved_rows": [],
        "remaining_rows": [],
        "new_issue_rows": [],
        "deteriorated_rows": [],
        "unaffected_rows": [],
        "truncated": False,
        "max_row_impact": max_row_impact,
    }


def _classify_rule_changes(
    before_rules: dict[str, dict[str, Any]],
    after_rules: dict[str, dict[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    """Compare before/after canonical rules without double-counting."""
    resolved: list[dict[str, Any]] = []
    remaining: list[dict[str, Any]] = []
    unchanged: list[dict[str, Any]] = []
    new: list[dict[str, Any]] = []
    worsened: list[dict[str, Any]] = []

    all_rule_names = sorted(set(before_rules.keys()) | set(after_rules.keys()))
    for rule_name in all_rule_names:
        b = before_rules.get(rule_name)
        a = after_rules.get(rule_name)
        b_count = b["count"] if b else 0
        a_count = a["count"] if a else 0
        b_rows = b["row_indices"] if b else set()
        a_rows = a["row_indices"] if a else set()

        severity = (a or b)["severity"]
        affected_column = (a or b)["affected_column"]
        newly_failing_rows = sorted(a_rows - b_rows)
        fixed_rows = sorted(b_rows - a_rows)

        base_item = {
            "rule_name": rule_name,
            "severity": severity,
            "affected_column": affected_column,
            "before_count": int(b_count),
            "after_count": int(a_count),
            "delta": int(a_count - b_count),
            "before_row_numbers": sorted(b_rows),
            "after_row_numbers": sorted(a_rows),
        }

        if b_count > 0 and a_count == 0:
            resolved.append({
                **base_item,
                "resolved_count": int(b_count),
                "resolved_row_numbers": fixed_rows,
            })
        elif b_count == 0 and a_count > 0:
            new.append({
                **base_item,
                "newly_affected_row_numbers": sorted(a_rows),
            })
        elif (a_count > b_count) or len(newly_failing_rows) > 0:
            worsened.append({
                **base_item,
                "newly_affected_row_numbers": newly_failing_rows,
            })
        elif 0 < a_count < b_count:
            remaining.append({
                **base_item,
                "resolved_count": int(b_count - a_count),
                "resolved_row_numbers": fixed_rows,
                "remaining_row_numbers": sorted(a_rows),
            })
        else:
            unchanged.append(base_item)

    return {
        "resolved_issues": resolved,
        "remaining_issues": remaining,
        "unchanged_issues": unchanged,
        "new_issues": new,
        "worsened_issues": worsened,
    }


def _keys_aligned(
    original_df: pd.DataFrame,
    simulated_df: pd.DataFrame,
    targeted_columns: set[str],
) -> tuple[bool, str | None]:
    """Ensure row-to-row comparison never pairs unrelated rows."""
    if len(original_df) != len(simulated_df):
        return (
            False,
            f"Record count changed from {len(original_df)} to {len(simulated_df)}; "
            "positional row comparison cannot pair unrelated rows.",
        )

    for key_col in ("employee_id", "order_id"):
        if key_col in original_df.columns and key_col in simulated_df.columns:
            if key_col in targeted_columns:
                continue
            orig_vals = [_to_json_safe(v) for v in original_df[key_col].tolist()]
            sim_vals = [_to_json_safe(v) for v in simulated_df[key_col].tolist()]
            if orig_vals != sim_vals:
                return (
                    False,
                    f"Natural identifier column '{key_col}' shifted across rows; "
                    "positional row comparison aborted to avoid mismatching unrelated rows.",
                )

    return True, None


def _compute_record_level_impact(
    *,
    original_df: pd.DataFrame,
    simulated_df: pd.DataFrame,
    before_state: dict[str, Any],
    after_state: dict[str, Any],
    intended_rule: str | None,
    targeted_columns: set[str],
    max_row_impact: int,
) -> tuple[dict[str, Any], str | None]:
    aligned, alignment_warning = _keys_aligned(original_df, simulated_df, targeted_columns)
    if not aligned:
        return _empty_record_impact(max_row_impact), alignment_warning

    before_invalid = before_state["dq_eval"]["invalid_row_mask"]
    after_invalid = after_state["dq_eval"]["invalid_row_mask"]
    before_row_rules = before_state["row_rules_map"]
    after_row_rules = after_state["row_rules_map"]

    resolved_rows: list[dict[str, Any]] = []
    remaining_rows: list[dict[str, Any]] = []
    new_issue_rows: list[dict[str, Any]] = []
    deteriorated_rows: list[dict[str, Any]] = []
    unaffected_rows: list[dict[str, Any]] = []

    counts = {
        "resolved": 0,
        "remaining": 0,
        "new_issue": 0,
        "deteriorated": 0,
        "unaffected": 0,
    }
    truncated = False
    total_rows = len(original_df)

    def _append_bounded(bucket: list[dict[str, Any]], key: str, item: dict[str, Any]) -> None:
        nonlocal truncated
        counts[key] += 1
        if len(bucket) < max_row_impact:
            bucket.append(item)
        else:
            truncated = True

    for row_idx in range(total_rows):
        b_rules = before_row_rules.get(row_idx, set())
        a_rules = after_row_rules.get(row_idx, set())
        b_valid = (not before_invalid[row_idx]) and (len(b_rules) == 0)
        a_valid = (not after_invalid[row_idx]) and (len(a_rules) == 0)
        added_rules = sorted(a_rules - b_rules)

        row_meta = {
            "row_number": int(row_idx),
            "row_identifier": _row_identifier(original_df.iloc[row_idx]),
            "before_rules": sorted(b_rules),
            "after_rules": sorted(a_rules),
            "before_valid": bool(b_valid),
            "after_valid": bool(a_valid),
        }

        if intended_rule and (intended_rule in b_rules) and (intended_rule not in a_rules):
            _append_bounded(resolved_rows, "resolved", row_meta)

        if intended_rule and (intended_rule in a_rules):
            _append_bounded(remaining_rows, "remaining", row_meta)

        if added_rules:
            _append_bounded(
                new_issue_rows,
                "new_issue",
                {**row_meta, "new_rules": added_rules},
            )

        row_deteriorated = (
            (not before_invalid[row_idx] and after_invalid[row_idx])
            or bool(added_rules)
            or (len(a_rules) > len(b_rules))
        )
        if row_deteriorated:
            _append_bounded(
                deteriorated_rows,
                "deteriorated",
                {**row_meta, "new_rules": added_rules},
            )

        if (b_rules == a_rules) and (before_invalid[row_idx] == after_invalid[row_idx]):
            _append_bounded(unaffected_rows, "unaffected", row_meta)

    return {
        "comparison_available": True,
        "total_evaluated_rows": int(total_rows),
        "resolved_count": counts["resolved"],
        "remaining_count": counts["remaining"],
        "new_issue_count": counts["new_issue"],
        "deteriorated_count": counts["deteriorated"],
        "unaffected_count": counts["unaffected"],
        "resolved_rows": resolved_rows,
        "remaining_rows": remaining_rows,
        "new_issue_rows": new_issue_rows,
        "deteriorated_rows": deteriorated_rows,
        "unaffected_rows": unaffected_rows,
        "truncated": truncated,
        "max_row_impact": int(max_row_impact),
    }, None


def _build_risk_assessment(
    *,
    recommendation_severity: str,
    recommendation_risk_level: str,
    validation_status: str,
    regression_detected: bool,
    valid_records_degraded: bool,
    rationale: list[str],
) -> dict[str, Any]:
    if validation_status == "validation_failed":
        validation_risk = "high"
    elif validation_status in {
        "validation_passed_with_warnings",
        "validation_inconclusive",
        "source_artifact_unavailable",
        "preview_not_previewable",
    }:
        validation_risk = "medium"
    else:
        validation_risk = "low"

    return {
        "recommendation_severity": recommendation_severity,
        "recommendation_risk_level": recommendation_risk_level,
        "validation_risk_level": validation_risk,
        "safe_for_future_remediation_candidate": validation_status in {
            "validation_passed",
            "validation_passed_with_warnings",
        },
        "regression_detected": regression_detected,
        "valid_records_degraded": valid_records_degraded,
        "rationale": rationale,
    }


def validate_preview_impact(
    *,
    preview: dict[str, Any],
    original_df: pd.DataFrame | None = None,
    simulated_df: pd.DataFrame | None = None,
    plan: dict[str, Any] | None = None,
    intended_rule: str | None = None,
    max_row_impact: int = DEFAULT_MAX_ROW_IMPACT,
) -> dict[str, Any]:
    """Independently validate before/after preview states against DataPilot quality rules."""
    if not preview or not isinstance(preview, dict):
        raise ValueError("A Phase 8.2 preview dictionary is required.")

    preview_id = str(preview.get("preview_id") or "")
    plan_id = str(preview.get("plan_id") or (plan or {}).get("plan_id") or "")
    approval_id = str(preview.get("approval_id") or (plan or {}).get("approval_id") or "")
    recommendation_id = str(
        preview.get("recommendation_id") or (plan or {}).get("recommendation_id") or ""
    )
    run_id = preview.get("run_id") or (plan or {}).get("run_id")
    dataset = str(preview.get("dataset") or (plan or {}).get("dataset") or "unknown")
    schema = str(preview.get("schema") or (plan or {}).get("schema") or "unknown")
    created_at = str(preview.get("created_at") or (plan or {}).get("created_at") or "")

    rec_severity = str((plan or {}).get("severity") or "medium").strip().lower()
    rec_risk_level = str((plan or {}).get("risk_level") or "medium").strip().lower()

    resolved_intended_rule = (
        intended_rule
        or (plan or {}).get("rule_name")
        or preview.get("rule_name")
    )
    if isinstance(resolved_intended_rule, str):
        resolved_intended_rule = resolved_intended_rule.strip() or None

    targeted_cols: set[str] = set()
    for col in (plan or {}).get("affected_columns") or preview.get("affected_columns") or []:
        cleaned = str(col).strip()
        if cleaned:
            targeted_cols.add(cleaned)

    warnings = _dedup_warnings(preview.get("warnings"))
    preview_status = str(preview.get("preview_status") or "")
    source_available = bool(preview.get("source_artifact_available"))

    # Handle non-simulatable / unavailable previews immediately without guessing metrics
    if preview_status == "source_artifact_unavailable" or not source_available:
        warnings = _dedup_warnings(
            warnings,
            ["After-metrics and impact deltas are null because the source artifact is unavailable."],
        )
        before_m = (
            _evaluate_dataframe_state(original_df, dataset_name=dataset)["metrics"]
            if original_df is not None
            else _unavailable_metrics()
        )
        after_m = _unavailable_metrics()
        deltas = {
            "quality_score_delta": None,
            "valid_records_delta": None,
            "invalid_records_delta": None,
            "missing_value_delta": None,
            "duplicate_count_delta": None,
            "resolved_issue_count": 0,
            "remaining_issue_count": 0,
            "new_issue_count": 0,
            "worsened_issue_count": 0,
            "unchanged_issue_count": 0,
        }
        status = "source_artifact_unavailable"
        rationale = ["Source artifact is unavailable; dry-run validation cannot verify impact."]
        return {
            "validation_id": _deterministic_validation_id(
                preview_id=preview_id,
                plan_id=plan_id,
                approval_id=approval_id,
                validation_status=status,
                before_score=before_m.get("quality_score"),
                after_score=None,
            ),
            "preview_id": preview_id,
            "plan_id": plan_id,
            "approval_id": approval_id,
            "recommendation_id": recommendation_id,
            "run_id": run_id,
            "dataset": dataset,
            "schema": schema,
            "validation_status": status,
            "before_metrics": before_m,
            "after_metrics": after_m,
            "metric_deltas": deltas,
            "resolved_issues": [],
            "remaining_issues": [],
            "new_issues": [],
            "worsened_issues": [],
            "unchanged_issues": [],
            "record_level_impact": _empty_record_impact(max_row_impact),
            "risk_assessment": _build_risk_assessment(
                recommendation_severity=rec_severity,
                recommendation_risk_level=rec_risk_level,
                validation_status=status,
                regression_detected=False,
                valid_records_degraded=False,
                rationale=rationale,
            ),
            "warnings": warnings,
            "execution_allowed": False,
            "source_modified": False,
            "created_at": created_at,
        }

    if preview_status == "not_previewable":
        before_m = (
            _evaluate_dataframe_state(original_df, dataset_name=dataset)["metrics"]
            if original_df is not None
            else _unavailable_metrics()
        )
        warnings = _dedup_warnings(
            warnings,
            [
                "Preview contains only non-previewable actions; after-metrics and deltas are null "
                "and the preview cannot be marked as passed."
            ],
        )
        status = "preview_not_previewable"
        deltas = {
            "quality_score_delta": None,
            "valid_records_delta": None,
            "invalid_records_delta": None,
            "missing_value_delta": None,
            "duplicate_count_delta": None,
            "resolved_issue_count": 0,
            "remaining_issue_count": 0,
            "new_issue_count": 0,
            "worsened_issue_count": 0,
            "unchanged_issue_count": 0,
        }
        rationale = [
            "Proposed actions require external domain reconciliation and cannot be deterministically simulated."
        ]
        return {
            "validation_id": _deterministic_validation_id(
                preview_id=preview_id,
                plan_id=plan_id,
                approval_id=approval_id,
                validation_status=status,
                before_score=before_m.get("quality_score"),
                after_score=None,
            ),
            "preview_id": preview_id,
            "plan_id": plan_id,
            "approval_id": approval_id,
            "recommendation_id": recommendation_id,
            "run_id": run_id,
            "dataset": dataset,
            "schema": schema,
            "validation_status": status,
            "before_metrics": before_m,
            "after_metrics": _unavailable_metrics(),
            "metric_deltas": deltas,
            "resolved_issues": [],
            "remaining_issues": [],
            "new_issues": [],
            "worsened_issues": [],
            "unchanged_issues": [],
            "record_level_impact": _empty_record_impact(max_row_impact),
            "risk_assessment": _build_risk_assessment(
                recommendation_severity=rec_severity,
                recommendation_risk_level=rec_risk_level,
                validation_status=status,
                regression_detected=False,
                valid_records_degraded=False,
                rationale=rationale,
            ),
            "warnings": warnings,
            "execution_allowed": False,
            "source_modified": False,
            "created_at": created_at,
        }

    if preview_status == "preview_failed" or original_df is None or simulated_df is None:
        before_m = (
            _evaluate_dataframe_state(original_df, dataset_name=dataset)["metrics"]
            if original_df is not None
            else _unavailable_metrics()
        )
        warnings = _dedup_warnings(
            warnings,
            [
                "Required before/after DataFrame states or successful preview evidence are missing; "
                "metrics could not be reliably validated."
            ],
        )
        status = "validation_inconclusive"
        deltas = {
            "quality_score_delta": None,
            "valid_records_delta": None,
            "invalid_records_delta": None,
            "missing_value_delta": None,
            "duplicate_count_delta": None,
            "resolved_issue_count": 0,
            "remaining_issue_count": 0,
            "new_issue_count": 0,
            "worsened_issue_count": 0,
            "unchanged_issue_count": 0,
        }
        rationale = ["Validation evidence is missing or preview execution failed."]
        return {
            "validation_id": _deterministic_validation_id(
                preview_id=preview_id,
                plan_id=plan_id,
                approval_id=approval_id,
                validation_status=status,
                before_score=before_m.get("quality_score"),
                after_score=None,
            ),
            "preview_id": preview_id,
            "plan_id": plan_id,
            "approval_id": approval_id,
            "recommendation_id": recommendation_id,
            "run_id": run_id,
            "dataset": dataset,
            "schema": schema,
            "validation_status": status,
            "before_metrics": before_m,
            "after_metrics": _unavailable_metrics(),
            "metric_deltas": deltas,
            "resolved_issues": [],
            "remaining_issues": [],
            "new_issues": [],
            "worsened_issues": [],
            "unchanged_issues": [],
            "record_level_impact": _empty_record_impact(max_row_impact),
            "risk_assessment": _build_risk_assessment(
                recommendation_severity=rec_severity,
                recommendation_risk_level=rec_risk_level,
                validation_status=status,
                regression_detected=False,
                valid_records_degraded=False,
                rationale=rationale,
            ),
            "warnings": warnings,
            "execution_allowed": False,
            "source_modified": False,
            "created_at": created_at,
        }

    # Evaluate both DataFrames independently using existing Phase 6/7 quality & RCA logic
    before_state = _evaluate_dataframe_state(
        original_df,
        dataset_name=dataset,
        expected_schema=schema if schema != "unknown" else None,
    )
    after_state = _evaluate_dataframe_state(
        simulated_df,
        dataset_name=dataset,
        expected_schema=schema if schema != "unknown" else None,
    )

    before_m = before_state["metrics"]
    after_m = after_state["metrics"]

    schema_changed = before_m["schema"] != after_m["schema"]
    if schema_changed:
        warnings = _dedup_warnings(
            warnings,
            [
                f"Detected schema changed between before ('{before_m['schema']}') and "
                f"after ('{after_m['schema']}'); quality deltas returned as null."
            ],
        )

    deltas = {
        "quality_score_delta": (
            None
            if schema_changed
            else round(float(after_m["quality_score"]) - float(before_m["quality_score"]), 2)
        ),
        "valid_records_delta": (
            None
            if schema_changed
            else int(after_m["valid_records"]) - int(before_m["valid_records"])
        ),
        "invalid_records_delta": (
            None
            if schema_changed
            else int(after_m["invalid_records"]) - int(before_m["invalid_records"])
        ),
        "missing_value_delta": (
            int(after_m["missing_value_count"]) - int(before_m["missing_value_count"])
        ),
        "duplicate_count_delta": (
            None
            if schema_changed
            else int(after_m["duplicate_count"]) - int(before_m["duplicate_count"])
        ),
    }

    classified = _classify_rule_changes(
        before_state["active_rules"],
        after_state["active_rules"],
    )
    resolved_issues = classified["resolved_issues"]
    remaining_issues = classified["remaining_issues"]
    unchanged_issues = classified["unchanged_issues"]
    new_issues = classified["new_issues"]
    worsened_issues = classified["worsened_issues"]

    deltas["resolved_issue_count"] = len(resolved_issues)
    deltas["remaining_issue_count"] = len(remaining_issues)
    deltas["new_issue_count"] = len(new_issues)
    deltas["worsened_issue_count"] = len(worsened_issues)
    deltas["unchanged_issue_count"] = len(unchanged_issues)

    record_impact, alignment_warning = _compute_record_level_impact(
        original_df=original_df,
        simulated_df=simulated_df,
        before_state=before_state,
        after_state=after_state,
        intended_rule=resolved_intended_rule,
        targeted_columns=targeted_cols,
        max_row_impact=max_row_impact,
    )
    if alignment_warning:
        warnings = _dedup_warnings(warnings, [alignment_warning])

    # Determine validation outcome strictly from validation evidence
    rationale: list[str] = []
    valid_records_degraded = (
        (deltas["invalid_records_delta"] is not None and deltas["invalid_records_delta"] > 0)
        or (deltas["valid_records_delta"] is not None and deltas["valid_records_delta"] < 0)
        or record_impact["deteriorated_count"] > 0
    )
    regression_detected = (
        len(new_issues) > 0
        or len(worsened_issues) > 0
        or valid_records_degraded
        or schema_changed
    )

    before_intended_count = (
        (before_state["active_rules"].get(resolved_intended_rule) or {}).get("count", 0)
        if resolved_intended_rule
        else 0
    )
    after_intended_count = (
        (after_state["active_rules"].get(resolved_intended_rule) or {}).get("count", 0)
        if resolved_intended_rule
        else 0
    )

    if len(original_df) == 0:
        validation_status = "validation_inconclusive"
        warnings = _dedup_warnings(
            warnings,
            ["Dataset has 0 records; remediation impact cannot be verified."],
        )
        rationale.append("Dataset contains zero records.")
    elif not resolved_intended_rule:
        validation_status = "validation_inconclusive"
        warnings = _dedup_warnings(
            warnings,
            ["Intended rule metadata is missing; cannot verify whether the target issue was resolved."],
        )
        rationale.append("Intended target rule is unspecified.")
    elif before_m["schema"].startswith("partial_") or before_m["schema"] == "generic":
        validation_status = "validation_inconclusive"
        warnings = _dedup_warnings(
            warnings,
            [
                f"Schema profile '{before_m['schema']}' lacks verified domain validation rules; "
                "validation impact is inconclusive."
            ],
        )
        rationale.append(f"Schema '{before_m['schema']}' lacks domain validation contracts.")
    elif regression_detected:
        validation_status = "validation_failed"
        if new_issues:
            rationale.append(
                f"Preview introduced {len(new_issues)} new validation rule issue(s)."
            )
        if worsened_issues:
            rationale.append(
                f"Preview worsened {len(worsened_issues)} existing validation rule issue(s)."
            )
        if valid_records_degraded:
            rationale.append(
                "One or more previously valid records became invalid or deteriorated after preview."
            )
        if schema_changed:
            rationale.append("Simulated dataset altered detected schema compatibility.")
    elif before_intended_count == 0 and not alignment_warning:
        validation_status = "validation_inconclusive"
        warnings = _dedup_warnings(
            warnings,
            [
                f"Source dataset exhibited 0 active violations for intended rule '{resolved_intended_rule}'; "
                "remediation resolution cannot be verified."
            ],
        )
        rationale.append(
            f"No active '{resolved_intended_rule}' violation was found in the source dataset."
        )
    elif alignment_warning:
        validation_status = "validation_inconclusive"
        rationale.append(alignment_warning)
    elif after_intended_count > 0:
        validation_status = "validation_failed"
        if after_intended_count < before_intended_count:
            msg = (
                f"Intended rule '{resolved_intended_rule}' improved from {before_intended_count} "
                f"to {after_intended_count} violation(s), but {after_intended_count} violation(s) remain unfixed."
            )
        else:
            msg = (
                f"Intended rule '{resolved_intended_rule}' was not resolved "
                f"({before_intended_count} before -> {after_intended_count} after)."
            )
        warnings = _dedup_warnings(warnings, [msg])
        rationale.append(msg)
    elif len(remaining_issues) > 0 or len(unchanged_issues) > 0:
        validation_status = "validation_passed_with_warnings"
        other_count = len(remaining_issues) + len(unchanged_issues)
        rationale.append(
            f"Intended rule '{resolved_intended_rule}' was completely resolved with 0 new regressions; "
            f"{other_count} unrelated pre-existing rule issue(s) remain."
        )
    else:
        validation_status = "validation_passed"
        rationale.append(
            f"Intended rule '{resolved_intended_rule}' was completely resolved cleanly with 0 remaining, "
            "new, or worsened issues."
        )

    risk_assessment = _build_risk_assessment(
        recommendation_severity=rec_severity,
        recommendation_risk_level=rec_risk_level,
        validation_status=validation_status,
        regression_detected=regression_detected,
        valid_records_degraded=valid_records_degraded,
        rationale=rationale,
    )

    validation_id = _deterministic_validation_id(
        preview_id=preview_id,
        plan_id=plan_id,
        approval_id=approval_id,
        validation_status=validation_status,
        before_score=before_m.get("quality_score"),
        after_score=after_m.get("quality_score"),
    )

    return _json_safe({
        "validation_id": validation_id,
        "preview_id": preview_id,
        "plan_id": plan_id,
        "approval_id": approval_id,
        "recommendation_id": recommendation_id,
        "run_id": run_id,
        "dataset": dataset,
        "schema": schema,
        "validation_status": validation_status,
        "before_metrics": before_m,
        "after_metrics": after_m,
        "metric_deltas": deltas,
        "resolved_issues": resolved_issues,
        "remaining_issues": remaining_issues,
        "new_issues": new_issues,
        "worsened_issues": worsened_issues,
        "unchanged_issues": unchanged_issues,
        "record_level_impact": record_impact,
        "risk_assessment": risk_assessment,
        "warnings": warnings,
        "execution_allowed": False,
        "source_modified": False,
        "created_at": created_at,
    })


def generate_remediation_validation(
    approval_id: str,
    *,
    requested_by: str | None = None,
    max_changed_rows: int = DEFAULT_MAX_CHANGED_ROWS,
    max_changed_cells: int = DEFAULT_MAX_CHANGED_CELLS,
    max_preview_records: int = DEFAULT_MAX_PREVIEW_RECORDS,
    max_row_impact: int = DEFAULT_MAX_ROW_IMPACT,
) -> dict[str, Any]:
    """Generate a fresh Phase 8.1 plan + Phase 8.2 preview and run read-only impact validation."""
    bundle = remediation_preview.generate_remediation_preview_bundle(
        approval_id,
        requested_by=requested_by,
        max_changed_rows=max_changed_rows,
        max_changed_cells=max_changed_cells,
        max_preview_records=max_preview_records,
    )
    return validate_preview_impact(
        preview=bundle["preview"],
        original_df=bundle["original_df"],
        simulated_df=bundle["simulated_df"],
        plan=bundle["plan"],
        max_row_impact=max_row_impact,
    )
