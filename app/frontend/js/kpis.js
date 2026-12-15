function _unavailableKpi(label, response, baseSubtitle) {
  if (!response) {
    return { label, value: null, displayValue: "Unavailable", subtitle: "Endpoint not queried", tone: "neutral", state: "unavailable" };
  }
  if (response.kind === "auth") {
    return { label, value: null, displayValue: "Sign In Required", subtitle: `${baseSubtitle} (401)`, tone: "neutral", state: "auth" };
  }
  if (response.kind === "forbidden") {
    return { label, value: null, displayValue: "Restricted", subtitle: `${baseSubtitle} (403 Forbidden)`, tone: "warning", state: "forbidden" };
  }
  return { label, value: null, displayValue: "Unavailable", subtitle: response.message || baseSubtitle, tone: "danger", state: "error" };
}

export function buildExecutiveKpis({
  summaryRes,
  execRes,
  recApprovalsPendingRes,
  planApprovalsApprovedRes,
  executionsCompletedRes,
}) {
  const kpis = [];

  // 1. Total DataOps Runs
  if (summaryRes?.ok && summaryRes.data) {
    kpis.push({
      key: "total_runs",
      label: "Total DataOps Runs",
      value: summaryRes.data.total_runs ?? 0,
      displayValue: String(summaryRes.data.total_runs ?? 0),
      subtitle: "Pipeline runs persisted in DataOpsRun",
      tone: "accent",
      state: "ok",
    });
  } else {
    kpis.push({ key: "total_runs", ..._unavailableKpi("Total DataOps Runs", summaryRes, "DataOps summary") });
  }

  // 2. Completed Runs
  if (summaryRes?.ok && summaryRes.data) {
    const rate = summaryRes.data.success_rate ?? 0;
    kpis.push({
      key: "completed_runs",
      label: "Completed Runs",
      value: summaryRes.data.completed_runs ?? 0,
      displayValue: String(summaryRes.data.completed_runs ?? 0),
      subtitle: `Pipeline success rate: ${rate}%`,
      tone: "success",
      state: "ok",
    });
  } else {
    kpis.push({ key: "completed_runs", ..._unavailableKpi("Completed Runs", summaryRes, "DataOps summary") });
  }

  // 3. Failed Runs
  if (summaryRes?.ok && summaryRes.data) {
    const running = summaryRes.data.running_runs ?? 0;
    kpis.push({
      key: "failed_runs",
      label: "Failed Runs",
      value: summaryRes.data.failed_runs ?? 0,
      displayValue: String(summaryRes.data.failed_runs ?? 0),
      subtitle: `Currently running pipelines: ${running}`,
      tone: (summaryRes.data.failed_runs ?? 0) > 0 ? "danger" : "neutral",
      state: "ok",
    });
  } else {
    kpis.push({ key: "failed_runs", ..._unavailableKpi("Failed Runs", summaryRes, "DataOps summary") });
  }

  // 4. Average Data Quality Score (valid rows / total rows from QualityRun)
  if (execRes?.ok && execRes.data?.quality_overview) {
    const q = execRes.data.quality_overview;
    const hasQualityRuns = (q.total_quality_runs ?? 0) > 0;
    kpis.push({
      key: "avg_quality_score",
      label: "Average Data Quality Score",
      value: hasQualityRuns ? q.average_quality_score : null,
      displayValue: hasQualityRuns ? `${Number(q.average_quality_score).toFixed(2)}%` : "No runs",
      subtitle: hasQualityRuns
        ? `Valid / total rows across ${q.total_quality_runs} quality run(s)`
        : "No quality validation runs recorded yet",
      tone: hasQualityRuns ? (q.average_quality_score >= 85 ? "success" : "warning") : "neutral",
      state: "ok",
    });
  } else {
    kpis.push({ key: "avg_quality_score", ..._unavailableKpi("Average Data Quality Score", execRes, "Quality analytics") });
  }

  // 5. Total Root Cause Findings
  if (execRes?.ok && execRes.data?.root_cause_overview) {
    const rc = execRes.data.root_cause_overview;
    kpis.push({
      key: "total_root_cause_findings",
      label: "Total Root Cause Findings",
      value: rc.total_root_cause_findings ?? 0,
      displayValue: String(rc.total_root_cause_findings ?? 0),
      subtitle: `Across ${rc.total_analyzed_runs ?? 0} analyzed completed run(s)`,
      tone: (rc.total_root_cause_findings ?? 0) > 0 ? "warning" : "success",
      state: "ok",
    });
  } else {
    kpis.push({ key: "total_root_cause_findings", ..._unavailableKpi("Total Root Cause Findings", execRes, "Root cause summary") });
  }

  // 6. Pending Recommendation Approvals (Phase 7.4 workflow ONLY)
  if (recApprovalsPendingRes?.ok && recApprovalsPendingRes.data) {
    const total = recApprovalsPendingRes.data.total ?? 0;
    kpis.push({
      key: "pending_rec_approvals",
      label: "Pending Recommendation Approvals",
      value: total,
      displayValue: String(total),
      subtitle: "Phase 7.4 queue awaiting reviewer triage",
      tone: total > 0 ? "warning" : "neutral",
      state: "ok",
    });
  } else {
    kpis.push({
      key: "pending_rec_approvals",
      ..._unavailableKpi("Pending Recommendation Approvals", recApprovalsPendingRes, "Phase 7.4 approvals"),
    });
  }

  // 7. Approved Remediation Plans (Phase 8.4 workflow ONLY)
  if (planApprovalsApprovedRes?.ok && planApprovalsApprovedRes.data) {
    const total = planApprovalsApprovedRes.data.total ?? 0;
    kpis.push({
      key: "approved_remediation_plans",
      label: "Approved Remediation Plans",
      value: total,
      displayValue: String(total),
      subtitle: "Phase 8.4 human-signed staging proposals",
      tone: "accent",
      state: "ok",
    });
  } else {
    kpis.push({
      key: "approved_remediation_plans",
      ..._unavailableKpi("Approved Remediation Plans", planApprovalsApprovedRes, "Phase 8.4 approvals"),
    });
  }

  // 8. Completed Remediation Executions (Phase 8.5 execution_status == 'completed' ONLY)
  if (executionsCompletedRes?.ok && executionsCompletedRes.data) {
    const total = executionsCompletedRes.data.total ?? 0;
    kpis.push({
      key: "completed_executions",
      label: "Completed Remediation Executions",
      value: total,
      displayValue: String(total),
      subtitle: "Phase 8.5 verified staging outputs only",
      tone: "success",
      state: "ok",
    });
  } else {
    kpis.push({
      key: "completed_executions",
      ..._unavailableKpi("Completed Remediation Executions", executionsCompletedRes, "Phase 8.5 executions"),
    });
  }

  return kpis;
}

export function buildPipelineExecutionTrend(historyItems) {
  if (!Array.isArray(historyItems) || !historyItems.length) return [];
  const buckets = new Map();

  for (const row of historyItems) {
    const rawDate = row.started_at || row.completed_at;
    const period = typeof rawDate === "string" && rawDate.length >= 10 ? rawDate.slice(0, 10) : "unknown";
    if (!buckets.has(period)) {
      buckets.set(period, { period, completed: 0, failed: 0, running: 0, total: 0 });
    }
    const bucket = buckets.get(period);
    bucket.total += 1;
    if (row.status === "completed") bucket.completed += 1;
    else if (row.status === "failed") bucket.failed += 1;
    else if (row.status === "running") bucket.running += 1;
  }

  return Array.from(buckets.values()).sort((a, b) => a.period.localeCompare(b.period));
}

export function buildExecutionStatusBreakdown(executionItems) {
  const counts = { completed: 0, failed: 0, running: 0, pending: 0, discarded: 0 };
  const lifecycle = {
    available: 0,
    archived: 0,
    discarded: 0,
    missing: 0,
    corrupted: 0,
    manual_review_required: 0,
  };
  if (!Array.isArray(executionItems)) {
    return { counts, lifecycle };
  }
  for (const item of executionItems) {
    const st = item.execution_status;
    if (st && Object.prototype.hasOwnProperty.call(counts, st)) {
      counts[st] += 1;
    }
    const lc = item.artifact_lifecycle_status;
    if (lc && Object.prototype.hasOwnProperty.call(lifecycle, lc)) {
      lifecycle[lc] += 1;
    }
  }
  return { counts, lifecycle };
}

export function buildPlatformHealth({
  healthRes,
  dbHealthRes,
  summaryRes,
  latestSuccessRes,
  latestFailedRes,
}) {
  const apiUp = Boolean(healthRes?.ok);
  const dbConnected = Boolean(dbHealthRes?.ok && dbHealthRes.data?.status === "connected");

  const summaryData = summaryRes?.ok ? summaryRes.data : null;
  let pipelineLabel = "Unavailable";
  let pipelineTone = "neutral";
  if (summaryData) {
    if ((summaryData.running_runs ?? 0) > 0) {
      pipelineLabel = `Active (${summaryData.running_runs} running)`;
      pipelineTone = "info";
    } else if ((summaryData.total_runs ?? 0) === 0) {
      pipelineLabel = "Idle (0 runs recorded)";
      pipelineTone = "neutral";
    } else if ((summaryData.failed_runs ?? 0) > 0 && (summaryData.success_rate ?? 0) < 50) {
      pipelineLabel = `Degraded (${summaryData.success_rate}% success)`;
      pipelineTone = "warn";
    } else {
      pipelineLabel = `Operational (${summaryData.success_rate}% success)`;
      pipelineTone = "success";
    }
  }

  const latestSuccess = latestSuccessRes?.ok && latestSuccessRes.data?.history?.length
    ? latestSuccessRes.data.history[0]
    : null;
  const latestFailed = latestFailedRes?.ok && latestFailedRes.data?.history?.length
    ? latestFailedRes.data.history[0]
    : null;

  return {
    apiUp,
    apiMessage: apiUp
      ? `${healthRes.data?.application || "DataPilot AI"} (${healthRes.data?.status || "healthy"})`
      : healthRes?.message || "API Unreachable",
    dbState: dbHealthRes?.ok ? (dbConnected ? "connected" : "unknown") : dbHealthRes?.status === 503 ? "failed" : "unavailable",
    dbMessage: dbConnected
      ? `${dbHealthRes.data?.database || "PostgreSQL"} Connected`
      : dbHealthRes?.message || "Database health unavailable",
    pipelineLabel,
    pipelineTone,
    latestSuccess,
    latestFailed,
  };
}

export function formatIsoDate(iso) {
  if (!iso || typeof iso !== "string") return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function formatDurationMs(ms) {
  if (ms === null || ms === undefined || Number.isNaN(Number(ms))) {
    return "Unavailable";
  }
  const num = Number(ms);
  if (num < 0) return "Unavailable";
  return `${num.toFixed(1)} ms`;
}

export function buildMonitoringOverviewKpis({
  monitoringSummaryRes,
  fallbackSummaryRes,
  fallbackMetricsRes,
}) {
  if (monitoringSummaryRes?.ok && monitoringSummaryRes.data) {
    const d = monitoringSummaryRes.data;
    const rate = d.success_rate;
    const avgMs = d.average_duration_ms;
    const latest = d.latest_run;

    return [
      {
        key: "mon_total_runs",
        label: "Total Pipeline Runs",
        value: d.total_runs ?? 0,
        displayValue: String(d.total_runs ?? 0),
        subtitle: `Running now: ${d.running_runs ?? 0}`,
        tone: "accent",
      },
      {
        key: "mon_completed_runs",
        label: "Successful Runs",
        value: d.completed_runs ?? 0,
        displayValue: String(d.completed_runs ?? 0),
        subtitle: `Eligible finished denominator: ${d.eligible_finished_runs ?? 0}`,
        tone: "success",
      },
      {
        key: "mon_failed_runs",
        label: "Failed Runs",
        value: d.failed_runs ?? 0,
        displayValue: String(d.failed_runs ?? 0),
        subtitle: d.failure_rate !== null && d.failure_rate !== undefined
          ? `Failure rate: ${d.failure_rate}%`
          : "No completed or failed runs yet",
        tone: (d.failed_runs ?? 0) > 0 ? "danger" : "neutral",
      },
      {
        key: "mon_success_rate",
        label: "Pipeline Success Rate",
        value: rate,
        displayValue: rate !== null && rate !== undefined ? `${rate}%` : "No finished runs",
        subtitle: "Completed / (Completed + Failed)",
        tone: rate === null || rate === undefined ? "neutral" : rate >= 80 ? "success" : "warning",
      },
      {
        key: "mon_avg_duration",
        label: "Avg Execution Duration",
        value: avgMs,
        displayValue: formatDurationMs(avgMs),
        subtitle: d.duration_eligible_runs > 0
          ? `Across ${d.duration_eligible_runs} timed run(s)`
          : "No runs with complete start & end timestamps",
        tone: "neutral",
      },
      {
        key: "mon_latest_run",
        label: "Latest Pipeline Run",
        value: latest ? latest.started_at : null,
        displayValue: latest ? formatIsoDate(latest.started_at) : "No runs",
        subtitle: latest ? `${latest.dataset} (${latest.status})` : "No runs recorded",
        tone: latest?.status === "failed" ? "danger" : latest?.status === "completed" ? "success" : "neutral",
      },
    ];
  }

  // Public Phase 9.1 fallback when not signed in with JWT
  const s = fallbackSummaryRes?.ok ? fallbackSummaryRes.data : null;
  const m = fallbackMetricsRes?.ok ? fallbackMetricsRes.data : null;
  const avgFallback = m?.execution_performance?.average_duration_ms;
  const hasFinished = s && (s.completed_runs + s.failed_runs) > 0;

  return [
    {
      key: "mon_total_runs",
      label: "Total Pipeline Runs",
      value: s ? s.total_runs : null,
      displayValue: s ? String(s.total_runs) : "—",
      subtitle: "Public baseline (sign in for full telemetry)",
      tone: "accent",
    },
    {
      key: "mon_completed_runs",
      label: "Successful Runs",
      value: s ? s.completed_runs : null,
      displayValue: s ? String(s.completed_runs) : "—",
      subtitle: "Completed pipelines",
      tone: "success",
    },
    {
      key: "mon_failed_runs",
      label: "Failed Runs",
      value: s ? s.failed_runs : null,
      displayValue: s ? String(s.failed_runs) : "—",
      subtitle: `Running pipelines: ${s ? s.running_runs : 0}`,
      tone: s && s.failed_runs > 0 ? "danger" : "neutral",
    },
    {
      key: "mon_success_rate",
      label: "Pipeline Success Rate",
      value: hasFinished ? s.success_rate : null,
      displayValue: hasFinished ? `${s.success_rate}%` : "No finished runs",
      subtitle: "Completed / (Completed + Failed)",
      tone: hasFinished ? (s.success_rate >= 80 ? "success" : "warning") : "neutral",
    },
    {
      key: "mon_avg_duration",
      label: "Avg Execution Duration",
      value: m?.execution_performance?.average_completed_duration_ms ?? null,
      displayValue: avgFallback !== null && avgFallback !== undefined && (s?.completed_runs ?? 0) > 0
        ? formatDurationMs(avgFallback)
        : "Unavailable",
      subtitle: "Completed pipeline average",
      tone: "neutral",
    },
    {
      key: "mon_latest_run",
      label: "Latest Pipeline Run",
      value: null,
      displayValue: "Sign In Required",
      subtitle: "JWT required for /dataops/monitoring/summary",
      tone: "neutral",
    },
  ];
}

export function buildJobOverviewKpis(jobsRes) {
  if (!jobsRes?.ok || !jobsRes.data?.overview) {
    const sub = jobsRes?.kind === "auth"
      ? "Sign In Required (401)"
      : jobsRes?.kind === "forbidden"
        ? "Restricted (403)"
        : jobsRes?.message || "Unavailable";
    return [
      { key: "total_jobs", label: "Total Jobs", value: null, displayValue: jobsRes?.kind === "auth" ? "Sign In Required" : "Unavailable", subtitle: sub, tone: "neutral" },
      { key: "queued_jobs", label: "Queued Jobs", value: null, displayValue: "—", subtitle: "Pending queue", tone: "neutral" },
      { key: "running_jobs", label: "Running Jobs", value: null, displayValue: "—", subtitle: "Active worker leases", tone: "neutral" },
      { key: "completed_jobs", label: "Completed Jobs", value: null, displayValue: "—", subtitle: "Succeeded", tone: "neutral" },
      { key: "failed_jobs", label: "Failed Jobs", value: null, displayValue: "—", subtitle: "Terminal failures", tone: "neutral" },
      { key: "retry_wait_jobs", label: "Retry Waiting Jobs", value: null, displayValue: "—", subtitle: "Exponential backoff queue", tone: "neutral" },
    ];
  }

  const ov = jobsRes.data.overview;
  return [
    { key: "total_jobs", label: "Total Jobs", value: ov.total_jobs ?? 0, displayValue: String(ov.total_jobs ?? 0), subtitle: `Scheduled: ${ov.scheduled_jobs ?? 0} · Cancelled: ${ov.cancelled_jobs ?? 0}`, tone: "accent" },
    { key: "queued_jobs", label: "Queued Jobs", value: ov.queued_jobs ?? 0, displayValue: String(ov.queued_jobs ?? 0), subtitle: "Ready for worker claim", tone: "neutral" },
    { key: "running_jobs", label: "Running Jobs", value: ov.running_jobs ?? 0, displayValue: String(ov.running_jobs ?? 0), subtitle: "Leased to active workers", tone: (ov.running_jobs ?? 0) > 0 ? "info" : "neutral" },
    { key: "completed_jobs", label: "Completed Jobs", value: ov.completed_jobs ?? 0, displayValue: String(ov.completed_jobs ?? 0), subtitle: "Pipeline verified complete", tone: "success" },
    { key: "failed_jobs", label: "Failed Jobs", value: ov.failed_jobs ?? 0, displayValue: String(ov.failed_jobs ?? 0), subtitle: "Exhausted / permanent failure", tone: (ov.failed_jobs ?? 0) > 0 ? "danger" : "neutral" },
    { key: "retry_wait_jobs", label: "Retry Waiting Jobs", value: ov.retry_wait_jobs ?? 0, displayValue: String(ov.retry_wait_jobs ?? 0), subtitle: "Transient retry backoff", tone: (ov.retry_wait_jobs ?? 0) > 0 ? "warning" : "neutral" },
  ];
}

export function buildNotificationOverviewKpis(summaryRes) {
  if (!summaryRes?.ok || !summaryRes.data) {
    const isAuth = summaryRes?.kind === "auth";
    const sub = isAuth ? "Sign In Required (401)" : summaryRes?.message || "Unavailable";
    return [
      { key: "total_alerts", label: "Total Alerts", value: null, displayValue: isAuth ? "Sign In Required" : "Unavailable", subtitle: sub, tone: "neutral" },
      { key: "unread_alerts", label: "Unread Alerts", value: null, displayValue: "—", subtitle: "Pending triage", tone: "neutral" },
      { key: "critical_alerts", label: "Critical Alerts", value: null, displayValue: "—", subtitle: "Immediate action", tone: "neutral" },
      { key: "high_alerts", label: "High-Severity Alerts", value: null, displayValue: "—", subtitle: "Elevated impact", tone: "neutral" },
      { key: "acknowledged_alerts", label: "Acknowledged Alerts", value: null, displayValue: "—", subtitle: "Under investigation", tone: "neutral" },
      { key: "failed_deliveries", label: "Failed Deliveries", value: null, displayValue: "—", subtitle: "Channel outbox errors", tone: "neutral" },
    ];
  }

  const s = summaryRes.data;
  return [
    { key: "total_alerts", label: "Total Alerts", value: s.total_notifications ?? 0, displayValue: String(s.total_notifications ?? 0), subtitle: `Resolved: ${s.resolved_alerts ?? 0}`, tone: "accent" },
    { key: "unread_alerts", label: "Unread Alerts", value: s.unread_notifications ?? 0, displayValue: String(s.unread_notifications ?? 0), subtitle: `Unack Critical/High: ${s.unacknowledged_critical_high ?? 0}`, tone: (s.unread_notifications ?? 0) > 0 ? "warning" : "neutral" },
    { key: "critical_alerts", label: "Critical Alerts", value: s.critical_alerts ?? 0, displayValue: String(s.critical_alerts ?? 0), subtitle: "Critical severity events", tone: (s.critical_alerts ?? 0) > 0 ? "danger" : "neutral" },
    { key: "high_alerts", label: "High-Severity Alerts", value: s.high_severity_alerts ?? 0, displayValue: String(s.high_severity_alerts ?? 0), subtitle: "High severity events", tone: (s.high_severity_alerts ?? 0) > 0 ? "warning" : "neutral" },
    { key: "acknowledged_alerts", label: "Acknowledged Alerts", value: s.acknowledged_alerts ?? 0, displayValue: String(s.acknowledged_alerts ?? 0), subtitle: "Owned by reviewers", tone: "info" },
    { key: "failed_deliveries", label: "Failed Deliveries", value: s.failed_deliveries ?? 0, displayValue: String(s.failed_deliveries ?? 0), subtitle: "Exhausted external channel deliveries", tone: (s.failed_deliveries ?? 0) > 0 ? "danger" : "success" },
  ];
}

export function formatBytes(bytes) {
  if (bytes === null || bytes === undefined || Number.isNaN(Number(bytes))) return "—";
  const b = Number(bytes);
  if (b < 1024) return `${b} B`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
  if (b < 1024 * 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(2)} MB`;
  return `${(b / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function buildStorageOverviewKpis(summaryRes) {
  if (!summaryRes?.ok || !summaryRes.data) {
    const isAuth = summaryRes?.kind === "auth";
    const sub = isAuth ? "Sign In Required (401)" : summaryRes?.message || "Unavailable";
    return [
      { key: "total_storage", label: "Total Storage Used", value: null, displayValue: isAuth ? "Sign In Required" : "Unavailable", subtitle: sub, tone: "neutral" },
      { key: "registered_artifacts", label: "Registered Artifacts", value: null, displayValue: "—", subtitle: "Registry entries", tone: "neutral" },
      { key: "unregistered_artifacts", label: "Unregistered Artifacts", value: null, displayValue: "—", subtitle: "Legacy files on disk", tone: "neutral" },
      { key: "active_artifacts", label: "Active Artifacts", value: null, displayValue: "—", subtitle: "Active / retained", tone: "neutral" },
      { key: "archived_artifacts", label: "Archived Artifacts", value: null, displayValue: "—", subtitle: "Cold archive", tone: "neutral" },
      { key: "cleanup_eligible", label: "Cleanup Eligible", value: null, displayValue: "—", subtitle: "Expired under policy", tone: "neutral" },
      { key: "missing_artifacts", label: "Missing Artifacts", value: null, displayValue: "—", subtitle: "Absent on disk", tone: "neutral" },
      { key: "corrupted_artifacts", label: "Corrupted Artifacts", value: null, displayValue: "—", subtitle: "Checksum mismatch", tone: "neutral" },
    ];
  }

  const s = summaryRes.data;
  return [
    { key: "total_storage", label: "Total Storage Used", value: s.actual_disk_usage_bytes ?? 0, displayValue: formatBytes(s.actual_disk_usage_bytes ?? 0), subtitle: `Reclaimable: ${formatBytes(s.estimated_reclaimable_bytes ?? 0)}`, tone: "accent" },
    { key: "registered_artifacts", label: "Registered Artifacts", value: s.registered_artifact_count ?? 0, displayValue: String(s.registered_artifact_count ?? 0), subtitle: `On disk: ${s.total_discovered_files ?? 0} file(s)`, tone: "info" },
    { key: "unregistered_artifacts", label: "Unregistered Artifacts", value: s.unregistered_artifact_count ?? 0, displayValue: String(s.unregistered_artifact_count ?? 0), subtitle: "Preserved legacy files", tone: (s.unregistered_artifact_count ?? 0) > 0 ? "warning" : "neutral" },
    { key: "active_artifacts", label: "Active Artifacts", value: s.active_artifact_count ?? 0, displayValue: String(s.active_artifact_count ?? 0), subtitle: "Active & retained files", tone: "success" },
    { key: "archived_artifacts", label: "Archived Artifacts", value: s.archived_artifact_count ?? 0, displayValue: String(s.archived_artifact_count ?? 0), subtitle: "Archive lifecycle", tone: "neutral" },
    { key: "cleanup_eligible", label: "Cleanup Eligible", value: s.cleanup_eligible_count ?? 0, displayValue: String(s.cleanup_eligible_count ?? 0), subtitle: `${formatBytes(s.estimated_reclaimable_bytes ?? 0)} reclaimable`, tone: (s.cleanup_eligible_count ?? 0) > 0 ? "warning" : "neutral" },
    { key: "missing_artifacts", label: "Missing Artifacts", value: s.missing_artifact_count ?? 0, displayValue: String(s.missing_artifact_count ?? 0), subtitle: "Registry without disk file", tone: (s.missing_artifact_count ?? 0) > 0 ? "danger" : "neutral" },
    { key: "corrupted_artifacts", label: "Corrupted Artifacts", value: s.corrupted_artifact_count ?? 0, displayValue: String(s.corrupted_artifact_count ?? 0), subtitle: `Manual review: ${s.manual_review_required_count ?? 0}`, tone: (s.corrupted_artifact_count ?? 0) > 0 ? "danger" : "success" },
  ];
}
