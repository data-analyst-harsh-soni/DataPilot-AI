import { apiGet, escapeHtml, getSessionIdentity, hasSessionToken } from "./apiClient.js";
import {
  renderDonutChart,
  renderEmptyChart,
  renderHorizontalBarChart,
  renderLineTrendChart,
  renderStackedBarChart,
} from "./charts.js";
import {
  buildExecutionStatusBreakdown,
  buildExecutiveKpis,
  buildJobOverviewKpis,
  buildMonitoringOverviewKpis,
  buildNotificationOverviewKpis,
  buildPipelineExecutionTrend,
  buildPlatformHealth,
  buildStorageOverviewKpis,
  formatBytes,
  formatDurationMs,
  formatIsoDate,
} from "./kpis.js";

function _statusBadge(status) {
  const s = String(status || "unknown").toLowerCase();
  if (["completed", "approved", "validation_passed", "available", "verified", "connected", "healthy"].includes(s)) {
    return `<span class="badge badge-success">${escapeHtml(s)}</span>`;
  }
  if (["pending", "running", "validation_passed_with_warnings", "archived", "medium"].includes(s)) {
    return `<span class="badge badge-warn">${escapeHtml(s)}</span>`;
  }
  if (["failed", "rejected", "validation_failed", "corrupted", "missing", "high", "critical"].includes(s)) {
    return `<span class="badge badge-danger">${escapeHtml(s)}</span>`;
  }
  if (["low", "isolated_staging_only"].includes(s)) {
    return `<span class="badge badge-info">${escapeHtml(s)}</span>`;
  }
  return `<span class="badge badge-neutral">${escapeHtml(s)}</span>`;
}

function _renderStateBox(res, fallbackEmpty = "No records found.") {
  if (!res) return `<div class="state-box">${escapeHtml(fallbackEmpty)}</div>`;
  if (!res.ok) {
    if (res.kind === "auth") {
      return `<div class="state-box auth"><strong>Authentication Required (401):</strong> ${escapeHtml(res.message)}</div>`;
    }
    if (res.kind === "forbidden") {
      return `<div class="state-box auth"><strong>Access Restricted (403):</strong> ${escapeHtml(res.message)}</div>`;
    }
    return `<div class="state-box error"><strong>Error (${escapeHtml(res.status || res.kind)}):</strong> ${escapeHtml(res.message)}</div>`;
  }
  return `<div class="state-box">${escapeHtml(fallbackEmpty)}</div>`;
}

export function renderLoadingSkeleton() {
  return `
    <div class="kpi-grid">
      <div class="skeleton"></div>
      <div class="skeleton"></div>
      <div class="skeleton"></div>
      <div class="skeleton"></div>
    </div>
    <div class="charts-grid">
      <div class="skeleton" style="height:240px;"></div>
      <div class="skeleton" style="height:240px;"></div>
    </div>
  `;
}

export function renderErrorBoundary(errMsg) {
  return `<div class="state-box error"><strong>Dashboard Rendering Error:</strong> ${escapeHtml(errMsg)}</div>`;
}

export async function renderOverviewView() {
  const [
    healthRes,
    dbHealthRes,
    summaryRes,
    execRes,
    historyRes,
    latestSuccessRes,
    latestFailedRes,
    intelRes,
    recPendingRes,
    planApprovedRes,
    execListRes,
    execCompletedRes,
  ] = await Promise.all([
    apiGet("/health"),
    apiGet("/health/db"),
    apiGet("/dataops/summary", null, { requiresAuth: true }),
    apiGet("/dataops/analytics/executive-summary", { granularity: "daily" }, { requiresAuth: true }),
    apiGet("/dataops/history", { page: 1, page_size: 50 }, { requiresAuth: true }),
    apiGet("/dataops/history", { status: "completed", page: 1, page_size: 1 }, { requiresAuth: true }),
    apiGet("/dataops/history", { status: "failed", page: 1, page_size: 1 }, { requiresAuth: true }),
    apiGet("/dataops/intelligence/summary", { page: 1, page_size: 5 }, { requiresAuth: true }),
    apiGet("/dataops/approvals", { approval_status: "pending", page: 1, page_size: 5 }, { requiresAuth: true }),
    apiGet("/dataops/remediation-approvals", { approval_status: "approved", page: 1, page_size: 5 }, { requiresAuth: true }),
    apiGet("/dataops/remediation-executions", { page: 1, page_size: 50 }, { requiresAuth: true }),
    apiGet("/dataops/remediation-executions", { execution_status: "completed", page: 1, page_size: 1 }, { requiresAuth: true }),
  ]);

  const kpis = buildExecutiveKpis({
    summaryRes,
    execRes,
    recApprovalsPendingRes: recPendingRes,
    planApprovalsApprovedRes: planApprovedRes,
    executionsCompletedRes: execCompletedRes,
  });

  const kpiHtml = kpis
    .map(
      (k) => `
      <div class="kpi-card tone-${escapeHtml(k.tone)}">
        <span class="kpi-label">${escapeHtml(k.label)}</span>
        <span class="kpi-value ${k.value === null ? "unavailable" : ""}">${escapeHtml(k.displayValue)}</span>
        <span class="kpi-sub">${escapeHtml(k.subtitle)}</span>
      </div>`
    )
    .join("");

  const qualityTrend = execRes.ok ? execRes.data?.quality_overview?.quality_score_trend || [] : [];
  const execTrend = historyRes.ok ? buildPipelineExecutionTrend(historyRes.data?.history || []) : [];
  const rcOverview = execRes.ok ? execRes.data?.root_cause_overview || {} : {};
  const sevCounts = rcOverview.findings_by_severity || { high: 0, medium: 0, low: 0 };
  const topRules = rcOverview.top_root_cause_rules || [];
  const schemaTrends = rcOverview.schema_trends || [];

  const execChartHtml = execListRes.ok
    ? (() => {
        const { counts } = buildExecutionStatusBreakdown(execListRes.data?.items || []);
        return renderDonutChart(
          [
            { label: "Completed", value: counts.completed, color: "#059669" },
            { label: "Failed", value: counts.failed, color: "#e11d48" },
            { label: "Running", value: counts.running, color: "#2563eb" },
            { label: "Pending", value: counts.pending, color: "#d97706" },
            { label: "Discarded", value: counts.discarded, color: "#64748b" },
          ],
          "Executions"
        );
      })()
    : _renderStateBox(execListRes, "No remediation executions recorded yet.");

  const health = buildPlatformHealth({
    healthRes,
    dbHealthRes,
    summaryRes,
    latestSuccessRes,
    latestFailedRes,
  });

  const recentRunsHtml = historyRes.ok
    ? (historyRes.data?.history || []).slice(0, 5).map(
        (r) => `
        <div class="activity-item">
          <div>
            <div style="font-weight:600;">${escapeHtml(r.dataset)}</div>
            <div class="health-sub mono">${escapeHtml(r.run_id)} &middot; ${escapeHtml(formatIsoDate(r.started_at))}</div>
          </div>
          ${_statusBadge(r.status)}
        </div>`
      ).join("") || `<div class="state-box">No DataOps runs recorded yet.</div>`
    : _renderStateBox(historyRes);

  const recentFindingsHtml = intelRes.ok
    ? (intelRes.data?.recent_findings?.items || []).slice(0, 4).map(
        (f) => `
        <div class="activity-item">
          <div>
            <div style="font-weight:600;">${escapeHtml(f.rule_name)} <span class="health-sub">(${escapeHtml(f.dataset)})</span></div>
            <div class="health-sub">${escapeHtml(f.affected_column)} &middot; ${escapeHtml(f.affected_records)} affected row(s)</div>
          </div>
          ${_statusBadge(f.severity)}
        </div>`
      ).join("") || `<div class="state-box">No root cause findings recorded.</div>`
    : _renderStateBox(intelRes);

  const recentExecHtml = execListRes.ok
    ? (execListRes.data?.items || []).slice(0, 4).map(
        (ex) => `
        <div class="activity-item">
          <div>
            <div style="font-weight:600;">${escapeHtml(ex.dataset)} <span class="mono health-sub">(${escapeHtml(ex.execution_id)})</span></div>
            <div class="health-sub">${escapeHtml(formatIsoDate(ex.created_at))} &middot; Lifecycle: ${escapeHtml(ex.artifact_lifecycle_status || "—")}</div>
          </div>
          ${_statusBadge(ex.execution_status)}
        </div>`
      ).join("") || `<div class="state-box">No staging executions recorded yet.</div>`
    : _renderStateBox(execListRes);

  const html = `
    <section aria-label="Executive KPIs">
      <div class="kpi-grid">${kpiHtml}</div>
    </section>

    <section class="charts-grid" aria-label="Analytics Charts">
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Data Quality Trend</h2>
            <p class="card-subtitle">Average quality score (valid rows / total rows) per period</p>
          </div>
        </div>
        ${execRes.ok ? renderLineTrendChart(qualityTrend) : _renderStateBox(execRes)}
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Pipeline Execution Trend</h2>
            <p class="card-subtitle">Completed, failed &amp; running DataOps runs (latest 50 runs)</p>
          </div>
        </div>
        ${
          historyRes.ok
            ? renderStackedBarChart(execTrend, [
                { key: "completed", label: "Completed", color: "#059669" },
                { key: "failed", label: "Failed", color: "#e11d48" },
                { key: "running", label: "Running", color: "#2563eb" },
              ])
            : _renderStateBox(historyRes)
        }
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Root Cause Severity Distribution</h2>
            <p class="card-subtitle">Aggregated from completed DataOps root cause findings</p>
          </div>
        </div>
        ${
          execRes.ok
            ? renderDonutChart(
                [
                  { label: "High Severity", value: sevCounts.high || 0, color: "#e11d48" },
                  { label: "Medium Severity", value: sevCounts.medium || 0, color: "#d97706" },
                  { label: "Low Severity", value: sevCounts.low || 0, color: "#2563eb" },
                ],
                "Findings"
              )
            : _renderStateBox(execRes)
        }
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Most Frequent Root Cause Rules</h2>
            <p class="card-subtitle">Top recurring rule violations across analyzed runs</p>
          </div>
        </div>
        ${
          execRes.ok
            ? renderHorizontalBarChart(topRules, {
                labelKey: "rule_name",
                valueKey: "finding_count",
                secondaryKey: "total_affected_records",
                secondaryLabel: "affected rows",
                emptyMessage: "No root cause rules triggered yet.",
              })
            : _renderStateBox(execRes)
        }
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Schema-wise Findings Overview</h2>
            <p class="card-subtitle">Findings &amp; analyzed runs per detected schema (unknown preserved)</p>
          </div>
        </div>
        ${
          execRes.ok
            ? renderHorizontalBarChart(schemaTrends, {
                labelKey: "schema",
                valueKey: "finding_count",
                secondaryKey: "analyzed_runs",
                secondaryLabel: "analyzed runs",
                color: "#0284c7",
                emptyMessage: "No schema-level findings recorded yet.",
              })
            : _renderStateBox(execRes)
        }
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Remediation Execution Status</h2>
            <p class="card-subtitle">Phase 8.5 isolated staging executions (distinct from previews)</p>
          </div>
        </div>
        ${execChartHtml}
      </div>
    </section>

    <section class="split-grid" aria-label="Recent Activity and Platform Health">
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Recent Platform Activity</h2>
            <p class="card-subtitle">Latest DataOps runs, root cause intelligence &amp; staging executions</p>
          </div>
        </div>
        <div class="health-sub" style="font-weight:700;text-transform:uppercase;">Recent DataOps Runs</div>
        <div class="activity-list">${recentRunsHtml}</div>
        <div class="health-sub" style="font-weight:700;text-transform:uppercase;margin-top:6px;">Recent Root Cause Findings</div>
        <div class="activity-list">${recentFindingsHtml}</div>
        <div class="health-sub" style="font-weight:700;text-transform:uppercase;margin-top:6px;">Recent Staging Executions</div>
        <div class="activity-list">${recentExecHtml}</div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Platform Health</h2>
            <p class="card-subtitle">Live API, PostgreSQL &amp; pipeline status</p>
          </div>
        </div>
        <div class="health-grid">
          <div class="health-row">
            <div>
              <div class="health-label">Backend API</div>
              <div class="health-sub">${escapeHtml(health.apiMessage)}</div>
            </div>
            ${health.apiUp ? `<span class="badge badge-success">Online</span>` : `<span class="badge badge-danger">Offline</span>`}
          </div>
          <div class="health-row">
            <div>
              <div class="health-label">Database Connectivity</div>
              <div class="health-sub">${escapeHtml(health.dbMessage)}</div>
            </div>
            ${
              health.dbState === "connected"
                ? `<span class="badge badge-success">Connected</span>`
                : health.dbState === "failed"
                  ? `<span class="badge badge-danger">Failed</span>`
                  : `<span class="badge badge-neutral">Unavailable</span>`
            }
          </div>
          <div class="health-row">
            <div>
              <div class="health-label">Data Pipeline Status</div>
              <div class="health-sub">${escapeHtml(health.pipelineLabel)}</div>
            </div>
            ${
              health.pipelineTone === "success"
                ? `<span class="badge badge-success">Healthy</span>`
                : health.pipelineTone === "warn"
                  ? `<span class="badge badge-warn">Degraded</span>`
                  : `<span class="badge badge-neutral">${escapeHtml(health.pipelineTone === "info" ? "Active" : "Idle")}</span>`
            }
          </div>
          <div class="health-row">
            <div>
              <div class="health-label">Latest Successful Run</div>
              <div class="health-sub">${
                health.latestSuccess
                  ? `${escapeHtml(health.latestSuccess.dataset)} · ${escapeHtml(formatIsoDate(health.latestSuccess.completed_at || health.latestSuccess.started_at))}`
                  : "No completed runs yet"
              }</div>
            </div>
            ${health.latestSuccess ? `<span class="badge badge-success mono">${escapeHtml(health.latestSuccess.run_id.slice(0, 8))}</span>` : `<span class="badge badge-neutral">—</span>`}
          </div>
          <div class="health-row">
            <div>
              <div class="health-label">Latest Failed Run</div>
              <div class="health-sub">${
                health.latestFailed
                  ? `${escapeHtml(health.latestFailed.dataset)} · ${escapeHtml(formatIsoDate(health.latestFailed.completed_at || health.latestFailed.started_at))}`
                  : "No failed runs recorded"
              }</div>
            </div>
            ${health.latestFailed ? `<span class="badge badge-danger mono">${escapeHtml(health.latestFailed.run_id.slice(0, 8))}</span>` : `<span class="badge badge-neutral">None</span>`}
          </div>
        </div>
      </div>
    </section>
  `;

  return { html, health };
}

export function renderRunDetailInspectorHtml(res) {
  if (!res || !res.ok) {
    return _renderStateBox(res, "Unable to inspect run details.");
  }
  const d = res.data || {};
  // Legacy fallback payload from /dataops/history/{run_id} if unauthenticated
  if (!Object.prototype.hasOwnProperty.call(d, "quality_summary")) {
    return `
      <div class="drawer-section">
        <h3 class="drawer-section-title">Run Summary (/dataops/history)</h3>
        <pre class="json-pre">${escapeHtml(JSON.stringify(d, null, 2))}</pre>
      </div>
    `;
  }

  const q = d.quality_summary || {};
  const rc = d.root_cause_summary || {};
  const fa = d.failure_analysis || {};
  const stages = Array.isArray(d.stages) ? d.stages : [];
  const obs = d.stage_observability || {};
  const findings = Array.isArray(rc.findings) ? rc.findings : [];

  const stagesHtml = stages.length
    ? `<div class="table-wrap"><table><thead><tr><th>Stage</th><th>Status</th><th>Started (UTC)</th><th>Duration</th><th>Source</th><th>Error</th></tr></thead><tbody>
        ${stages
          .map(
            (st) => `<tr>
              <td class="mono">${escapeHtml(st.stage_name)}</td>
              <td>${_statusBadge(st.status)}</td>
              <td>${escapeHtml(formatIsoDate(st.started_at))}</td>
              <td class="mono">${escapeHtml(formatDurationMs(st.duration_ms))}</td>
              <td class="mono">${escapeHtml(st.telemetry_source || "stage")}</td>
              <td>${st.error_summary ? escapeHtml(st.error_summary) : "—"}</td>
            </tr>`
          )
          .join("")}
      </tbody></table></div>`
    : `<div class="state-box">No stage telemetry was persisted for this run.</div>`;

  const findingsHtml = findings.length
    ? `<div class="table-wrap"><table><thead><tr><th>Rule</th><th>Severity</th><th>Column</th><th>Affected</th></tr></thead><tbody>
        ${findings
          .slice(0, 10)
          .map(
            (f) => `<tr>
              <td class="mono">${escapeHtml(f.rule_name)}</td>
              <td>${_statusBadge(f.severity)}</td>
              <td class="mono">${escapeHtml(f.affected_column)}</td>
              <td class="mono">${escapeHtml(f.affected_records)}</td>
            </tr>`
          )
          .join("")}
      </tbody></table></div>`
    : `<div class="state-box">No root cause findings recorded for this run.</div>`;

  const failureHtml =
    fa.is_failed || fa.safe_error_summary || fa.recovery_event
      ? `<div class="state-box error" style="display:flex;flex-direction:column;gap:6px;">
          <div><strong>Error Category:</strong> <span class="mono">${escapeHtml(fa.error_category || "unclassified")}</span></div>
          <div><strong>Safe Summary:</strong> ${escapeHtml(fa.safe_error_summary || "No error detail recorded")}</div>
          <div><strong>Failed Stages:</strong> <span class="mono">${fa.failed_stages?.length ? escapeHtml(fa.failed_stages.join(", ")) : "none recorded"}</span></div>
          <div><strong>Guidance:</strong> ${escapeHtml(fa.recommendation || "Review logs.")}</div>
        </div>`
      : `<div class="state-box">No pipeline execution failures recorded.</div>`;

  return `
    <div style="display:flex;flex-direction:column;gap:16px;">
      <section class="drawer-section">
        <h3 class="drawer-section-title">Run Metadata</h3>
        <div class="kv-grid">
          <div class="kv-item"><div class="kv-label">Run ID</div><div class="kv-value mono">${escapeHtml(d.run_id)}</div></div>
          <div class="kv-item"><div class="kv-label">Original Filename</div><div class="kv-value">${escapeHtml(d.original_filename || d.dataset)}</div></div>
          <div class="kv-item"><div class="kv-label">Schema</div><div class="kv-value mono">${escapeHtml(d.schema || "unrecorded")}</div></div>
          <div class="kv-item"><div class="kv-label">Status</div><div class="kv-value">${_statusBadge(d.status)}${d.is_interrupted_or_stale ? ` <span class="badge badge-warn">Potentially Stale</span>` : ""}</div></div>
        </div>
      </section>

      <section class="drawer-section">
        <h3 class="drawer-section-title">Timing Details (UTC)</h3>
        <div class="kv-grid">
          <div class="kv-item"><div class="kv-label">Started At</div><div class="kv-value">${escapeHtml(formatIsoDate(d.started_at))}</div></div>
          <div class="kv-item"><div class="kv-label">Completed At</div><div class="kv-value">${escapeHtml(formatIsoDate(d.completed_at))}</div></div>
          <div class="kv-item"><div class="kv-label">Created At</div><div class="kv-value">${escapeHtml(formatIsoDate(d.created_at))}</div></div>
          <div class="kv-item"><div class="kv-label">Execution Duration</div><div class="kv-value mono">${escapeHtml(formatDurationMs(d.duration_ms))}</div></div>
        </div>
      </section>

      <section class="drawer-section">
        <h3 class="drawer-section-title">Quality Summary</h3>
        <div class="kv-grid">
          <div class="kv-item"><div class="kv-label">Quality Score</div><div class="kv-value mono">${q.quality_score != null ? `${Number(q.quality_score).toFixed(2)}%` : "Unavailable"}</div></div>
          <div class="kv-item"><div class="kv-label">Validation Status</div><div class="kv-value">${q.validation_status ? _statusBadge(q.validation_status) : "—"}</div></div>
          <div class="kv-item"><div class="kv-label">Total Records</div><div class="kv-value mono">${q.total_records != null ? escapeHtml(q.total_records) : "—"}</div></div>
          <div class="kv-item"><div class="kv-label">Valid / Invalid</div><div class="kv-value mono">${q.valid_records != null ? `${escapeHtml(q.valid_records)} / ${escapeHtml(q.invalid_records ?? "—")}` : "—"}</div></div>
        </div>
      </section>

      <section class="drawer-section">
        <h3 class="drawer-section-title">Root Cause Intelligence (${escapeHtml(rc.total_findings ?? 0)} findings)</h3>
        ${findingsHtml}
      </section>

      <section class="drawer-section">
        <h3 class="drawer-section-title">Failure Analysis</h3>
        ${failureHtml}
      </section>

      <section class="drawer-section">
        <h3 class="drawer-section-title">Stage-Level Observability</h3>
        ${stagesHtml}
        ${obs.uninstrumented_stages_note ? `<div class="health-sub">${escapeHtml(obs.uninstrumented_stages_note)}</div>` : ""}
      </section>
    </div>
  `;
}

export async function renderRunsView(state) {
  const {
    status = "",
    dataset = "",
    schema = "",
    start_date = "",
    end_date = "",
    sort_by = "started_at",
    sort_order = "desc",
    page = 1,
  } = state.runs;

  const authed = hasSessionToken();
  let monSummaryRes = null;
  let monRunsRes = null;
  let monPerfRes = null;
  let pubSummaryRes = null;
  let pubMetricsRes = null;
  let pubHistoryRes = null;

  if (authed) {
    [monSummaryRes, monRunsRes, monPerfRes] = await Promise.all([
      apiGet("/dataops/monitoring/summary", null, { requiresAuth: true }),
      apiGet(
        "/dataops/monitoring/runs",
        { status, dataset, schema, start_date, end_date, sort_by, sort_order, page, page_size: 10 },
        { requiresAuth: true }
      ),
      apiGet(
        "/dataops/monitoring/performance",
        { dataset, schema, start_date, end_date, granularity: "daily" },
        { requiresAuth: true }
      ),
    ]);
  } else {
    [pubSummaryRes, pubMetricsRes, pubHistoryRes] = await Promise.all([
      apiGet("/dataops/summary", null, { requiresAuth: true }),
      apiGet("/dataops/metrics", null, { requiresAuth: true }),
      apiGet("/dataops/history", { status, dataset, page, page_size: 10 }, { requiresAuth: true }),
    ]);
  }

  const monKpis = buildMonitoringOverviewKpis({
    monitoringSummaryRes: monSummaryRes,
    fallbackSummaryRes: pubSummaryRes,
    fallbackMetricsRes: pubMetricsRes,
  });

  const kpiHtml = monKpis
    .map(
      (k) => `
      <div class="kpi-card tone-${escapeHtml(k.tone)}">
        <span class="kpi-label">${escapeHtml(k.label)}</span>
        <span class="kpi-value ${k.value === null ? "unavailable" : ""}">${escapeHtml(k.displayValue)}</span>
        <span class="kpi-sub">${escapeHtml(k.subtitle)}</span>
      </div>`
    )
    .join("");

  const usingMonitoring = Boolean(authed && monRunsRes?.ok);
  const rows = usingMonitoring
    ? monRunsRes.data?.runs || []
    : pubHistoryRes?.ok
      ? pubHistoryRes.data?.history || []
      : [];
  const total = usingMonitoring
    ? monRunsRes.data?.total || 0
    : pubHistoryRes?.ok
      ? pubHistoryRes.data?.total || 0
      : 0;
  const totalPages = usingMonitoring
    ? monRunsRes.data?.total_pages || 0
    : pubHistoryRes?.ok
      ? pubHistoryRes.data?.total_pages || 0
      : 0;
  const activeRes = authed ? monRunsRes : pubHistoryRes;

  const perf = monPerfRes?.ok ? monPerfRes.data : null;
  const periodTrend = perf?.period_trend || [];
  const runDurations = (perf?.run_durations || []).map((r) => ({
    label: r.started_at ? r.started_at.slice(0, 10) : r.run_id.slice(0, 8),
    duration_ms: r.duration_ms,
    run_id: r.run_id,
  }));

  const perfSectionHtml = authed
    ? `
      <section class="charts-grid" aria-label="Pipeline Performance Charts">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Execution Duration Trend</h2>
              <p class="card-subtitle">Valid timed runs only (missing historical durations omitted, not zeroed)</p>
            </div>
          </div>
          ${
            monPerfRes.ok
              ? renderLineTrendChart(runDurations, {
                  xKey: "label",
                  yKey: "duration_ms",
                  ySuffix: " ms",
                  autoScale: true,
                  stroke: "#2563eb",
                  fill: "rgba(37, 99, 235, 0.12)",
                  emptyMessage: "No runs with complete start & completion timestamps.",
                })
              : _renderStateBox(monPerfRes)
          }
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Completed vs Failed Runs</h2>
              <p class="card-subtitle">Execution outcomes per UTC day</p>
            </div>
          </div>
          ${
            monPerfRes.ok
              ? renderStackedBarChart(periodTrend, [
                  { key: "completed_runs", label: "Completed", color: "#059669" },
                  { key: "failed_runs", label: "Failed", color: "#e11d48" },
                ])
              : _renderStateBox(monPerfRes)
          }
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Pipeline Run Volume Over Time</h2>
              <p class="card-subtitle">All persisted runs including running &amp; other states</p>
            </div>
          </div>
          ${
            monPerfRes.ok
              ? renderStackedBarChart(periodTrend, [
                  { key: "completed_runs", label: "Completed", color: "#059669" },
                  { key: "failed_runs", label: "Failed", color: "#e11d48" },
                  { key: "running_runs", label: "Running", color: "#2563eb" },
                  { key: "other_runs", label: "Other", color: "#64748b" },
                ])
              : _renderStateBox(monPerfRes)
          }
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Failure Rate Trend (%)</h2>
              <p class="card-subtitle">Failed / (Completed + Failed) &times; 100</p>
            </div>
          </div>
          ${
            monPerfRes.ok
              ? renderLineTrendChart(periodTrend, {
                  xKey: "period",
                  yKey: "failure_rate",
                  ySuffix: "%",
                  yMin: 0,
                  yMax: 100,
                  stroke: "#e11d48",
                  fill: "rgba(225, 29, 72, 0.12)",
                  countKey: "total_runs",
                  emptyMessage: "No finished runs recorded in this window.",
                })
              : _renderStateBox(monPerfRes)
          }
        </div>
      </section>
    `
    : `<div class="state-box auth"><strong>Full Pipeline Observability Available with JWT:</strong> Sign in via <em>Sign In (JWT)</em> to view execution duration trends, failure rate charts, schema/date-range filters, and per-stage telemetry from <span class="mono">/dataops/monitoring/*</span>.</div>`;

  const tableHtml = activeRes?.ok
    ? rows.length
      ? `
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>Run ID</th><th>Filename</th><th>Dataset / Schema</th><th>Status</th><th>Start Time</th><th>Duration</th><th>Quality Score</th><th>Action</th></tr>
            </thead>
            <tbody>
              ${rows
                .map(
                  (r) => `
                  <tr>
                    <td class="mono">${escapeHtml(r.run_id)}</td>
                    <td>${escapeHtml(r.original_filename || r.dataset)}</td>
                    <td class="mono">${escapeHtml(r.schema || "—")}</td>
                    <td>${_statusBadge(r.status)}</td>
                    <td>${escapeHtml(formatIsoDate(r.started_at))}</td>
                    <td class="mono">${escapeHtml(formatDurationMs(r.duration_ms))}</td>
                    <td class="mono">${r.quality_score != null ? `${Number(r.quality_score).toFixed(2)}%` : "—"}</td>
                    <td><button class="btn btn-secondary btn-sm" data-inspect-run="${escapeHtml(r.run_id)}">Inspect</button></td>
                  </tr>`
                )
                .join("")}
            </tbody>
          </table>
        </div>
        <div class="pagination-bar">
          <span>Showing page ${page} of ${Math.max(1, totalPages)} (${total} runs)</span>
          <div style="display:flex;gap:6px;">
            <button class="btn btn-secondary btn-sm" data-page-target="runs" data-page="${page - 1}" ${page <= 1 ? "disabled" : ""}>Prev</button>
            <button class="btn btn-secondary btn-sm" data-page-target="runs" data-page="${page + 1}" ${page >= totalPages ? "disabled" : ""}>Next</button>
          </div>
        </div>`
      : `<div class="state-box">No DataOps runs matched the selected filters.</div>`
    : _renderStateBox(activeRes);

  return {
    html: `
      <div class="kpi-grid">${kpiHtml}</div>

      ${perfSectionHtml}

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Pipeline Execution History</h2>
            <p class="card-subtitle">${authed ? "Backed by RBAC-protected GET /dataops/monitoring/runs" : "RBAC-protected pipeline history (/dataops/history)"}</p>
          </div>
          <div class="filters-bar">
            <input id="runs-dataset-filter" class="input" type="text" placeholder="Filter filename/dataset..." value="${escapeHtml(dataset)}" />
            ${authed ? `<input id="runs-schema-filter" class="input" type="text" placeholder="Filter schema..." value="${escapeHtml(schema)}" />` : ""}
            <select id="runs-status-filter" class="select">
              <option value="" ${status === "" ? "selected" : ""}>All Statuses</option>
              <option value="completed" ${status === "completed" ? "selected" : ""}>Completed</option>
              <option value="failed" ${status === "failed" ? "selected" : ""}>Failed</option>
              <option value="running" ${status === "running" ? "selected" : ""}>Running</option>
            </select>
            ${
              authed
                ? `
                  <input id="runs-start-date-filter" class="input" type="date" value="${escapeHtml(start_date)}" aria-label="Start date" />
                  <input id="runs-end-date-filter" class="input" type="date" value="${escapeHtml(end_date)}" aria-label="End date" />
                  <select id="runs-sort-by" class="select">
                    <option value="started_at" ${sort_by === "started_at" ? "selected" : ""}>Sort: Start Time</option>
                    <option value="completed_at" ${sort_by === "completed_at" ? "selected" : ""}>Sort: Completion</option>
                    <option value="duration_ms" ${sort_by === "duration_ms" ? "selected" : ""}>Sort: Duration</option>
                  </select>
                  <select id="runs-sort-order" class="select">
                    <option value="desc" ${sort_order === "desc" ? "selected" : ""}>Desc</option>
                    <option value="asc" ${sort_order === "asc" ? "selected" : ""}>Asc</option>
                  </select>
                `
                : ""
            }
            <button id="runs-apply-btn" class="btn btn-primary btn-sm" type="button">Apply</button>
          </div>
        </div>
        ${tableHtml}
      </div>
    `,
  };
}

export async function renderFailuresView(state) {
  const { dataset = "", category = "", start_date = "", end_date = "", page = 1 } = state.failures;
  const res = await apiGet(
    "/dataops/monitoring/failures",
    { dataset, category, start_date, end_date, page, page_size: 10 },
    { requiresAuth: true }
  );

  const d = res.ok ? res.data : null;
  const items = d?.failures || [];
  const total = d?.total || 0;
  const totalPages = d?.total_pages || 0;

  const categoryRows = d
    ? Object.entries(d.category_counts || {}).map(([name, count]) => ({
        category: name,
        count,
      }))
    : [];
  const stageRows = d
    ? Object.entries(d.failed_stage_counts || {}).map(([name, count]) => ({
        stage: name,
        count,
      }))
    : [];

  return {
    html: `
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Pipeline Failure Monitoring</h2>
            <p class="card-subtitle">Failed runs with sanitized error summaries, error categories, and safe stage context</p>
          </div>
          <div class="filters-bar">
            <input id="failures-dataset-filter" class="input" type="text" placeholder="Filter dataset..." value="${escapeHtml(dataset)}" />
            <input id="failures-category-filter" class="input" type="text" placeholder="Error category..." value="${escapeHtml(category)}" />
            <input id="failures-start-date" class="input" type="date" value="${escapeHtml(start_date)}" aria-label="Start date" />
            <input id="failures-end-date" class="input" type="date" value="${escapeHtml(end_date)}" aria-label="End date" />
            <button id="failures-apply-btn" class="btn btn-primary btn-sm" type="button">Apply</button>
          </div>
        </div>
      </div>

      ${
        res.ok
          ? `<div class="charts-grid">
              <div class="card">
                <h3 class="card-title">Failure Error Categories</h3>
                ${renderHorizontalBarChart(categoryRows, {
                  labelKey: "category",
                  valueKey: "count",
                  secondaryKey: null,
                  color: "#e11d48",
                  emptyMessage: "No pipeline failures recorded.",
                })}
              </div>
              <div class="card">
                <h3 class="card-title">Failed Pipeline Stages</h3>
                ${renderHorizontalBarChart(stageRows, {
                  labelKey: "stage",
                  valueKey: "count",
                  secondaryKey: null,
                  color: "#b45309",
                  emptyMessage: "No failed stage counts recorded.",
                })}
              </div>
            </div>`
          : ""
      }

      <div class="card">
        <h3 class="card-title">Failed Runs</h3>
        ${
          res.ok
            ? items.length
              ? `<div class="table-wrap"><table><thead><tr><th>Run ID</th><th>Dataset / Schema</th><th>Category</th><th>Failed Stages</th><th>Safe Error Summary</th><th>Started (UTC)</th><th>Action</th></tr></thead><tbody>
                  ${items
                    .map(
                      (f) => `<tr>
                        <td class="mono">${escapeHtml(f.run_id)}</td>
                        <td>${escapeHtml(f.original_filename || f.dataset)} <span class="mono health-sub">(${escapeHtml(f.schema || "unrecorded")})</span></td>
                        <td><span class="badge badge-danger">${escapeHtml(f.error_category)}</span></td>
                        <td class="mono">${f.failed_stages?.length ? escapeHtml(f.failed_stages.join(", ")) : "—"}</td>
                        <td>${escapeHtml(f.safe_error_summary || "No error message recorded")}</td>
                        <td>${escapeHtml(formatIsoDate(f.started_at))}</td>
                        <td><button class="btn btn-secondary btn-sm" data-inspect-run="${escapeHtml(f.run_id)}">Inspect</button></td>
                      </tr>`
                    )
                    .join("")}
                </tbody></table></div>
                <div class="pagination-bar">
                  <span>Page ${page} of ${Math.max(1, totalPages)} (${total} failed run(s))</span>
                  <div style="display:flex;gap:6px;">
                    <button class="btn btn-secondary btn-sm" data-page-target="failures" data-page="${page - 1}" ${page <= 1 ? "disabled" : ""}>Prev</button>
                    <button class="btn btn-secondary btn-sm" data-page-target="failures" data-page="${page + 1}" ${page >= totalPages ? "disabled" : ""}>Next</button>
                  </div>
                </div>`
              : `<div class="state-box">No failed runs matched the selected filters.</div>`
            : _renderStateBox(res)
        }
      </div>
    `,
  };
}

export async function renderQualityView(state) {
  const { dataset = "", granularity = "daily" } = state.quality;
  const [trendsRes, histRes] = await Promise.all([
    apiGet("/dataops/analytics/quality-trends", { dataset, granularity }, { requiresAuth: true }),
    apiGet("/quality/history", { limit: 15 }, { requiresAuth: true }),
  ]);

  const q = trendsRes.ok ? trendsRes.data : null;
  const dsRows = q?.dataset_quality_scores || [];
  const topIssues = q?.most_frequent_quality_issues || [];
  const hist = histRes.ok ? histRes.data?.history || [] : [];

  return {
    html: `
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Data Quality Monitoring</h2>
            <p class="card-subtitle">Latest batch snapshot vs. cumulative historical QualityRun evaluations</p>
          </div>
          <div class="filters-bar">
            <input id="quality-dataset-filter" class="input" type="text" placeholder="Filter dataset..." value="${escapeHtml(dataset)}" />
            <select id="quality-granularity-filter" class="select">
              <option value="daily" ${granularity === "daily" ? "selected" : ""}>Daily</option>
              <option value="weekly" ${granularity === "weekly" ? "selected" : ""}>Weekly</option>
            </select>
            <button id="quality-apply-btn" class="btn btn-primary btn-sm" type="button">Apply</button>
          </div>
        </div>
      </div>

      <div class="charts-grid">
        <div class="card">
          <h3 class="card-title">Quality Score Trend (${escapeHtml(granularity)})</h3>
          ${q ? renderLineTrendChart(q.quality_score_trend || []) : _renderStateBox(trendsRes)}
        </div>
        <div class="card">
          <h3 class="card-title">Most Frequent Quality Issues</h3>
          ${
            q
              ? renderHorizontalBarChart(topIssues, {
                  labelKey: "issue",
                  valueKey: "run_count",
                  secondaryKey: "total_affected_records",
                  secondaryLabel: "records",
                  color: "#d97706",
                  emptyMessage: "No quality rule issues recorded.",
                })
              : _renderStateBox(trendsRes)
          }
        </div>
      </div>

      <div class="card">
        <h3 class="card-title">Dataset Quality Scores</h3>
        ${
          dsRows.length
            ? `<div class="table-wrap"><table><thead><tr><th>Dataset</th><th>Runs</th><th>Latest Score</th><th>Latest Valid / Total</th><th>Latest Invalid</th><th>Avg Score</th><th>Historical Total (All Runs)</th></tr></thead><tbody>
                ${dsRows
                  .map(
                    (d) => `<tr>
                      <td><strong>${escapeHtml(d.dataset)}</strong></td>
                      <td class="mono">${d.run_count}</td>
                      <td class="mono">${Number(d.latest_quality_score ?? d.average_quality_score).toFixed(2)}%</td>
                      <td class="mono">${d.latest_valid_records ?? d.valid_records} / ${d.latest_total_records ?? d.total_records}</td>
                      <td class="mono">${d.latest_invalid_records ?? d.invalid_records}</td>
                      <td class="mono">${Number(d.average_quality_score).toFixed(2)}% (min ${Number(d.min_quality_score).toFixed(1)}%)</td>
                      <td class="mono">${d.total_records} rows (${d.valid_records} valid, ${d.invalid_records} invalid)</td>
                    </tr>`
                  )
                  .join("")}
              </tbody></table></div>`
            : _renderStateBox(trendsRes, "No dataset quality scores available.")
        }
      </div>

      <div class="card">
        <h3 class="card-title">Recent Quality Runs (/quality/history)</h3>
        ${
          hist.length
            ? `<div class="table-wrap"><table><thead><tr><th>Dataset</th><th>Score</th><th>Valid / Total</th><th>Invalid</th><th>Created</th></tr></thead><tbody>
                ${hist
                  .map(
                    (h) => `<tr>
                      <td>${escapeHtml(h.dataset)}</td>
                      <td class="mono">${Number(h.quality_score).toFixed(2)}%</td>
                      <td class="mono">${h.valid_records} / ${h.total_records}</td>
                      <td class="mono">${h.invalid_records}</td>
                      <td>${escapeHtml(formatIsoDate(h.created_at))}</td>
                    </tr>`
                  )
                  .join("")}
              </tbody></table></div>`
            : _renderStateBox(histRes, "No quality history entries found.")
        }
      </div>
    `,
  };
}

export async function renderIntelligenceView(state) {
  const { dataset = "", schema = "", severity = "", page = 1 } = state.intelligence;
  const [summaryRes, trendsRes] = await Promise.all([
    apiGet("/dataops/intelligence/summary", { dataset, schema, severity, page, page_size: 10 }, { requiresAuth: true }),
    apiGet("/dataops/analytics/root-cause-trends", { dataset, schema, severity, granularity: "daily" }, { requiresAuth: true }),
  ]);

  const intel = summaryRes.ok ? summaryRes.data : null;
  const trends = trendsRes.ok ? trendsRes.data : null;
  const findings = intel?.recent_findings?.items || [];
  const totalPages = intel?.recent_findings?.total_pages || 0;

  return {
    html: `
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Root Cause Intelligence &amp; Anomaly Signals</h2>
            <p class="card-subtitle">Schema-aware root cause findings without guessing unknown schemas</p>
          </div>
          <div class="filters-bar">
            <input id="intel-dataset-filter" class="input" type="text" placeholder="Filter dataset..." value="${escapeHtml(dataset)}" />
            <input id="intel-schema-filter" class="input" type="text" placeholder="Filter schema..." value="${escapeHtml(schema)}" />
            <select id="intel-severity-filter" class="select">
              <option value="" ${severity === "" ? "selected" : ""}>All Severities</option>
              <option value="high" ${severity === "high" ? "selected" : ""}>High</option>
              <option value="medium" ${severity === "medium" ? "selected" : ""}>Medium</option>
              <option value="low" ${severity === "low" ? "selected" : ""}>Low</option>
            </select>
            <button id="intel-apply-btn" class="btn btn-primary btn-sm" type="button">Apply</button>
          </div>
        </div>
      </div>

      <div class="charts-grid">
        <div class="card">
          <h3 class="card-title">Most Affected Columns</h3>
          ${
            intel
              ? renderHorizontalBarChart(intel.most_affected_columns || [], {
                  labelKey: "column",
                  valueKey: "finding_count",
                  secondaryKey: "total_affected_records",
                  secondaryLabel: "rows",
                  color: "#7c3aed",
                  emptyMessage: "No affected columns reported.",
                })
              : _renderStateBox(summaryRes)
          }
        </div>
        <div class="card">
          <h3 class="card-title">Recurring Problems Across Multiple Runs</h3>
          ${
            trends
              ? renderHorizontalBarChart(trends.recurring_problems || [], {
                  labelKey: "rule_name",
                  valueKey: "runs_affected",
                  secondaryKey: "total_affected_records",
                  secondaryLabel: "affected rows",
                  color: "#be123c",
                  emptyMessage: "No multi-run recurring problems detected yet.",
                })
              : _renderStateBox(trendsRes)
          }
        </div>
      </div>

      <div class="card">
        <h3 class="card-title">Root Cause Findings</h3>
        ${
          summaryRes.ok
            ? findings.length
              ? `<div class="table-wrap"><table><thead><tr><th>Run ID</th><th>Dataset</th><th>Schema</th><th>Rule</th><th>Column</th><th>Severity</th><th>Affected Rows</th><th>Action</th></tr></thead><tbody>
                  ${findings
                    .map(
                      (f) => `<tr>
                        <td class="mono">${escapeHtml(f.run_id)}</td>
                        <td>${escapeHtml(f.dataset)}</td>
                        <td class="mono">${escapeHtml(f.schema)}</td>
                        <td class="mono">${escapeHtml(f.rule_name)}</td>
                        <td class="mono">${escapeHtml(f.affected_column)}</td>
                        <td>${_statusBadge(f.severity)}</td>
                        <td class="mono">${f.affected_records}</td>
                        <td><button class="btn btn-secondary btn-sm" data-inspect-intel="${escapeHtml(f.run_id)}">Inspect Run</button></td>
                      </tr>`
                    )
                    .join("")}
                </tbody></table></div>
                <div class="pagination-bar">
                  <span>Page ${page} of ${Math.max(1, totalPages)} (${intel.recent_findings.total} findings)</span>
                  <div style="display:flex;gap:6px;">
                    <button class="btn btn-secondary btn-sm" data-page-target="intelligence" data-page="${page - 1}" ${page <= 1 ? "disabled" : ""}>Prev</button>
                    <button class="btn btn-secondary btn-sm" data-page-target="intelligence" data-page="${page + 1}" ${page >= totalPages ? "disabled" : ""}>Next</button>
                  </div>
                </div>`
              : `<div class="state-box">No root cause findings matched these filters.</div>`
            : _renderStateBox(summaryRes)
        }
      </div>
    `,
  };
}

export async function renderRecommendationsView(state) {
  const { schema = "", severity = "", risk_level = "", page = 1 } = state.recommendations;
  const res = await apiGet("/dataops/recommendations/summary", {
    schema,
    severity,
    risk_level,
    page,
    page_size: 10,
  }, { requiresAuth: true });

  const d = res.ok ? res.data : null;
  const items = d?.recommendations?.items || [];
  const totalPages = d?.recommendations?.total_pages || 0;

  return {
    html: `
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Intelligent Recommendations</h2>
            <p class="card-subtitle">Severity and recommendation risk level are tracked as distinct governance metrics</p>
          </div>
          <div class="filters-bar">
            <input id="rec-schema-filter" class="input" type="text" placeholder="Filter schema..." value="${escapeHtml(schema)}" />
            <select id="rec-sev-filter" class="select">
              <option value="" ${severity === "" ? "selected" : ""}>All Severities</option>
              <option value="high" ${severity === "high" ? "selected" : ""}>High</option>
              <option value="medium" ${severity === "medium" ? "selected" : ""}>Medium</option>
              <option value="low" ${severity === "low" ? "selected" : ""}>Low</option>
            </select>
            <select id="rec-risk-filter" class="select">
              <option value="" ${risk_level === "" ? "selected" : ""}>All Risk Levels</option>
              <option value="high" ${risk_level === "high" ? "selected" : ""}>High Risk</option>
              <option value="medium" ${risk_level === "medium" ? "selected" : ""}>Medium Risk</option>
              <option value="low" ${risk_level === "low" ? "selected" : ""}>Low Risk</option>
            </select>
            <button id="rec-apply-btn" class="btn btn-primary btn-sm" type="button">Apply</button>
          </div>
        </div>
      </div>

      <div class="charts-grid">
        <div class="card">
          <h3 class="card-title">By Defect Severity</h3>
          ${
            d
              ? renderDonutChart(
                  [
                    { label: "High", value: d.by_severity?.high || 0, color: "#e11d48" },
                    { label: "Medium", value: d.by_severity?.medium || 0, color: "#d97706" },
                    { label: "Low", value: d.by_severity?.low || 0, color: "#2563eb" },
                  ],
                  "Severity"
                )
              : _renderStateBox(res)
          }
        </div>
        <div class="card">
          <h3 class="card-title">By Remediation Risk Level</h3>
          ${
            d
              ? renderDonutChart(
                  [
                    { label: "High Risk", value: d.by_risk_level?.high || 0, color: "#9f1239" },
                    { label: "Medium Risk", value: d.by_risk_level?.medium || 0, color: "#b45309" },
                    { label: "Low Risk", value: d.by_risk_level?.low || 0, color: "#0284c7" },
                  ],
                  "Risk"
                )
              : _renderStateBox(res)
          }
        </div>
      </div>

      <div class="card">
        <h3 class="card-title">Generated Recommendations</h3>
        ${
          res.ok
            ? items.length
              ? `<div class="table-wrap"><table><thead><tr><th>Recommendation ID</th><th>Dataset / Schema</th><th>Rule</th><th>Type</th><th>Severity</th><th>Risk Level</th><th>Affected</th></tr></thead><tbody>
                  ${items
                    .map(
                      (r) => `<tr>
                        <td class="mono">${escapeHtml(r.recommendation_id)}</td>
                        <td>${escapeHtml(r.dataset)} <span class="mono health-sub">(${escapeHtml(r.schema)})</span></td>
                        <td class="mono">${escapeHtml(r.rule_name)}</td>
                        <td class="mono">${escapeHtml(r.remediation_type)}</td>
                        <td>${_statusBadge(r.severity)}</td>
                        <td>${_statusBadge(r.risk_level)}</td>
                        <td class="mono">${r.affected_records}</td>
                      </tr>`
                    )
                    .join("")}
                </tbody></table></div>
                <div class="pagination-bar">
                  <span>Page ${page} of ${Math.max(1, totalPages)} (${d.total_recommendations} recommendations)</span>
                  <div style="display:flex;gap:6px;">
                    <button class="btn btn-secondary btn-sm" data-page-target="recommendations" data-page="${page - 1}" ${page <= 1 ? "disabled" : ""}>Prev</button>
                    <button class="btn btn-secondary btn-sm" data-page-target="recommendations" data-page="${page + 1}" ${page >= totalPages ? "disabled" : ""}>Next</button>
                  </div>
                </div>`
              : `<div class="state-box">No recommendations found matching these filters.</div>`
            : _renderStateBox(res)
        }
      </div>
    `,
  };
}

export async function renderApprovalsView(state) {
  const { recStatus = "", planStatus = "", recPage = 1, planPage = 1 } = state.approvals;
  const [recRes, planRes] = await Promise.all([
    apiGet("/dataops/approvals", { approval_status: recStatus, page: recPage, page_size: 8 }, { requiresAuth: true }),
    apiGet("/dataops/remediation-approvals", { approval_status: planStatus, page: planPage, page_size: 8 }, { requiresAuth: true }),
  ]);

  const recItems = recRes.ok ? recRes.data?.items || [] : [];
  const planItems = planRes.ok ? planRes.data?.items || [] : [];

  return {
    html: `
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Phase 7.4 — Recommendation Approvals</h2>
            <p class="card-subtitle">Authorizes planning only (separate from Phase 8.4 validated plan approvals; read-only)</p>
          </div>
          <div class="filters-bar">
            <select id="apr-rec-status" class="select">
              <option value="" ${recStatus === "" ? "selected" : ""}>All Statuses</option>
              <option value="pending" ${recStatus === "pending" ? "selected" : ""}>Pending</option>
              <option value="approved" ${recStatus === "approved" ? "selected" : ""}>Approved</option>
              <option value="rejected" ${recStatus === "rejected" ? "selected" : ""}>Rejected</option>
            </select>
            <button id="apr-rec-apply" class="btn btn-primary btn-sm" type="button">Filter</button>
          </div>
        </div>
        ${
          recRes.ok
            ? recItems.length
              ? `<div class="table-wrap"><table><thead><tr><th>Approval ID</th><th>Dataset / Schema</th><th>Rule</th><th>Status</th><th>Reviewer</th><th>Updated</th><th>Inspect</th></tr></thead><tbody>
                  ${recItems
                    .map(
                      (a) => `<tr>
                        <td class="mono">${escapeHtml(a.approval_id)}</td>
                        <td>${escapeHtml(a.dataset)} <span class="mono health-sub">(${escapeHtml(a.schema)})</span></td>
                        <td class="mono">${escapeHtml(a.rule_name)}</td>
                        <td>${_statusBadge(a.approval_status)}</td>
                        <td class="mono">${escapeHtml(a.reviewer_id || "—")}</td>
                        <td>${escapeHtml(formatIsoDate(a.reviewed_at || a.created_at))}</td>
                        <td><button class="btn btn-secondary btn-sm" data-inspect-rec-approval="${escapeHtml(a.approval_id)}">Audit</button></td>
                      </tr>`
                    )
                    .join("")}
                </tbody></table></div>`
              : `<div class="state-box">No Phase 7.4 recommendation approvals match this filter.</div>`
            : _renderStateBox(recRes)
        }
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Phase 8.4 — Validated Remediation Plan Approvals</h2>
            <p class="card-subtitle">Human sign-off on SHA-256 fingerprinted plan + preview + validation evidence</p>
          </div>
          <div class="filters-bar">
            <select id="apr-plan-status" class="select">
              <option value="" ${planStatus === "" ? "selected" : ""}>All Statuses</option>
              <option value="pending" ${planStatus === "pending" ? "selected" : ""}>Pending</option>
              <option value="approved" ${planStatus === "approved" ? "selected" : ""}>Approved</option>
              <option value="rejected" ${planStatus === "rejected" ? "selected" : ""}>Rejected</option>
            </select>
            <button id="apr-plan-apply" class="btn btn-primary btn-sm" type="button">Filter</button>
          </div>
        </div>
        ${
          planRes.ok
            ? planItems.length
              ? `<div class="table-wrap"><table><thead><tr><th>Plan Approval ID</th><th>Dataset</th><th>Rule</th><th>Validation Status</th><th>Approval Status</th><th>Warnings Ack</th><th>Inspect</th></tr></thead><tbody>
                  ${planItems
                    .map(
                      (p) => `<tr>
                        <td class="mono">${escapeHtml(p.approval_id)}</td>
                        <td>${escapeHtml(p.dataset)}</td>
                        <td class="mono">${escapeHtml(p.rule_name)}</td>
                        <td>${_statusBadge(p.validation_status)}</td>
                        <td>${_statusBadge(p.approval_status)}</td>
                        <td>${p.warnings_acknowledged ? "Yes" : "No"}</td>
                        <td><button class="btn btn-secondary btn-sm" data-inspect-plan-approval="${escapeHtml(p.approval_id)}">Evidence</button></td>
                      </tr>`
                    )
                    .join("")}
                </tbody></table></div>`
              : `<div class="state-box">No Phase 8.4 remediation plan approvals match this filter.</div>`
            : _renderStateBox(planRes)
        }
      </div>
    `,
  };
}

export async function renderRemediationView() {
  const [planApprovalsRes, recApprovedRes] = await Promise.all([
    apiGet("/dataops/remediation-approvals", { page: 1, page_size: 20 }, { requiresAuth: true }),
    apiGet("/dataops/approvals", { approval_status: "approved", page: 1, page_size: 20 }, { requiresAuth: true }),
  ]);

  const proposals = planApprovalsRes.ok ? planApprovalsRes.data?.items || [] : [];
  const eligibleSources = recApprovedRes.ok ? recApprovedRes.data?.items || [] : [];

  return {
    html: `
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Remediation Planning, Dry-Run Preview &amp; Validation Inspector</h2>
            <p class="card-subtitle">Read-only inspection of Phase 8.1 plans and persisted Phase 8.4 validation evidence (does not execute remediation)</p>
          </div>
        </div>
        ${
          planApprovalsRes.ok
            ? proposals.length
              ? `<div class="table-wrap"><table><thead><tr><th>Plan ID</th><th>Approval ID</th><th>Rule / Dataset</th><th>Validation</th><th>Approval</th><th>Inspect Evidence</th></tr></thead><tbody>
                  ${proposals
                    .map(
                      (p) => `<tr>
                        <td class="mono">${escapeHtml(p.plan_id)}</td>
                        <td class="mono">${escapeHtml(p.approval_id)}</td>
                        <td>${escapeHtml(p.rule_name)} <span class="health-sub">(${escapeHtml(p.dataset)})</span></td>
                        <td>${_statusBadge(p.validation_status)}</td>
                        <td>${_statusBadge(p.approval_status)}</td>
                        <td><button class="btn btn-secondary btn-sm" data-inspect-plan-approval="${escapeHtml(p.approval_id)}">Inspect Plan &amp; Diff</button></td>
                      </tr>`
                    )
                    .join("")}
                </tbody></table></div>`
              : `<div class="state-box">No validated remediation plan proposals submitted yet.</div>`
            : _renderStateBox(planApprovalsRes)
        }
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Approved Recommendations Ready for Planning (Phase 8.1 GET)</h3>
            <p class="card-subtitle">Phase 7.4 approved items whose deterministic manual remediation plan can be read safely</p>
          </div>
        </div>
        ${
          recApprovedRes.ok
            ? eligibleSources.length
              ? `<div class="table-wrap"><table><thead><tr><th>Source Approval</th><th>Dataset / Schema</th><th>Rule</th><th>Plan</th></tr></thead><tbody>
                  ${eligibleSources
                    .map(
                      (s) => `<tr>
                        <td class="mono">${escapeHtml(s.approval_id)}</td>
                        <td>${escapeHtml(s.dataset)} <span class="mono health-sub">(${escapeHtml(s.schema)})</span></td>
                        <td class="mono">${escapeHtml(s.rule_name)}</td>
                        <td><button class="btn btn-secondary btn-sm" data-inspect-plan="${escapeHtml(s.approval_id)}">View Plan</button></td>
                      </tr>`
                    )
                    .join("")}
                </tbody></table></div>`
              : `<div class="state-box">No approved Phase 7.4 recommendations available for planning.</div>`
            : _renderStateBox(recApprovedRes)
        }
      </div>
    `,
  };
}

export async function renderExecutionsView(state) {
  const { status = "", dataset = "", page = 1 } = state.executions;
  const [execRes, retRes] = await Promise.all([
    apiGet(
      "/dataops/remediation-executions",
      { execution_status: status, dataset, page, page_size: 10 },
      { requiresAuth: true }
    ),
    apiGet("/dataops/remediation-artifacts/retention-preview", null, { requiresAuth: true }),
  ]);

  const items = execRes.ok ? execRes.data?.items || [] : [];
  const total = execRes.ok ? execRes.data?.total || 0 : 0;
  const totalPages = execRes.ok ? execRes.data?.total_pages || 0 : 0;
  const ret = retRes.ok ? retRes.data : null;

  return {
    html: `
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Controlled Staging Executions &amp; Recovery</h2>
            <p class="card-subtitle">Execution status and artifact lifecycle status remain strictly separate; mode is isolated_staging_only</p>
          </div>
          <div class="filters-bar">
            <input id="exec-dataset-filter" class="input" type="text" placeholder="Filter dataset..." value="${escapeHtml(dataset)}" />
            <select id="exec-status-filter" class="select">
              <option value="" ${status === "" ? "selected" : ""}>All Statuses</option>
              <option value="completed" ${status === "completed" ? "selected" : ""}>Completed</option>
              <option value="failed" ${status === "failed" ? "selected" : ""}>Failed</option>
              <option value="running" ${status === "running" ? "selected" : ""}>Running</option>
              <option value="pending" ${status === "pending" ? "selected" : ""}>Pending</option>
            </select>
            <button id="exec-apply-btn" class="btn btn-primary btn-sm" type="button">Filter</button>
          </div>
        </div>
        ${
          execRes.ok
            ? items.length
              ? `<div class="table-wrap"><table><thead><tr><th>Execution ID</th><th>Dataset</th><th>Execution Status</th><th>Lifecycle Status</th><th>Rows / Cells</th><th>Post Validation</th><th>Inspect</th></tr></thead><tbody>
                  ${items
                    .map(
                      (ex) => `<tr>
                        <td class="mono">${escapeHtml(ex.execution_id)}</td>
                        <td>${escapeHtml(ex.dataset)}</td>
                        <td>${_statusBadge(ex.execution_status)}</td>
                        <td>${_statusBadge(ex.artifact_lifecycle_status || "none")}</td>
                        <td class="mono">${ex.rows_changed} / ${ex.cells_changed}</td>
                        <td>${ex.post_validation_status ? _statusBadge(ex.post_validation_status) : "—"}</td>
                        <td style="display:flex;gap:4px;flex-wrap:wrap;">
                          <button class="btn btn-secondary btn-sm" data-inspect-exec-diff="${escapeHtml(ex.execution_id)}">Diff</button>
                          <button class="btn btn-secondary btn-sm" data-inspect-exec-recovery="${escapeHtml(ex.execution_id)}">Recovery</button>
                          <button class="btn btn-secondary btn-sm" data-inspect-exec-audit="${escapeHtml(ex.execution_id)}">Audit</button>
                        </td>
                      </tr>`
                    )
                    .join("")}
                </tbody></table></div>
                <div class="pagination-bar">
                  <span>Page ${page} of ${Math.max(1, totalPages)} (${total} executions)</span>
                  <div style="display:flex;gap:6px;">
                    <button class="btn btn-secondary btn-sm" data-page-target="executions" data-page="${page - 1}" ${page <= 1 ? "disabled" : ""}>Prev</button>
                    <button class="btn btn-secondary btn-sm" data-page-target="executions" data-page="${page + 1}" ${page >= totalPages ? "disabled" : ""}>Next</button>
                  </div>
                </div>`
              : `<div class="state-box">No staging remediation executions match this filter.</div>`
            : _renderStateBox(execRes)
        }
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Staging &amp; Archive Retention Policy Preview (Dry-Run Only)</h3>
            <p class="card-subtitle">Backed by GET /dataops/remediation-artifacts/retention-preview; never deletes artifacts</p>
          </div>
        </div>
        ${
          ret
            ? `<div class="kpi-grid">
                <div class="kpi-card"><span class="kpi-label">Staging Retention</span><span class="kpi-value">${ret.retention_policy?.staging_retention_days ?? "—"}d</span></div>
                <div class="kpi-card"><span class="kpi-label">Archive Retention</span><span class="kpi-value">${ret.retention_policy?.archive_retention_days ?? "—"}d</span></div>
                <div class="kpi-card tone-warning"><span class="kpi-label">Eligible Expired Artifacts</span><span class="kpi-value">${ret.eligible_count ?? 0}</span></div>
                <div class="kpi-card tone-success"><span class="kpi-label">Skipped Active Runs</span><span class="kpi-value">${ret.skipped_active_executions ?? 0}</span></div>
              </div>`
            : _renderStateBox(retRes)
        }
      </div>
    `,
  };
}

export function renderJobDetailInspectorHtml(res) {
  if (!res || !res.ok) {
    return _renderStateBox(res, "Unable to inspect job details.");
  }
  const j = res.data || {};
  const events = Array.isArray(j.events) ? j.events : [];
  const run = j.associated_run;

  const eventsHtml = events.length
    ? `<div class="table-wrap"><table><thead><tr><th>Event</th><th>Transition</th><th>Attempt</th><th>Worker / Actor</th><th>Timestamp (UTC)</th><th>Details</th></tr></thead><tbody>
        ${events
          .map(
            (ev) => `<tr>
              <td class="mono">${escapeHtml(ev.event_type)}</td>
              <td>${escapeHtml(ev.previous_status || "—")} &rarr; ${_statusBadge(ev.new_status)}</td>
              <td class="mono">${escapeHtml(ev.attempt_number)}</td>
              <td class="mono">${escapeHtml(ev.worker_id || ev.actor_id || "—")}</td>
              <td>${escapeHtml(formatIsoDate(ev.created_at))}</td>
              <td>${escapeHtml(ev.safe_details || "—")}</td>
            </tr>`
          )
          .join("")}
      </tbody></table></div>`
    : `<div class="state-box">No lifecycle events recorded.</div>`;

  return `
    <div style="display:flex;flex-direction:column;gap:16px;">
      <section class="drawer-section">
        <h3 class="drawer-section-title">Job Lifecycle &amp; Metadata</h3>
        <div class="kv-grid">
          <div class="kv-item"><div class="kv-label">Job ID</div><div class="kv-value mono">${escapeHtml(j.job_id)}</div></div>
          <div class="kv-item"><div class="kv-label">Status</div><div class="kv-value">${_statusBadge(j.job_status)}</div></div>
          <div class="kv-item"><div class="kv-label">Job Type</div><div class="kv-value mono">${escapeHtml(j.job_type)}</div></div>
          <div class="kv-item"><div class="kv-label">Dataset</div><div class="kv-value">${escapeHtml(j.dataset_name)}</div></div>
          <div class="kv-item"><div class="kv-label">Created By</div><div class="kv-value mono">${escapeHtml(j.created_by)}</div></div>
          <div class="kv-item"><div class="kv-label">Priority</div><div class="kv-value mono">${escapeHtml(j.priority)}</div></div>
        </div>
      </section>

      <section class="drawer-section">
        <h3 class="drawer-section-title">Retry &amp; Lease Telemetry</h3>
        <div class="kv-grid">
          <div class="kv-item"><div class="kv-label">Attempts</div><div class="kv-value mono">${escapeHtml(j.attempt_count)} / ${escapeHtml(j.max_attempts)}</div></div>
          <div class="kv-item"><div class="kv-label">Next Retry (UTC)</div><div class="kv-value">${escapeHtml(formatIsoDate(j.next_retry_at))}</div></div>
          <div class="kv-item"><div class="kv-label">Worker ID</div><div class="kv-value mono">${escapeHtml(j.worker_id || "—")}</div></div>
          <div class="kv-item"><div class="kv-label">Duration</div><div class="kv-value mono">${escapeHtml(formatDurationMs(j.duration_ms))}</div></div>
        </div>
      </section>

      <section class="drawer-section">
        <h3 class="drawer-section-title">Artifact Integrity (Controlled Storage)</h3>
        <div class="kv-grid">
          <div class="kv-item"><div class="kv-label">Artifact Status</div><div class="kv-value">${_statusBadge(j.artifact_status || "unknown")}</div></div>
          <div class="kv-item"><div class="kv-label">Original Filename</div><div class="kv-value">${escapeHtml(j.original_filename)}</div></div>
          <div class="kv-item" style="grid-column:1 / -1;"><div class="kv-label">SHA-256 Checksum</div><div class="kv-value mono">${escapeHtml(j.input_artifact_sha256)}</div></div>
        </div>
      </section>

      <section class="drawer-section">
        <h3 class="drawer-section-title">Associated DataOpsRun</h3>
        ${
          run
            ? `<div class="kv-grid">
                <div class="kv-item"><div class="kv-label">Run ID</div><div class="kv-value mono">${escapeHtml(run.run_id)}</div></div>
                <div class="kv-item"><div class="kv-label">Run Status</div><div class="kv-value">${_statusBadge(run.status)}</div></div>
              </div>`
            : j.result_reference
              ? `<div class="state-box">Linked Run ID: <span class="mono">${escapeHtml(j.result_reference)}</span></div>`
              : `<div class="state-box">No DataOpsRun recorded yet.</div>`
        }
      </section>

      <section class="drawer-section">
        <h3 class="drawer-section-title">Safe Error Details</h3>
        ${
          j.safe_error_summary || j.last_error_category
            ? `<div class="state-box error"><strong>${escapeHtml(j.last_error_category || "error")}:</strong> ${escapeHtml(j.safe_error_summary || "No detail recorded")}</div>`
            : `<div class="state-box">No errors recorded.</div>`
        }
      </section>

      <section class="drawer-section">
        <h3 class="drawer-section-title">Execution &amp; Retry History</h3>
        ${eventsHtml}
      </section>
    </div>
  `;
}

export async function renderJobsView(state) {
  const { status = "", dataset = "", start_date = "", end_date = "", page = 1 } = state.jobs;
  const [jobsRes, workersRes, schedulesRes] = await Promise.all([
    apiGet("/dataops/jobs", { status, dataset, start_date, end_date, page, page_size: 10 }, { requiresAuth: true }),
    apiGet("/dataops/jobs/workers/health", null, { requiresAuth: true }),
    apiGet("/dataops/schedules", { page: 1, page_size: 20 }, { requiresAuth: true }),
  ]);

  const kpis = buildJobOverviewKpis(jobsRes);
  const kpiHtml = kpis
    .map(
      (k) => `
      <div class="kpi-card tone-${escapeHtml(k.tone)}">
        <span class="kpi-label">${escapeHtml(k.label)}</span>
        <span class="kpi-value ${k.value === null ? "unavailable" : ""}">${escapeHtml(k.displayValue)}</span>
        <span class="kpi-sub">${escapeHtml(k.subtitle)}</span>
      </div>`
    )
    .join("");

  const jobs = jobsRes.ok ? jobsRes.data?.jobs || [] : [];
  const total = jobsRes.ok ? jobsRes.data?.total || 0 : 0;
  const totalPages = jobsRes.ok ? jobsRes.data?.total_pages || 0 : 0;

  const w = workersRes.ok ? workersRes.data : null;
  const workerRows = w?.workers || [];
  const schedules = schedulesRes.ok ? schedulesRes.data?.schedules || [] : [];

  return {
    html: `
      <div class="kpi-grid">${kpiHtml}</div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Background Job Queue</h2>
            <p class="card-subtitle">Durable PostgreSQL queue backed by GET /dataops/jobs (read-only view)</p>
          </div>
          <div class="filters-bar">
            <input id="jobs-dataset-filter" class="input" type="text" placeholder="Filter dataset..." value="${escapeHtml(dataset)}" />
            <select id="jobs-status-filter" class="select">
              <option value="" ${status === "" ? "selected" : ""}>All Statuses</option>
              <option value="queued" ${status === "queued" ? "selected" : ""}>Queued</option>
              <option value="scheduled" ${status === "scheduled" ? "selected" : ""}>Scheduled</option>
              <option value="running" ${status === "running" ? "selected" : ""}>Running</option>
              <option value="retry_wait" ${status === "retry_wait" ? "selected" : ""}>Retry Wait</option>
              <option value="completed" ${status === "completed" ? "selected" : ""}>Completed</option>
              <option value="failed" ${status === "failed" ? "selected" : ""}>Failed</option>
              <option value="cancelled" ${status === "cancelled" ? "selected" : ""}>Cancelled</option>
            </select>
            <input id="jobs-start-date" class="input" type="date" value="${escapeHtml(start_date)}" aria-label="Start date" />
            <input id="jobs-end-date" class="input" type="date" value="${escapeHtml(end_date)}" aria-label="End date" />
            <button id="jobs-apply-btn" class="btn btn-primary btn-sm" type="button">Apply</button>
          </div>
        </div>
        ${
          jobsRes.ok
            ? jobs.length
              ? `<div class="table-wrap"><table><thead><tr><th>Job ID</th><th>Job Type</th><th>Dataset</th><th>Status</th><th>Created (UTC)</th><th>Started (UTC)</th><th>Duration</th><th>Attempts</th><th>Action</th></tr></thead><tbody>
                  ${jobs
                    .map(
                      (j) => `<tr>
                        <td class="mono">${escapeHtml(j.job_id)}</td>
                        <td class="mono">${escapeHtml(j.job_type)}</td>
                        <td>${escapeHtml(j.dataset_name)}</td>
                        <td>${_statusBadge(j.job_status)}</td>
                        <td>${escapeHtml(formatIsoDate(j.created_at))}</td>
                        <td>${escapeHtml(formatIsoDate(j.started_at))}</td>
                        <td class="mono">${escapeHtml(formatDurationMs(j.duration_ms))}</td>
                        <td class="mono">${escapeHtml(j.attempt_count)} / ${escapeHtml(j.max_attempts)}</td>
                        <td><button class="btn btn-secondary btn-sm" data-inspect-job="${escapeHtml(j.job_id)}">Inspect</button></td>
                      </tr>`
                    )
                    .join("")}
                </tbody></table></div>
                <div class="pagination-bar">
                  <span>Page ${page} of ${Math.max(1, totalPages)} (${total} job(s))</span>
                  <div style="display:flex;gap:6px;">
                    <button class="btn btn-secondary btn-sm" data-page-target="jobs" data-page="${page - 1}" ${page <= 1 ? "disabled" : ""}>Prev</button>
                    <button class="btn btn-secondary btn-sm" data-page-target="jobs" data-page="${page + 1}" ${page >= totalPages ? "disabled" : ""}>Next</button>
                  </div>
                </div>`
              : `<div class="state-box">No background jobs matched the selected filters.</div>`
            : _renderStateBox(jobsRes)
        }
      </div>

      <div class="split-grid">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Worker Health</h2>
              <p class="card-subtitle">Live heartbeats, leases, active jobs, and queue depth (/dataops/jobs/workers/health)</p>
            </div>
          </div>
          ${
            w
              ? `<div class="health-grid" style="margin-bottom:12px;">
                  <div class="health-row"><div><div class="health-label">Worker Availability</div><div class="health-sub">Config enabled: ${w.worker_enabled_config ? "true" : "false"}</div></div>${w.worker_available ? `<span class="badge badge-success">${escapeHtml(w.healthy_worker_count)} Healthy</span>` : `<span class="badge badge-neutral">None Active</span>`}</div>
                  <div class="health-row"><div><div class="health-label">Queue Depth / Active Jobs</div><div class="health-sub">Queued + Scheduled + Retry Wait vs Running</div></div><span class="mono"><strong>${escapeHtml(w.queue_depth)}</strong> queued &middot; <strong>${escapeHtml(w.active_jobs)}</strong> running</span></div>
                  <div class="health-row"><div><div class="health-label">Last Heartbeat</div><div class="health-sub">${escapeHtml(formatIsoDate(w.last_heartbeat))}</div></div><span class="mono">${escapeHtml(formatIsoDate(w.last_successful_processing_at))}</span></div>
                </div>
                ${
                  workerRows.length
                    ? `<div class="table-wrap"><table><thead><tr><th>Worker ID</th><th>Type</th><th>Status</th><th>Active Job</th><th>Last Heartbeat</th></tr></thead><tbody>
                        ${workerRows
                          .map(
                            (wk) => `<tr>
                              <td class="mono">${escapeHtml(wk.worker_id)}</td>
                              <td class="mono">${escapeHtml(wk.worker_type)}</td>
                              <td>${_statusBadge(wk.status)}</td>
                              <td class="mono">${escapeHtml(wk.active_job_id || "—")}</td>
                              <td>${escapeHtml(formatIsoDate(wk.last_heartbeat_at))}</td>
                            </tr>`
                          )
                          .join("")}
                      </tbody></table></div>`
                    : `<div class="state-box">No worker heartbeats recorded yet.</div>`
                }`
              : _renderStateBox(workersRes)
          }
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Scheduled Jobs</h2>
              <p class="card-subtitle">Single-leader coordinated schedules (scheduler enabled: ${schedulesRes.ok && schedulesRes.data?.scheduler_enabled_config ? "true" : "false"})</p>
            </div>
          </div>
          ${
            schedulesRes.ok
              ? schedules.length
                ? `<div class="table-wrap"><table><thead><tr><th>Schedule Name</th><th>Type</th><th>Status</th><th>Next Run (UTC)</th><th>Last Run</th><th>Owner</th><th>Inspect</th></tr></thead><tbody>
                    ${schedules
                      .map(
                        (s) => `<tr>
                          <td><strong>${escapeHtml(s.schedule_name)}</strong><div class="health-sub mono">${escapeHtml(s.schedule_expression)} (${escapeHtml(s.timezone_name)})</div></td>
                          <td class="mono">${escapeHtml(s.schedule_type)}</td>
                          <td>${s.enabled ? `<span class="badge badge-success">${escapeHtml(s.schedule_status)}</span>` : `<span class="badge badge-warn">${escapeHtml(s.schedule_status)}</span>`}</td>
                          <td>${escapeHtml(formatIsoDate(s.next_run_at))}</td>
                          <td>${escapeHtml(formatIsoDate(s.last_run_at))}</td>
                          <td class="mono">${escapeHtml(s.owner_id)}</td>
                          <td><button class="btn btn-secondary btn-sm" data-inspect-schedule="${escapeHtml(s.schedule_id)}">Inspect</button></td>
                        </tr>`
                      )
                      .join("")}
                  </tbody></table></div>`
                : `<div class="state-box">No schedules configured yet.</div>`
              : _renderStateBox(schedulesRes)
          }
        </div>
      </div>
    `,
  };
}

export function renderNotificationDetailInspectorHtml(res) {
  if (!res || !res.ok) {
    return _renderStateBox(res, "Unable to inspect notification details.");
  }
  const n = res.data || {};
  const deliveries = Array.isArray(n.deliveries) ? n.deliveries : [];
  const audits = Array.isArray(n.audit_history) ? n.audit_history : [];

  return `
    <div style="display:flex;flex-direction:column;gap:16px;">
      <section class="drawer-section">
        <h3 class="drawer-section-title">Event Context &amp; Rule</h3>
        <div class="kv-grid">
          <div class="kv-item"><div class="kv-label">Notification ID</div><div class="kv-value mono">${escapeHtml(n.notification_id)}</div></div>
          <div class="kv-item"><div class="kv-label">Status / Severity</div><div class="kv-value">${_statusBadge(n.status)} ${_statusBadge(n.severity)}</div></div>
          <div class="kv-item"><div class="kv-label">Event Type</div><div class="kv-value mono">${escapeHtml(n.event_type)}</div></div>
          <div class="kv-item"><div class="kv-label">Rule ID</div><div class="kv-value mono">${escapeHtml(n.rule_id || "—")}</div></div>
          <div class="kv-item"><div class="kv-label">Source</div><div class="kv-value mono">${escapeHtml(n.source_type)}:${escapeHtml(n.source_id)}</div></div>
          <div class="kv-item"><div class="kv-label">Occurrences</div><div class="kv-value mono">${escapeHtml(n.occurrence_count ?? 1)}</div></div>
        </div>
        <div class="state-box" style="margin-top:8px;"><strong>${escapeHtml(n.title)}:</strong> ${escapeHtml(n.message)}</div>
      </section>

      <section class="drawer-section">
        <h3 class="drawer-section-title">Acknowledgement &amp; Resolution</h3>
        <div class="kv-grid">
          <div class="kv-item"><div class="kv-label">Acknowledged By</div><div class="kv-value mono">${escapeHtml(n.acknowledged_by || "—")}</div></div>
          <div class="kv-item"><div class="kv-label">Acknowledged At</div><div class="kv-value">${escapeHtml(formatIsoDate(n.acknowledged_at))}</div></div>
          <div class="kv-item"><div class="kv-label">Resolved By</div><div class="kv-value mono">${escapeHtml(n.resolved_by || "—")}</div></div>
          <div class="kv-item"><div class="kv-label">Resolved At</div><div class="kv-value">${escapeHtml(formatIsoDate(n.resolved_at))}</div></div>
        </div>
      </section>

      <section class="drawer-section">
        <h3 class="drawer-section-title">Delivery Attempts</h3>
        ${
          deliveries.length
            ? `<div class="table-wrap"><table><thead><tr><th>Channel</th><th>Recipient</th><th>Status</th><th>Attempts</th><th>Safe Error</th></tr></thead><tbody>
                ${deliveries
                  .map(
                    (d) => `<tr>
                      <td class="mono">${escapeHtml(d.channel)}</td>
                      <td class="mono">${escapeHtml(d.recipient_reference)}</td>
                      <td>${_statusBadge(d.delivery_status)}</td>
                      <td class="mono">${escapeHtml(d.attempt_count)} / ${escapeHtml(d.max_attempts)}</td>
                      <td>${escapeHtml(d.safe_error_summary || "—")}</td>
                    </tr>`
                  )
                  .join("")}
              </tbody></table></div>`
            : `<div class="state-box">No deliveries recorded.</div>`
        }
      </section>

      <section class="drawer-section">
        <h3 class="drawer-section-title">Immutable Audit History</h3>
        ${
          audits.length
            ? `<div class="table-wrap"><table><thead><tr><th>Action</th><th>Actor</th><th>Transition</th><th>Timestamp</th><th>Details</th></tr></thead><tbody>
                ${audits
                  .map(
                    (a) => `<tr>
                      <td class="mono">${escapeHtml(a.action)}</td>
                      <td class="mono">${escapeHtml(a.actor_id)}</td>
                      <td>${escapeHtml(a.previous_status || "—")} &rarr; ${escapeHtml(a.new_status || "—")}</td>
                      <td>${escapeHtml(formatIsoDate(a.created_at))}</td>
                      <td>${escapeHtml(a.safe_details || "—")}</td>
                    </tr>`
                  )
                  .join("")}
              </tbody></table></div>`
            : `<div class="state-box">No audit events recorded.</div>`
        }
      </section>
    </div>
  `;
}

export async function renderNotificationsView(state) {
  const { severity = "", status = "", event_type = "", start_date = "", end_date = "", page = 1 } = state.notifications;
  const identity = getSessionIdentity();
  const role = String(identity?.role || "").toLowerCase();
  const canMutateState = ["reviewer", "data_steward", "admin"].includes(role);
  const isAdmin = role === "admin";

  const [sumRes, listRes, delivRes, channelsRes, rulesRes] = await Promise.all([
    apiGet("/dataops/notifications/summary", null, { requiresAuth: true }),
    apiGet("/dataops/notifications", { severity, status, event_type, start_date, end_date, page, page_size: 10 }, { requiresAuth: true }),
    apiGet("/dataops/notifications/deliveries", { page: 1, page_size: 10 }, { requiresAuth: true }),
    apiGet("/dataops/notifications/channels", null, { requiresAuth: true }),
    apiGet("/dataops/alert-rules", null, { requiresAuth: true }),
  ]);

  const kpis = buildNotificationOverviewKpis(sumRes);
  const kpiHtml = kpis
    .map(
      (k) => `
      <div class="kpi-card tone-${escapeHtml(k.tone)}">
        <span class="kpi-label">${escapeHtml(k.label)}</span>
        <span class="kpi-value ${k.value === null ? "unavailable" : ""}">${escapeHtml(k.displayValue)}</span>
        <span class="kpi-sub">${escapeHtml(k.subtitle)}</span>
      </div>`
    )
    .join("");

  const items = listRes.ok ? listRes.data?.notifications || [] : [];
  const total = listRes.ok ? listRes.data?.total || 0 : 0;
  const totalPages = listRes.ok ? listRes.data?.total_pages || 0 : 0;
  const deliveries = delivRes.ok ? delivRes.data?.deliveries || [] : [];
  const channelMap = channelsRes.ok ? channelsRes.data?.channels || {} : {};
  const rules = rulesRes.ok ? rulesRes.data?.rules || [] : [];

  return {
    html: `
      <div class="kpi-grid">${kpiHtml}</div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Notification Feed</h2>
            <p class="card-subtitle">Real-time operational alerts with role-gated Read / Acknowledge / Resolve tracking</p>
          </div>
          <div class="filters-bar">
            <select id="notif-severity-filter" class="select">
              <option value="" ${severity === "" ? "selected" : ""}>All Severities</option>
              <option value="critical" ${severity === "critical" ? "selected" : ""}>Critical</option>
              <option value="high" ${severity === "high" ? "selected" : ""}>High</option>
              <option value="medium" ${severity === "medium" ? "selected" : ""}>Medium</option>
              <option value="low" ${severity === "low" ? "selected" : ""}>Low</option>
              <option value="info" ${severity === "info" ? "selected" : ""}>Info</option>
            </select>
            <select id="notif-status-filter" class="select">
              <option value="" ${status === "" ? "selected" : ""}>All Statuses</option>
              <option value="unread" ${status === "unread" ? "selected" : ""}>Unread</option>
              <option value="read" ${status === "read" ? "selected" : ""}>Read</option>
              <option value="acknowledged" ${status === "acknowledged" ? "selected" : ""}>Acknowledged</option>
              <option value="resolved" ${status === "resolved" ? "selected" : ""}>Resolved</option>
            </select>
            <input id="notif-event-filter" class="input" type="text" placeholder="Event type..." value="${escapeHtml(event_type)}" />
            <input id="notif-start-date" class="input" type="date" value="${escapeHtml(start_date)}" aria-label="Start date" />
            <input id="notif-end-date" class="input" type="date" value="${escapeHtml(end_date)}" aria-label="End date" />
            <button id="notif-apply-btn" class="btn btn-primary btn-sm" type="button">Apply</button>
          </div>
        </div>
        ${
          listRes.ok
            ? items.length
              ? `<div class="table-wrap"><table><thead><tr><th>Title</th><th>Severity</th><th>Event Type</th><th>Source Reference</th><th>Created (UTC)</th><th>Status</th><th>Actions</th></tr></thead><tbody>
                  ${items
                    .map(
                      (n) => `<tr>
                        <td><strong>${escapeHtml(n.title)}</strong>${n.occurrence_count > 1 ? ` <span class="badge badge-neutral">&times;${escapeHtml(n.occurrence_count)}</span>` : ""}</td>
                        <td>${_statusBadge(n.severity)}</td>
                        <td class="mono">${escapeHtml(n.event_type)}</td>
                        <td class="mono">${escapeHtml(n.source_type)}:${escapeHtml(n.source_id)}</td>
                        <td>${escapeHtml(formatIsoDate(n.created_at))}</td>
                        <td>${_statusBadge(n.status)}</td>
                        <td style="display:flex;gap:4px;flex-wrap:wrap;">
                          <button class="btn btn-secondary btn-sm" data-inspect-notification="${escapeHtml(n.notification_id)}">Inspect</button>
                          ${canMutateState && n.status === "unread" ? `<button class="btn btn-secondary btn-sm" data-notif-action="read" data-notif-id="${escapeHtml(n.notification_id)}">Read</button>` : ""}
                          ${canMutateState && (n.status === "unread" || n.status === "read") ? `<button class="btn btn-secondary btn-sm" data-notif-action="acknowledge" data-notif-id="${escapeHtml(n.notification_id)}">Acknowledge</button>` : ""}
                          ${canMutateState && n.status !== "resolved" ? `<button class="btn btn-primary btn-sm" data-notif-action="resolve" data-notif-id="${escapeHtml(n.notification_id)}">Resolve</button>` : ""}
                        </td>
                      </tr>`
                    )
                    .join("")}
                </tbody></table></div>
                <div class="pagination-bar">
                  <span>Page ${page} of ${Math.max(1, totalPages)} (${total} alert(s))</span>
                  <div style="display:flex;gap:6px;">
                    <button class="btn btn-secondary btn-sm" data-page-target="notifications" data-page="${page - 1}" ${page <= 1 ? "disabled" : ""}>Prev</button>
                    <button class="btn btn-secondary btn-sm" data-page-target="notifications" data-page="${page + 1}" ${page >= totalPages ? "disabled" : ""}>Next</button>
                  </div>
                </div>`
              : `<div class="state-box">No notifications matched the selected filters.</div>`
            : _renderStateBox(listRes)
        }
      </div>

      <div class="split-grid">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Delivery Outbox Monitoring</h2>
              <p class="card-subtitle">Channel status (dispatcher enabled: ${channelsRes.ok && channelsRes.data?.dispatcher_enabled_config ? "true" : "false"})</p>
            </div>
          </div>
          ${
            channelsRes.ok
              ? `<div class="health-grid" style="margin-bottom:12px;">
                  ${Object.values(channelMap)
                    .map(
                      (c) => `<div class="health-row"><div><div class="health-label mono">${escapeHtml(c.channel)}</div><div class="health-sub">${escapeHtml(c.recipient_preview || "Not configured in environment")}</div></div>${c.configured ? `<span class="badge badge-success">Configured</span>` : `<span class="badge badge-neutral">Unconfigured</span>`}</div>`
                    )
                    .join("")}
                </div>`
              : ""
          }
          ${
            delivRes.ok
              ? deliveries.length
                ? `<div class="table-wrap"><table><thead><tr><th>Channel</th><th>Status</th><th>Attempts</th><th>Next Retry</th><th>Error Summary</th><th>Sent At</th></tr></thead><tbody>
                    ${deliveries
                      .map(
                        (d) => `<tr>
                          <td class="mono">${escapeHtml(d.channel)}</td>
                          <td>${_statusBadge(d.delivery_status)}</td>
                          <td class="mono">${escapeHtml(d.attempt_count)} / ${escapeHtml(d.max_attempts)}</td>
                          <td>${escapeHtml(formatIsoDate(d.next_retry_at))}</td>
                          <td>${escapeHtml(d.safe_error_summary || "—")}</td>
                          <td>${escapeHtml(formatIsoDate(d.sent_at))}</td>
                        </tr>`
                      )
                      .join("")}
                  </tbody></table></div>`
                : `<div class="state-box">No delivery records yet.</div>`
              : _renderStateBox(delivRes)
          }
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Alert Rules</h2>
              <p class="card-subtitle">${isAdmin ? "Administrator rule management enabled" : "Read-only rule view (Administrator required to modify rules)"}</p>
            </div>
          </div>
          ${
            rulesRes.ok
              ? rules.length
                ? `<div class="table-wrap"><table><thead><tr><th>Rule Name</th><th>Event Type</th><th>Severity</th><th>Status</th><th>Cooldown</th><th>Channels</th>${isAdmin ? "<th>Admin</th>" : ""}</tr></thead><tbody>
                    ${rules
                      .map(
                        (r) => `<tr>
                          <td><strong>${escapeHtml(r.rule_name)}</strong></td>
                          <td class="mono">${escapeHtml(r.event_type)}</td>
                          <td>${_statusBadge(r.severity)}</td>
                          <td>${r.enabled ? `<span class="badge badge-success">enabled</span>` : `<span class="badge badge-warn">disabled</span>`}</td>
                          <td class="mono">${escapeHtml(r.cooldown_seconds)}s</td>
                          <td class="mono">${escapeHtml((r.channel_configuration?.channels || ["in_app"]).join(", "))}</td>
                          ${isAdmin ? `<td><button class="btn btn-secondary btn-sm" data-toggle-rule="${escapeHtml(r.rule_id)}" data-rule-enabled="${r.enabled ? "true" : "false"}">${r.enabled ? "Disable" : "Enable"}</button></td>` : ""}
                        </tr>`
                      )
                      .join("")}
                  </tbody></table></div>`
                : `<div class="state-box">No alert rules defined yet.</div>`
              : _renderStateBox(rulesRes)
          }
        </div>
      </div>
    `,
  };
}

export function renderArtifactDetailInspectorHtml(res) {
  if (!res || !res.ok) {
    return _renderStateBox(res, "Unable to inspect artifact details.");
  }
  const a = res.data || {};
  const audits = Array.isArray(a.audit_history) ? a.audit_history : [];
  return `
    <div style="display:flex;flex-direction:column;gap:16px;">
      <section class="drawer-section">
        <h3 class="drawer-section-title">Artifact Registry Metadata</h3>
        <div class="kv-grid">
          <div class="kv-item"><div class="kv-label">Artifact ID</div><div class="kv-value mono">${escapeHtml(a.artifact_id)}</div></div>
          <div class="kv-item"><div class="kv-label">Category</div><div class="kv-value mono">${escapeHtml(a.artifact_type)}</div></div>
          <div class="kv-item"><div class="kv-label">Lifecycle Status</div><div class="kv-value">${_statusBadge(a.artifact_status)}</div></div>
          <div class="kv-item"><div class="kv-label">Integrity Status</div><div class="kv-value">${_statusBadge(a.integrity_status)}</div></div>
          <div class="kv-item"><div class="kv-label">Size</div><div class="kv-value mono">${escapeHtml(formatBytes(a.file_size_bytes))}</div></div>
          <div class="kv-item"><div class="kv-label">Retention Hold</div><div class="kv-value">${a.retention_hold ? "Active Hold" : "None"}</div></div>
          <div class="kv-item" style="grid-column:1 / -1;"><div class="kv-label">Normalized Storage Path</div><div class="kv-value mono">${escapeHtml(a.storage_path)}</div></div>
          <div class="kv-item" style="grid-column:1 / -1;"><div class="kv-label">SHA-256 Checksum</div><div class="kv-value mono">${escapeHtml(a.sha256_checksum || "Not recorded")}</div></div>
        </div>
      </section>

      <section class="drawer-section">
        <h3 class="drawer-section-title">Workflow References &amp; Retention</h3>
        <div class="kv-grid">
          <div class="kv-item"><div class="kv-label">Related Run</div><div class="kv-value mono">${escapeHtml(a.related_run_id || "—")}</div></div>
          <div class="kv-item"><div class="kv-label">Related Job</div><div class="kv-value mono">${escapeHtml(a.related_job_id || "—")}</div></div>
          <div class="kv-item"><div class="kv-label">Related Execution</div><div class="kv-value mono">${escapeHtml(a.related_execution_id || "—")}</div></div>
          <div class="kv-item"><div class="kv-label">Retention Expires</div><div class="kv-value">${escapeHtml(formatIsoDate(a.retention_expires_at))}</div></div>
        </div>
      </section>

      <section class="drawer-section">
        <h3 class="drawer-section-title">Storage Governance Audit History</h3>
        ${
          audits.length
            ? `<div class="table-wrap"><table><thead><tr><th>Action</th><th>Actor</th><th>Transition</th><th>Timestamp</th><th>Details</th></tr></thead><tbody>
                ${audits
                  .map(
                    (au) => `<tr>
                      <td class="mono">${escapeHtml(au.action)}</td>
                      <td class="mono">${escapeHtml(au.actor_id)}</td>
                      <td>${escapeHtml(au.previous_status || "—")} &rarr; ${escapeHtml(au.new_status || "—")}</td>
                      <td>${escapeHtml(formatIsoDate(au.created_at))}</td>
                      <td>${escapeHtml(au.details || "—")}</td>
                    </tr>`
                  )
                  .join("")}
              </tbody></table></div>`
            : `<div class="state-box">No audit history entries recorded yet.</div>`
        }
      </section>
    </div>
  `;
}

export async function renderStorageView(state) {
  const { artifact_type = "", artifact_status = "", integrity_status = "", registered = "", page = 1 } = state.storage;
  const identity = getSessionIdentity();
  const role = String(identity?.role || "").toLowerCase();
  const canVerify = ["reviewer", "data_steward", "admin"].includes(role);
  const isAdmin = role === "admin";

  const [sumRes, invRes, previewRes, policiesRes] = await Promise.all([
    apiGet("/dataops/storage/summary", null, { requiresAuth: true }),
    apiGet(
      "/dataops/storage/artifacts",
      { artifact_type, artifact_status, integrity_status, registered, page, page_size: 10 },
      { requiresAuth: true }
    ),
    apiGet("/dataops/storage/cleanup-preview", null, { requiresAuth: true }),
    apiGet("/dataops/storage/retention-policies", null, { requiresAuth: true }),
  ]);

  const kpis = buildStorageOverviewKpis(sumRes);
  const kpiHtml = kpis
    .map(
      (k) => `
      <div class="kpi-card tone-${escapeHtml(k.tone)}">
        <span class="kpi-label">${escapeHtml(k.label)}</span>
        <span class="kpi-value ${k.value === null ? "unavailable" : ""}">${escapeHtml(k.displayValue)}</span>
        <span class="kpi-sub">${escapeHtml(k.subtitle)}</span>
      </div>`
    )
    .join("");

  const sData = sumRes.ok ? sumRes.data : null;
  const categories = (sData?.usage_by_category || []).map((c) => ({
    artifact_type: c.artifact_type,
    disk_bytes: c.disk_bytes,
    file_count: c.file_count,
  }));
  const invItems = invRes.ok ? invRes.data?.artifacts || [] : [];
  const total = invRes.ok ? invRes.data?.total || 0 : 0;
  const totalPages = invRes.ok ? invRes.data?.total_pages || 0 : 0;
  const prev = previewRes.ok ? previewRes.data : null;
  const policies = policiesRes.ok ? policiesRes.data?.policies || [] : [];

  return {
    html: `
      <div class="kpi-grid">${kpiHtml}</div>

      <div class="charts-grid">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Storage Distribution by Category</h2>
              <p class="card-subtitle">Actual disk usage across configured DataPilot AI artifact directories</p>
            </div>
          </div>
          ${
            sData
              ? renderHorizontalBarChart(categories, {
                  labelKey: "artifact_type",
                  valueKey: "disk_bytes",
                  secondaryKey: "file_count",
                  secondaryLabel: "file(s)",
                  color: "#0284c7",
                  emptyMessage: "No physical artifacts found in storage directories.",
                })
              : _renderStateBox(sumRes)
          }
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Quota &amp; Cleanup Preview Summary</h2>
              <p class="card-subtitle">Read-only retention evaluation protecting active workflows and unregistered files</p>
            </div>
          </div>
          ${
            prev
              ? `<div class="health-grid">
                  <div class="health-row"><div><div class="health-label">Cleanup Eligible</div><div class="health-sub">Estimated reclaimable: ${escapeHtml(formatBytes(prev.estimated_bytes_reclaimable))}</div></div><span class="badge badge-warn">${escapeHtml(prev.eligible_count)} eligible</span></div>
                  <div class="health-row"><div><div class="health-label">Protected Artifacts</div><div class="health-sub">Active jobs, schedules, remediation recovery &amp; unregistered</div></div><span class="badge badge-success">${escapeHtml(prev.protected_count)} protected</span></div>
                  <div class="health-row"><div><div class="health-label">Manual Review Required</div><div class="health-sub">Missing / corrupted flagged artifacts</div></div><span class="badge ${prev.manual_review_count > 0 ? "badge-danger" : "badge-neutral"}">${escapeHtml(prev.manual_review_count)}</span></div>
                  <div class="health-row"><div><div class="health-label">Storage Quota Status</div><div class="health-sub">${sData?.quota_monitoring?.quota_configured ? `${escapeHtml(sData.quota_monitoring.usage_percent)}% of ${escapeHtml(formatBytes(sData.quota_monitoring.quota_bytes))}` : "Quota unconfigured (actual disk usage tracked)"}</div></div><span class="badge ${sData?.quota_monitoring?.warning_threshold_exceeded ? "badge-danger" : "badge-neutral"}">${sData?.quota_monitoring?.warning_threshold_exceeded ? "Warning" : "Nominal"}</span></div>
                </div>`
              : _renderStateBox(previewRes)
          }
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Unified Artifact Inventory</h2>
            <p class="card-subtitle">Registered &amp; unregistered legacy artifacts under controlled project roots</p>
          </div>
          <div class="filters-bar">
            <select id="storage-type-filter" class="select">
              <option value="" ${artifact_type === "" ? "selected" : ""}>All Types</option>
              <option value="raw_upload" ${artifact_type === "raw_upload" ? "selected" : ""}>Raw Upload</option>
              <option value="processed_data" ${artifact_type === "processed_data" ? "selected" : ""}>Processed Data</option>
              <option value="quarantine_data" ${artifact_type === "quarantine_data" ? "selected" : ""}>Quarantine Data</option>
              <option value="job_input" ${artifact_type === "job_input" ? "selected" : ""}>Job Input</option>
              <option value="remediation_staging" ${artifact_type === "remediation_staging" ? "selected" : ""}>Remediation Staging</option>
              <option value="remediation_archive" ${artifact_type === "remediation_archive" ? "selected" : ""}>Remediation Archive</option>
              <option value="temporary_artifact" ${artifact_type === "temporary_artifact" ? "selected" : ""}>Temporary</option>
            </select>
            <select id="storage-status-filter" class="select">
              <option value="" ${artifact_status === "" ? "selected" : ""}>All Statuses</option>
              <option value="active" ${artifact_status === "active" ? "selected" : ""}>Active</option>
              <option value="unregistered" ${artifact_status === "unregistered" ? "selected" : ""}>Unregistered</option>
              <option value="archived" ${artifact_status === "archived" ? "selected" : ""}>Archived</option>
              <option value="corrupted" ${artifact_status === "corrupted" ? "selected" : ""}>Corrupted</option>
              <option value="missing" ${artifact_status === "missing" ? "selected" : ""}>Missing</option>
            </select>
            <select id="storage-registered-filter" class="select">
              <option value="" ${registered === "" ? "selected" : ""}>All Registration</option>
              <option value="true" ${registered === "true" ? "selected" : ""}>Registered Only</option>
              <option value="false" ${registered === "false" ? "selected" : ""}>Unregistered Only</option>
            </select>
            <button id="storage-apply-btn" class="btn btn-primary btn-sm" type="button">Apply</button>
          </div>
        </div>
        ${
          invRes.ok
            ? invItems.length
              ? `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Type</th><th>Path</th><th>Size</th><th>Status</th><th>Integrity</th><th>Retention</th><th>Actions</th></tr></thead><tbody>
                  ${invItems
                    .map(
                      (a) => `<tr>
                        <td><strong>${escapeHtml(a.artifact_name)}</strong>${a.registered ? "" : ` <span class="badge badge-warn">legacy</span>`}</td>
                        <td class="mono">${escapeHtml(a.artifact_type)}</td>
                        <td class="mono">${escapeHtml(a.storage_path)}</td>
                        <td class="mono">${escapeHtml(formatBytes(a.file_size_bytes))}</td>
                        <td>${_statusBadge(a.artifact_status)}</td>
                        <td>${_statusBadge(a.integrity_status)}</td>
                        <td>${a.retention_eligible ? `<span class="badge badge-warn">eligible</span>` : `<span class="health-sub">${escapeHtml(a.eligibility_reason)}</span>`}</td>
                        <td style="display:flex;gap:4px;flex-wrap:wrap;">
                          ${a.artifact_id ? `<button class="btn btn-secondary btn-sm" data-inspect-artifact="${escapeHtml(a.artifact_id)}">Inspect</button>` : ""}
                          ${canVerify && a.artifact_id ? `<button class="btn btn-secondary btn-sm" data-verify-artifact="${escapeHtml(a.artifact_id)}">Verify</button>` : ""}
                        </td>
                      </tr>`
                    )
                    .join("")}
                </tbody></table></div>
                <div class="pagination-bar">
                  <span>Page ${page} of ${Math.max(1, totalPages)} (${total} artifact(s))</span>
                  <div style="display:flex;gap:6px;">
                    <button class="btn btn-secondary btn-sm" data-page-target="storage" data-page="${page - 1}" ${page <= 1 ? "disabled" : ""}>Prev</button>
                    <button class="btn btn-secondary btn-sm" data-page-target="storage" data-page="${page + 1}" ${page >= totalPages ? "disabled" : ""}>Next</button>
                  </div>
                </div>`
              : `<div class="state-box">No artifacts matched the selected filters.</div>`
            : _renderStateBox(invRes)
        }
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Retention Policies by Category</h2>
            <p class="card-subtitle">${isAdmin ? "Administrator retention policy management enabled" : "Read-only policy view (Administrator required to modify)"}</p>
          </div>
        </div>
        ${
          policiesRes.ok
            ? policies.length
              ? `<div class="table-wrap"><table><thead><tr><th>Policy Name</th><th>Category</th><th>Retention (Days)</th><th>Min Age (Hours)</th><th>Preserve Referenced</th><th>Status</th>${isAdmin ? "<th>Admin</th>" : ""}</tr></thead><tbody>
                  ${policies
                    .map(
                      (p) => `<tr>
                        <td><strong>${escapeHtml(p.policy_name)}</strong></td>
                        <td class="mono">${escapeHtml(p.artifact_type)}</td>
                        <td class="mono">${escapeHtml(p.retention_days)}d</td>
                        <td class="mono">${escapeHtml(p.minimum_age_hours)}h</td>
                        <td>${p.preserve_if_referenced ? "Yes" : "No"}</td>
                        <td>${p.enabled ? `<span class="badge badge-success">enabled</span>` : `<span class="badge badge-warn">disabled</span>`}</td>
                        ${isAdmin ? `<td><button class="btn btn-secondary btn-sm" data-toggle-policy="${escapeHtml(p.policy_id)}" data-policy-enabled="${p.enabled ? "true" : "false"}">${p.enabled ? "Disable" : "Enable"}</button></td>` : ""}
                      </tr>`
                    )
                    .join("")}
                </tbody></table></div>`
              : `<div class="state-box">No retention policies configured.</div>`
            : _renderStateBox(policiesRes)
        }
      </div>
    `,
  };
}
