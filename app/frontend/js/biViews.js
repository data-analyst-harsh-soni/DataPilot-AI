import {
  apiDelete,
  apiDownload,
  apiGet,
  apiPatch,
  apiPost,
  apiUpload,
  apiUploadWithProgress,
  clearSessionToken,
  escapeHtml,
  getSessionIdentity,
} from "./apiClient.js";
import { renderBIChart, renderEmptyChart } from "./charts.js";
import { renderErrorBoundary } from "./views.js";

function _fmtDate(val) {
  if (!val) return "-";
  const d = new Date(val);
  if (Number.isNaN(d.getTime())) return String(val);
  return d.toISOString().replace("T", " ").slice(0, 16) + " UTC";
}

function _statusBadge(status) {
  const s = String(status || "unknown").toLowerCase();
  let cls = "neutral";
  if (["completed", "healthy", "applied", "low", "info", "validated"].includes(s)) cls = "success";
  else if (
    [
      "awaiting_approval",
      "previewed",
      "warning",
      "medium",
      "retry_wait",
      "running",
      "queued",
      "mapping_required",
      "completed_with_errors",
      "validating",
    ].includes(s)
  ) {
    cls = "warn";
  } else if (["failed", "critical", "high", "quarantined"].includes(s)) cls = "danger";
  return `<span class="badge badge-${cls}">${escapeHtml(s.replaceAll("_", " "))}</span>`;
}

function _fmtBytes(bytes) {
  const n = Number(bytes || 0);
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function _renderBanner(notice) {
  if (!notice || !notice.text) return "";
  const kind = notice.kind === "error" ? "error" : notice.kind === "auth" ? "auth" : "";
  return `
    <div class="state-box ${kind}" style="text-align:left;padding:12px 16px;">
      <strong>${escapeHtml(notice.title || (notice.kind === "error" ? "Action failed" : "Status"))}:</strong>
      <span>${escapeHtml(notice.text)}</span>
    </div>
  `;
}

function _renderColumns(cols) {
  return Array.isArray(cols) ? cols : [];
}

export function formatColumnOptionLabel(col) {
  const dtype = col?.inferred_type || col?.dtype || "";
  const tag = col?.is_sensitive ? " [sensitive]" : dtype ? ` (${dtype})` : "";
  return `${col?.name || ""}${tag}`;
}

function _buildColOptions(cols, selectedValue, { includeEmpty = false, emptyLabel = "-- Select --" } = {}) {
  const list = _renderColumns(cols);
  const opts = [];
  if (includeEmpty) {
    opts.push(`<option value="">${escapeHtml(emptyLabel)}</option>`);
  }
  for (const col of list) {
    const name = String(col.name || "");
    if (!name) continue;
    const label = formatColumnOptionLabel(col);
    const sel = selectedValue === name ? " selected" : "";
    opts.push(`<option value="${escapeHtml(name)}"${sel}>${escapeHtml(label)}</option>`);
  }
  return opts.join("");
}

function _triggerBlobDownload(blob, filename) {
  if (!blob || typeof document === "undefined" || typeof URL === "undefined") return;
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename || "daily_insights_report.dat";
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function renderBIOverviewView(state) {
  const st = state.biOverview;
  const res = await apiGet(
    "/dataops/bi/overview",
    {
      dataset_id: st.datasetId || undefined,
      date_from: st.dateFrom || undefined,
      date_to: st.dateTo || undefined,
    },
    { requiresAuth: true }
  );

  if (!res.ok) {
    return {
      html: renderErrorBoundary(res.message || "Unable to load BI Overview.", res.kind),
    };
  }

  const data = res.data || {};
  const datasets = Array.isArray(data.datasets) ? data.datasets : [];
  if (!data.has_data || datasets.length === 0) {
    return {
      html: `
        <section class="card">
          <div class="state-box">
            <h3 style="margin:0 0 8px 0;">No Datasets Ingested Yet</h3>
            <p style="margin:0 0 14px 0;">
              Connect a data source or upload your daily CSV, Excel, or JSON file to activate quality checks,
              daily insights, and custom charts.
            </p>
            <button id="bi-empty-upload-btn" class="btn btn-primary" type="button" data-nav-view="ingestion">
              Upload First Dataset
            </button>
          </div>
        </section>
      `,
    };
  }

  const k = data.kpis || {};
  const selectedDs = data.selected_dataset || datasets[0];
  if (!st.datasetId && selectedDs) st.datasetId = selectedDs.dataset_id;
  const dsOpts = datasets
    .map(
      (ds) =>
        `<option value="${escapeHtml(ds.dataset_id)}"${
          selectedDs && ds.dataset_id === selectedDs.dataset_id ? " selected" : ""
        }>${escapeHtml(ds.name)} (${Number(ds.row_count || 0)} rows)</option>`
    )
    .join("");

  const batches = Array.isArray(data.recent_batches) ? data.recent_batches : [];
  const defaultCharts = Array.isArray(data.default_charts) ? data.default_charts : [];
  const savedCharts = Array.isArray(data.saved_charts) ? data.saved_charts : [];

  const dsRows = datasets
    .map(
      (ds) => `
      <tr>
        <td><strong>${escapeHtml(ds.name)}</strong><div class="mono" style="font-size:11px;color:var(--text-muted);">${escapeHtml(ds.dataset_id)}</div></td>
        <td>${escapeHtml(ds.source_type || "-")}</td>
        <td>${Number(ds.row_count || 0).toLocaleString()}</td>
        <td>${Number(ds.column_count || 0)}</td>
        <td>${escapeHtml((ds.allowed_roles || []).join(", "))}</td>
        <td>${escapeHtml(_fmtDate(ds.updated_at))}</td>
        <td>
          <button class="btn btn-secondary btn-sm" type="button" data-bi-action="select-overview-ds" data-ds-id="${escapeHtml(ds.dataset_id)}">Inspect</button>
          <button class="btn btn-secondary btn-sm" type="button" data-bi-action="open-builder-ds" data-ds-id="${escapeHtml(ds.dataset_id)}">Build Chart</button>
        </td>
      </tr>
    `
    )
    .join("");

  const batchRows = batches
    .slice(0, 8)
    .map(
      (b) => `
      <tr>
        <td class="mono">${escapeHtml(b.batch_id)}</td>
        <td>${escapeHtml(b.source_name || b.source_type || "-")}</td>
        <td>${_statusBadge(b.status)}</td>
        <td>${Number(b.total_rows ?? b.row_count ?? 0)}</td>
        <td>${Number(b.clean_rows ?? b.clean_count ?? 0)}</td>
        <td>${Number(b.quarantined_rows ?? b.quarantined_count ?? 0)}</td>
        <td>${Number(b.duplicate_rows ?? b.duplicate_count ?? 0)}</td>
        <td>${b.quality_score != null ? Number(b.quality_score).toFixed(1) + "%" : "-"}</td>
        <td>${escapeHtml(_fmtDate(b.created_at))}</td>
      </tr>
    `
    )
    .join("");

  const defaultCards = defaultCharts
    .map(
      (c) => `
      <article class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">${escapeHtml(c.title || "Dataset Distribution")}</h3>
            <p class="card-subtitle">${escapeHtml((c.chart_type || "bar").toUpperCase())} · ${escapeHtml(c.aggregation || "COUNT")}(${escapeHtml(c.y_field || c.x_field || "*")})</p>
          </div>
        </div>
        <div class="card-body">${renderBIChart(c, 210)}</div>
      </article>
    `
    )
    .join("");

  const savedCards = savedCharts
    .map(
      (sc) => `
      <article class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">${escapeHtml(sc.title)}</h3>
            <p class="card-subtitle">${escapeHtml(sc.description || `${sc.chart_type} · ${sc.dataset_id}`)}</p>
          </div>
          <div style="display:flex;gap:6px;">
            <button class="btn btn-secondary btn-sm" type="button" data-bi-action="edit-saved-chart" data-chart-id="${escapeHtml(sc.chart_id)}">Edit</button>
            <button class="btn btn-secondary btn-sm" type="button" data-bi-action="delete-saved-chart" data-chart-id="${escapeHtml(sc.chart_id)}">Remove</button>
          </div>
        </div>
        <div class="card-body">${renderBIChart(sc.data, 210)}</div>
      </article>
    `
    )
    .join("");

  return {
    html: `
      ${_renderBanner(st.notice)}
      <section class="card">
        <div class="card-header" style="flex-wrap:wrap;gap:12px;">
          <div>
            <h2 class="card-title">Connected Database Filters</h2>
            <p class="card-subtitle">Live metrics queried directly from PostgreSQL/DataPilot dataset records</p>
          </div>
          <form id="bi-overview-filter-form" class="bi-inline-form">
            <select id="bi-ov-dataset" class="input">${dsOpts}</select>
            <input id="bi-ov-from" class="input" type="date" value="${escapeHtml(st.dateFrom || "")}" aria-label="Date from" />
            <input id="bi-ov-to" class="input" type="date" value="${escapeHtml(st.dateTo || "")}" aria-label="Date to" />
            <button class="btn btn-primary btn-sm" type="submit">Apply Filters</button>
            <button id="bi-ov-reset" class="btn btn-secondary btn-sm" type="button">Reset</button>
            <button class="btn btn-secondary btn-sm" type="button" data-nav-view="charts">+ New Chart</button>
          </form>
        </div>
      </section>

      <section class="kpi-grid">
        <div class="kpi-card"><div class="kpi-label">Total Records</div><div class="kpi-value">${Number(k.total_records || 0).toLocaleString()}</div><div class="kpi-sub">Approved clean rows${k.selected_dataset_records != null ? ` · Selected ${Number(k.selected_dataset_records).toLocaleString()}` : ""}</div></div>
        <div class="kpi-card"><div class="kpi-label">Total Datasets</div><div class="kpi-value">${Number(k.total_datasets || 0)}</div><div class="kpi-sub">Active catalogs</div></div>
        <div class="kpi-card"><div class="kpi-label">Data Quality Score</div><div class="kpi-value">${k.data_quality_score != null ? Number(k.data_quality_score).toFixed(1) + "%" : "-"}</div><div class="kpi-sub">Latest batch average (${Number(k.quarantined_records || 0).toLocaleString()} quarantined)</div></div>
        <div class="kpi-card"><div class="kpi-label">Missing Cells / Duplicates</div><div class="kpi-value">${Number(k.missing_cell_count ?? k.missing_records ?? 0).toLocaleString()} / ${Number(k.duplicate_records || 0).toLocaleString()}</div><div class="kpi-sub">Missing cells ${Number(k.missing_value_pct || 0).toFixed(1)}% · Status ${escapeHtml(k.recent_processing_status || "-")}</div></div>
      </section>

      <section class="charts-grid">${defaultCards || `<article class="card"><div class="card-body">${renderEmptyChart("Select a dataset to view default charts.")}</div></article>`}</section>

      ${
        savedCharts.length > 0
          ? `<section><h3 class="drawer-section-title" style="margin:6px 0 10px 0;">Pinned Custom Charts</h3><div class="charts-grid">${savedCards}</div></section>`
          : ""
      }

      <section class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Available Datasets</h3>
            <p class="card-subtitle">Latest ingestion: ${escapeHtml(_fmtDate(k.latest_ingestion_date))}</p>
          </div>
          <button class="btn btn-secondary btn-sm" type="button" data-nav-view="ingestion">Upload Batch</button>
        </div>
        <div class="card-body table-wrap">
          <table class="data-table">
            <thead><tr><th>Dataset</th><th>Source</th><th>Records</th><th>Columns</th><th>Roles</th><th>Updated</th><th>Actions</th></tr></thead>
            <tbody>${dsRows}</tbody>
          </table>
        </div>
      </section>

      <section class="card">
        <div class="card-header"><h3 class="card-title">Recent Processing Batches</h3></div>
        <div class="card-body table-wrap">
          <table class="data-table">
            <thead><tr><th>Batch ID</th><th>Source</th><th>Status</th><th>Rows</th><th>Clean</th><th>Quarantined</th><th>Duplicates</th><th>Quality</th><th>Ingested At</th></tr></thead>
            <tbody>${batchRows || '<tr><td colspan="9">No batches processed yet.</td></tr>'}</tbody>
          </table>
        </div>
      </section>
    `,
  };
}

export async function renderIngestionView(state) {
  const st = state.biIngestion || (state.biIngestion = {});
  if (!Array.isArray(st.ecomQueuedFiles)) st.ecomQueuedFiles = [];
  if (typeof st.ecomUploadProgress !== "number") st.ecomUploadProgress = 0;
  if (typeof st.ecomErrorsPage !== "number" || st.ecomErrorsPage < 1) st.ecomErrorsPage = 1;
  if (typeof st.ecomErrorStage !== "string") st.ecomErrorStage = "";
  if (typeof st.ecomActiveFileId !== "string") st.ecomActiveFileId = "";

  const activeRunId = st.ecomStageResult?.sync_run_id || "";
  const [batchRes, autoRes, syncRunsRes, catalogRes, profilesRes, errRes] = await Promise.all([
    apiGet("/dataops/ingestion/batches", { page: 1, page_size: 20 }, { requiresAuth: true }),
    apiGet("/dataops/automation/status", null, { requiresAuth: true }),
    apiGet("/dataops/ecom/sync-runs", { page: 1, page_size: 12 }, { requiresAuth: true }),
    apiGet("/dataops/ecom/entities/catalog", null, { requiresAuth: true }),
    apiGet("/dataops/ecom/mapping-profiles", null, { requiresAuth: true }),
    activeRunId
      ? apiGet(
          `/dataops/ecom/sync-runs/${encodeURIComponent(activeRunId)}/errors`,
          {
            file_history_id: st.ecomActiveFileId || undefined,
            error_stage: st.ecomErrorStage || undefined,
            page: st.ecomErrorsPage,
            page_size: 20,
          },
          { requiresAuth: true }
        )
      : Promise.resolve({ ok: false, data: null }),
  ]);

  if (!batchRes.ok && batchRes.kind === "auth") {
    return { html: renderErrorBoundary(batchRes.message, "auth") };
  }
  if (!batchRes.ok) {
    return { html: renderErrorBoundary(batchRes.message || "Unable to load ingestion status.", batchRes.kind) };
  }

  const batches = batchRes.data?.items || [];
  const auto = autoRes.ok ? autoRes.data : { schedules: [], recent_jobs: [] };
  const syncRuns = syncRunsRes.ok && Array.isArray(syncRunsRes.data?.items) ? syncRunsRes.data.items : [];
  const catalogEntities = catalogRes.ok && Array.isArray(catalogRes.data?.entities) ? catalogRes.data.entities : [];
  const profiles = profilesRes.ok && Array.isArray(profilesRes.data?.items) ? profilesRes.data.items : [];
  if (errRes?.ok && errRes.data) {
    st.ecomErrorRows = errRes.data;
  }

  const lastSummary = st.lastResult ? _renderIngestionSummaryCard(st.lastResult) : "";
  const ecomStageWorkspace = st.ecomStageResult
    ? _renderEcomStageWorkspace(st, catalogEntities, profiles)
    : "";

  const queuedChips = st.ecomQueuedFiles
    .map(
      (f, idx) => `
      <span class="ecom-chip">
        <span class="badge badge-info">${escapeHtml((f.name || "").toLowerCase().endsWith(".zip") ? "ZIP" : "CSV")}</span>
        <span>${escapeHtml(f.name)}</span>
        <span class="health-sub">${escapeHtml(_fmtBytes(f.size))}</span>
        <button class="icon-btn" type="button" data-bi-action="ecom-remove-file" data-file-idx="${idx}" aria-label="Remove file">&times;</button>
      </span>`
    )
    .join("");

  const profileRows = profiles
    .slice(0, 8)
    .map(
      (p) => `
      <tr>
        <td><strong>${escapeHtml(p.profile_name)}</strong></td>
        <td><span class="badge badge-neutral">${escapeHtml(p.entity_type)}</span></td>
        <td>${Object.keys(p.column_mappings || {}).length} fields</td>
        <td>${p.hydrate_parent_entities ? "Yes" : "No"}</td>
        <td>
          <button class="btn btn-secondary btn-sm" type="button" data-bi-action="ecom-delete-profile" data-profile-id="${escapeHtml(p.profile_id)}">Delete</button>
        </td>
      </tr>`
    )
    .join("");

  const syncRunRows = syncRuns
    .map((sr) => {
      const sum = sr.summary_payload || {};
      return `
      <tr>
        <td class="mono">${escapeHtml(sr.sync_run_id)}</td>
        <td>${escapeHtml(sr.source_type)}</td>
        <td><span class="badge badge-info">${escapeHtml(sr.ingest_mode)}</span></td>
        <td>${_statusBadge(sr.status)}</td>
        <td>${Number(sr.processed_files ?? 0)} / ${Number(sr.total_files ?? 0)}</td>
        <td>${Number(sum.original_rows ?? sr.total_rows ?? 0).toLocaleString()}</td>
        <td>${Number(sum.expected_inserts ?? sr.inserted_rows ?? 0).toLocaleString()}</td>
        <td>${Number(sum.expected_updates ?? sr.updated_rows ?? 0).toLocaleString()}</td>
        <td>${Number(sum.estimated_quarantine_rows ?? sr.quarantined_rows ?? 0).toLocaleString()}</td>
        <td>
          <button class="btn btn-secondary btn-sm" type="button" data-bi-action="ecom-inspect-run" data-sync-run-id="${escapeHtml(sr.sync_run_id)}">Inspect Preview</button>
        </td>
      </tr>`;
    })
    .join("");

  const batchRows = batches
    .map(
      (b) => `
      <tr>
        <td class="mono">${escapeHtml(b.batch_id)}</td>
        <td>${escapeHtml(b.dataset_id)}</td>
        <td>${escapeHtml(b.source_name || b.source_type)}</td>
        <td>${_statusBadge(b.status)}</td>
        <td>${Number(b.total_rows ?? b.row_count ?? 0)}</td>
        <td>${Number(b.clean_rows ?? b.clean_count ?? 0)}</td>
        <td>${Number(b.quarantined_rows ?? b.quarantined_count ?? 0)}</td>
        <td>${b.quality_score != null ? Number(b.quality_score).toFixed(1) + "%" : "-"}</td>
        <td class="mono" title="${escapeHtml(b.content_sha256 || "")}">${escapeHtml((b.content_sha256 || "").slice(0, 12))}...</td>
        <td>
          ${
            b.status === "failed" || b.status === "awaiting_approval"
              ? `<button class="btn btn-secondary btn-sm" type="button" data-bi-action="retry-batch" data-batch-id="${escapeHtml(b.batch_id)}">Retry</button>`
              : `<button class="btn btn-secondary btn-sm" type="button" data-bi-action="inspect-batch-insights" data-batch-id="${escapeHtml(b.batch_id)}">Insights</button>`
          }
          <button class="btn btn-secondary btn-sm" type="button" data-bi-action="open-explorer-ds" data-ds-id="${escapeHtml(b.dataset_id)}">Explore</button>
        </td>
      </tr>
    `
    )
    .join("");

  const schedRows = (auto.schedules || [])
    .slice(0, 10)
    .map(
      (s) => `
      <tr>
        <td><strong>${escapeHtml(s.schedule_name)}</strong></td>
        <td class="mono">${escapeHtml(s.job_type)}</td>
        <td>${escapeHtml(s.schedule_type)}: <span class="mono">${escapeHtml(s.schedule_expression)}</span></td>
        <td>${_statusBadge(s.schedule_status)}</td>
        <td>${escapeHtml(_fmtDate(s.next_run_at))}</td>
        <td>${escapeHtml(_fmtDate(s.last_run_at))}</td>
      </tr>
    `
    )
    .join("");

  return {
    html: `
      ${_renderBanner(st.notice)}
      <section id="ecom-stage-card" class="card">
        <div class="card-header" style="flex-wrap:wrap;gap:10px;">
          <div>
            <h2 class="card-title">Multi-CSV &amp; ZIP E-Commerce Staging Workbench</h2>
            <p class="card-subtitle">Drag &amp; drop related CSVs (Orders, Customers, Products, Order Items, Payments, Returns, Inventory, Shipments, Categories, Reviews) or a ZIP bundle for mapping &amp; validation preview</p>
          </div>
          <span class="badge badge-info">validation_only · Zero Canonical Mutations</span>
        </div>
        <div class="card-body">
          <form id="ecom-stage-form" class="bi-form-grid">
            <div id="ecom-dropzone" class="ecom-dropzone" tabindex="0" role="button" aria-label="Drop CSV or ZIP files here or click to select">
              <strong>Drop multiple .csv files or a .zip bundle here</strong>
              <p class="health-sub" style="margin:6px 0 10px 0;">Max 25 MB per file (50 MB total bundle) · Zip-slip &amp; symlink protection enabled</p>
              <input id="ecom-stage-files" type="file" accept=".csv,.zip" multiple class="input" />
            </div>
            ${queuedChips ? `<div class="ecom-chip-list">${queuedChips}</div>` : ""}
            <div class="bi-two-col">
              <div class="form-field" style="flex-direction:row;align-items:center;gap:8px;">
                <input id="ecom-hydrate-parents" type="checkbox" />
                <label class="field-label" for="ecom-hydrate-parents">Enable hydrate_parent_entities=true for flattened Orders CSV uploads</label>
              </div>
              <div class="form-field">
                <div style="display:flex;justify-content:space-between;font-size:12px;">
                  <span>Upload &amp; Validation Progress</span>
                  <span id="ecom-progress-label">${Math.round(st.ecomUploadProgress)}%</span>
                </div>
                <div class="ecom-progress-track">
                  <div id="ecom-upload-progress" class="ecom-progress-fill" style="width:${Math.max(0, Math.min(100, st.ecomUploadProgress))}%;"></div>
                </div>
              </div>
            </div>
            <div style="display:flex;gap:10px;flex-wrap:wrap;align-items:center;">
              <button id="ecom-stage-submit-btn" class="btn btn-primary" type="submit">Stage &amp; Run Validation Preview</button>
              <button id="ecom-clear-queue-btn" class="btn btn-secondary" type="button">Clear Selected Files</button>
            </div>
          </form>
        </div>
      </section>

      ${ecomStageWorkspace}

      <section id="ecom-sync-history-card" class="card">
        <div class="card-header"><h3 class="card-title">Multi-File &amp; ZIP Validation History</h3></div>
        <div class="card-body table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Sync Run ID</th><th>Source</th><th>Mode</th><th>Status</th>
                <th>Files</th><th>Orig Rows</th><th>Est. Inserts</th><th>Est. Updates</th><th>Est. Quarantine</th><th>Action</th>
              </tr>
            </thead>
            <tbody>${syncRunRows || '<tr><td colspan="10">No multi-CSV or ZIP sync runs staged yet.</td></tr>'}</tbody>
          </table>
        </div>
      </section>

      ${
        profiles.length > 0
          ? `<section class="card">
              <div class="card-header"><h3 class="card-title">Saved Schema Mapping Profiles</h3></div>
              <div class="card-body table-wrap">
                <table class="data-table">
                  <thead><tr><th>Profile Name</th><th>Entity</th><th>Mapped Fields</th><th>Hydrate Parents</th><th>Action</th></tr></thead>
                  <tbody>${profileRows}</tbody>
                </table>
              </div>
            </section>`
          : ""
      }

      ${lastSummary}
      <section class="split-grid">
        <article class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Upload &amp; Ingest Daily Batch</h2>
              <p class="card-subtitle">Preserves immutable raw file, detects duplicates via SHA-256, cleans &amp; profiles records</p>
            </div>
          </div>
          <div class="card-body">
            <form id="bi-upload-form" class="bi-form-grid">
              <div class="form-field">
                <label class="field-label" for="bi-up-file">Dataset File (CSV, XLSX, JSON)</label>
                <input id="bi-up-file" class="input input-full" type="file" accept=".csv,.xlsx,.json" required />
              </div>
              <div class="form-field">
                <label class="field-label" for="bi-up-name">Dataset Name (optional)</label>
                <input id="bi-up-name" class="input input-full" type="text" placeholder="e.g. daily_sales_orders" />
              </div>
              <div class="form-field">
                <label class="field-label" for="bi-up-source">Source Label</label>
                <input id="bi-up-source" class="input input-full" type="text" value="manual_upload" />
              </div>
              <div class="form-field">
                <label class="field-label" for="bi-up-idem">Idempotency Key (optional)</label>
                <input id="bi-up-idem" class="input input-full" type="text" placeholder="e.g. erp-2026-12-10" />
              </div>
              <div class="form-field" style="flex-direction:row;align-items:center;gap:8px;">
                <input id="bi-up-force" type="checkbox" />
                <label class="field-label" for="bi-up-force">Allow re-ingestion if identical content was previously processed</label>
              </div>
              <div>
                <button class="btn btn-primary" type="submit">Run Autonomous Ingestion</button>
              </div>
            </form>
          </div>
        </article>

        <article class="card">
          <div class="card-header" style="flex-wrap:wrap;gap:10px;">
            <div>
              <h2 class="card-title">Scheduled Daily Workflows</h2>
              <p class="card-subtitle">Cron &amp; interval schedules executed with single-leader advisory lock</p>
            </div>
            <div class="bi-inline-form">
              <select id="bi-daily-conn-table" class="input">
                <option value="quality_runs">Connector: quality_runs</option>
                <option value="dataops_runs">Connector: dataops_runs</option>
              </select>
              <button id="bi-trigger-daily-btn" class="btn btn-secondary btn-sm" type="button">Trigger Daily Pipeline</button>
            </div>
          </div>
          <div class="card-body table-wrap">
            <table class="data-table">
              <thead><tr><th>Schedule</th><th>Job Type</th><th>Trigger</th><th>Status</th><th>Next Run</th><th>Last Run</th></tr></thead>
              <tbody>${schedRows || '<tr><td colspan="6">No automated schedules configured yet. Use Jobs view or POST /dataops/schedules.</td></tr>'}</tbody>
            </table>
          </div>
        </article>
      </section>

      <section class="card">
        <div class="card-header"><h3 class="card-title">Ingestion Batch History</h3></div>
        <div class="card-body table-wrap">
          <table class="data-table">
            <thead><tr><th>Batch ID</th><th>Dataset</th><th>Source</th><th>Status</th><th>Rows</th><th>Clean</th><th>Quarantined</th><th>Quality</th><th>SHA-256</th><th>Action</th></tr></thead>
            <tbody>${batchRows || '<tr><td colspan="10">No batches ingested yet.</td></tr>'}</tbody>
          </table>
        </div>
      </section>
    `,
  };
}

function _renderEcomStageWorkspace(st, catalogEntities, profiles) {
  const run = st.ecomStageResult;
  if (!run || !Array.isArray(run.files) || run.files.length === 0) return "";
  const files = run.files;
  const activeFile =
    files.find((f) => f.file_history_id === st.ecomActiveFileId) || files[0];
  if (!st.ecomActiveFileId && activeFile) {
    st.ecomActiveFileId = activeFile.file_history_id;
  }

  const ps = run.preview_summary || {};
  const entityOptions = [
    ...catalogEntities.map((e) => e.entity_type),
    "unknown",
  ];
  const uniqueEntityOpts = Array.from(
    new Set(entityOptions.length > 1 ? entityOptions : [
      "categories", "customers", "products", "orders", "inventory",
      "product_reviews", "order_items", "payments", "shipments", "returns", "unknown",
    ])
  );

  const selectedEntitySpec = catalogEntities.find(
    (e) => e.entity_type === activeFile.entity_type
  );
  const canonicalFields = selectedEntitySpec?.fields || [];

  const fileTabs = files
    .map((f) => {
      const isActive = f.file_history_id === activeFile.file_history_id;
      return `
      <button
        type="button"
        class="btn ${isActive ? "btn-primary" : "btn-secondary"} btn-sm"
        data-bi-action="ecom-select-file"
        data-file-id="${escapeHtml(f.file_history_id)}"
      >
        ${escapeHtml(f.source_filename)} (${escapeHtml(f.entity_type)}) · ${_statusBadge(f.status)}
      </button>`;
    })
    .join("");

  const fp = activeFile.preview || {};
  const headers = Array.isArray(activeFile.headers) ? activeFile.headers : Object.keys(activeFile.column_mapping || {});
  const colTypes = activeFile.sample_column_types || {};
  const colMapping = activeFile.column_mapping || {};

  const mappingRows = headers
    .map((hdr) => {
      const mappedTarget = colMapping[hdr] || "";
      const cmeta = colTypes[hdr] || {};
      const opts = [
        `<option value="__extra__"${!mappedTarget ? " selected" : ""}>-- Preserve in extra_attributes (Unknown) --</option>`,
        ...canonicalFields.map(
          (cf) =>
            `<option value="${escapeHtml(cf.name)}"${mappedTarget === cf.name ? " selected" : ""}>${escapeHtml(cf.name)}${cf.required ? " *" : ""} (${escapeHtml(cf.field_type)})</option>`
        ),
      ].join("");
      return `
      <tr>
        <td class="mono">${escapeHtml(hdr)}</td>
        <td>${escapeHtml(cmeta.inferred_type || "string")}</td>
        <td>${Number(cmeta.sample_missing ?? 0)}</td>
        <td>
          <select class="select ecom-col-target-select" data-source-col="${escapeHtml(hdr)}">
            ${opts}
          </select>
        </td>
      </tr>`;
    })
    .join("");

  const sampleRows = Array.isArray(activeFile.preview_rows) ? activeFile.preview_rows.slice(0, 5) : [];
  const sampleHead = headers.slice(0, 12).map((h) => `<th>${escapeHtml(h)}</th>`).join("");
  const sampleBody = sampleRows
    .map(
      (r) =>
        `<tr>${headers
          .slice(0, 12)
          .map((h) => `<td>${escapeHtml(String(r?.[h] ?? ""))}</td>`)
          .join("")}</tr>`
    )
    .join("");

  const errData = st.ecomErrorRows || { total: activeFile.total_row_errors || 0, items: activeFile.errors_sample || [], page: 1, page_size: 20 };
  const errItems = Array.isArray(errData.items) ? errData.items : [];
  const errRowsHtml = errItems
    .map(
      (e) => `
      <tr>
        <td>${Number(e.row_number ?? 0)}</td>
        <td>${_statusBadge(e.error_stage)}</td>
        <td class="mono">${escapeHtml(e.error_code)}</td>
        <td class="mono">${escapeHtml(e.business_key || "-")}</td>
        <td>${escapeHtml(e.error_message)}</td>
      </tr>`
    )
    .join("");

  const ambiguityList = Array.isArray(activeFile.ambiguity_reasons) && activeFile.ambiguity_reasons.length > 0
    ? `<div class="state-box" style="text-align:left;padding:10px 14px;margin-bottom:12px;">
        <strong>Admin Confirmation Required:</strong>
        <ul style="margin:6px 0 0 18px;">
          ${activeFile.ambiguity_reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join("")}
        </ul>
      </div>`
    : "";

  const dupBanner = activeFile.duplicate_file_detected
    ? `<div class="state-box" style="text-align:left;padding:8px 12px;margin-bottom:12px;">
        <strong>Duplicate File Hash Detected:</strong> Matches ${Number(activeFile.previously_validated_count || 0)} prior validation run(s)${activeFile.previously_committed_file_id ? ` and committed file ${escapeHtml(activeFile.previously_committed_file_id)}` : ""}.
      </div>`
    : "";

  const finalConfirmedBanner = !run.requires_confirmation
    ? `<div id="ecom-final-preview-banner" class="state-box" style="text-align:left;padding:12px 16px;margin-top:12px;border-color:var(--success-border);background:var(--success-bg);">
        <strong>Validation Preview Confirmed (Ready for Phase 4 Commit):</strong>
        <span>0 canonical database rows modified. Projected ${Number(ps.expected_inserts ?? 0).toLocaleString()} inserts, ${Number(ps.expected_updates ?? 0).toLocaleString()} updates, ${Number(ps.unchanged_duplicates ?? 0).toLocaleString()} unchanged duplicates, and ${Number(ps.estimated_quarantine_rows ?? 0).toLocaleString()} quarantined rows.</span>
      </div>`
    : "";

  return `
    <section id="ecom-preview-workspace" class="card">
      <div class="card-header" style="flex-wrap:wrap;gap:10px;">
        <div>
          <h3 class="card-title">Validation Summary &amp; Column Mapping (${escapeHtml(run.sync_run_id)})</h3>
          <p class="card-subtitle">Bundle SHA-256: <span class="mono">${escapeHtml((run.bundle_sha256 || "").slice(0, 16))}...</span> · ${files.length} staged CSV file(s)</p>
        </div>
        <div>${_statusBadge(run.status)}</div>
      </div>
      <div class="card-body">
        <div class="kpi-grid" style="margin-bottom:14px;">
          <div class="kv-item"><div class="kv-label">Original Rows</div><div class="kv-value">${Number(ps.original_rows ?? 0).toLocaleString()}</div></div>
          <div class="kv-item"><div class="kv-label">Expected Inserts</div><div class="kv-value">${Number(ps.expected_inserts ?? 0).toLocaleString()}</div></div>
          <div class="kv-item"><div class="kv-label">Expected Updates</div><div class="kv-value">${Number(ps.expected_updates ?? 0).toLocaleString()}</div></div>
          <div class="kv-item"><div class="kv-label">Unchanged Duplicates</div><div class="kv-value">${Number(ps.unchanged_duplicates ?? 0).toLocaleString()}</div></div>
          <div class="kv-item"><div class="kv-label">Missing Required Rows</div><div class="kv-value">${Number(ps.missing_required_fields_count ?? 0).toLocaleString()}</div></div>
          <div class="kv-item"><div class="kv-label">Type Validation Errors</div><div class="kv-value">${Number(ps.type_validation_errors ?? 0).toLocaleString()}</div></div>
          <div class="kv-item"><div class="kv-label">FK Validation Warnings</div><div class="kv-value">${Number(ps.fk_validation_warnings ?? 0).toLocaleString()}</div></div>
          <div class="kv-item"><div class="kv-label">Unknown Columns / Est. Quarantine</div><div class="kv-value">${Number(ps.unknown_columns_count ?? 0)} cols · ${Number(ps.estimated_quarantine_rows ?? 0).toLocaleString()} rows</div></div>
        </div>

        <div class="ecom-tab-strip" style="margin-bottom:14px;">${fileTabs}</div>
        ${ambiguityList}
        ${dupBanner}

        <div class="split-grid">
          <article class="card">
            <div class="card-header">
              <div>
                <h4 class="card-title">Entity Detection &amp; Column Mapping: ${escapeHtml(activeFile.source_filename)}</h4>
                <p class="card-subtitle">Detected <strong>${escapeHtml(activeFile.entity_type)}</strong> (${(Number(activeFile.detection_confidence || 0) * 100).toFixed(1)}% confidence) · Unknown columns preserved: ${Number((activeFile.unknown_columns || []).length)}</p>
              </div>
            </div>
            <div class="card-body">
              <div class="bi-two-col" style="margin-bottom:10px;">
                <div class="form-field">
                  <label class="field-label" for="ecom-map-entity-select">Canonical Entity</label>
                  <select id="ecom-map-entity-select" class="select" data-file-id="${escapeHtml(activeFile.file_history_id)}">
                    ${uniqueEntityOpts
                      .map((et) => {
                        const cand = (activeFile.candidates || []).find((c) => c.entity_type === et);
                        const pct = cand ? ` (${Math.round(cand.confidence * 100)}%)` : "";
                        return `<option value="${escapeHtml(et)}"${activeFile.entity_type === et ? " selected" : ""}>${escapeHtml(et + pct)}</option>`;
                      })
                      .join("")}
                  </select>
                </div>
                <div class="form-field">
                  <label class="field-label" for="ecom-save-profile-name">Save Reusable Mapping Profile (optional)</label>
                  <input id="ecom-save-profile-name" class="input" type="text" placeholder="e.g. amazon_orders_v1" />
                </div>
              </div>
              <div class="form-field" style="flex-direction:row;align-items:center;gap:8px;margin-bottom:10px;">
                <input id="ecom-file-hydrate" type="checkbox"${activeFile.hydrate_parent_entities ? " checked" : ""} />
                <label class="field-label" for="ecom-file-hydrate">Hydrate parent entities (categories/customers/products) for this file</label>
              </div>
              <div class="table-wrap" style="max-height:300px;overflow-y:auto;">
                <table class="data-table">
                  <thead><tr><th>Source Header</th><th>Sample Type</th><th>Missing</th><th>Canonical Field</th></tr></thead>
                  <tbody>${mappingRows}</tbody>
                </table>
              </div>
              <div style="margin-top:12px;display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
                <button id="ecom-confirm-mapping-btn" class="btn btn-primary" type="button" data-sync-run-id="${escapeHtml(run.sync_run_id)}" data-file-id="${escapeHtml(activeFile.file_history_id)}">
                  Confirm Mapping &amp; Re-Run Validation Preview
                </button>
                <span class="health-sub">File rows: ${Number(fp.original_rows ?? 0)} · Inserts: ${Number(fp.expected_inserts ?? 0)} · Updates: ${Number(fp.expected_updates ?? 0)} · Quarantined: ${Number(fp.estimated_quarantine_rows ?? 0)}</span>
              </div>
            </div>
          </article>

          <article class="card">
            <div class="card-header">
              <div>
                <h4 class="card-title">CSV Sample Preview &amp; Unknown Fields</h4>
                <p class="card-subtitle">First ${sampleRows.length} rows from staged artifact · Preserved unknown columns: ${escapeHtml((activeFile.unknown_columns || []).join(", ") || "None")}</p>
              </div>
            </div>
            <div class="card-body table-wrap">
              <table class="data-table">
                <thead><tr>${sampleHead}</tr></thead>
                <tbody>${sampleBody || '<tr><td>No sample rows available (inspect staged summary).</td></tr>'}</tbody>
              </table>
            </div>
          </article>
        </div>

        <article id="ecom-errors-card" class="card" style="margin-top:14px;">
          <div class="card-header" style="flex-wrap:wrap;gap:8px;">
            <div>
              <h4 class="card-title">Row-Level Error Inspection (${Number(errData.total ?? 0).toLocaleString()} issues)</h4>
              <p class="card-subtitle">Inspect missing required fields, type validation failures, intra-file duplicates &amp; FK warnings</p>
            </div>
            <div class="bi-inline-form">
              <select id="ecom-error-stage-filter" class="select">
                <option value=""${st.ecomErrorStage === "" ? " selected" : ""}>All Error Stages</option>
                <option value="schema"${st.ecomErrorStage === "schema" ? " selected" : ""}>schema</option>
                <option value="type_cast"${st.ecomErrorStage === "type_cast" ? " selected" : ""}>type_cast</option>
                <option value="cleaning"${st.ecomErrorStage === "cleaning" ? " selected" : ""}>cleaning</option>
                <option value="fk_referential"${st.ecomErrorStage === "fk_referential" ? " selected" : ""}>fk_referential</option>
                <option value="duplicate"${st.ecomErrorStage === "duplicate" ? " selected" : ""}>duplicate</option>
                <option value="business_rule"${st.ecomErrorStage === "business_rule" ? " selected" : ""}>business_rule</option>
              </select>
              <button class="btn btn-secondary btn-sm" type="button" data-bi-action="ecom-errors-prev"${st.ecomErrorsPage <= 1 ? " disabled" : ""}>Prev</button>
              <span class="health-sub">Page ${st.ecomErrorsPage}</span>
              <button class="btn btn-secondary btn-sm" type="button" data-bi-action="ecom-errors-next"${errItems.length < 20 ? " disabled" : ""}>Next</button>
            </div>
          </div>
          <div class="card-body table-wrap">
            <table class="data-table">
              <thead><tr><th>Row #</th><th>Stage</th><th>Code</th><th>Business Key</th><th>Error Details</th></tr></thead>
              <tbody>${errRowsHtml || '<tr><td colspan="5">No row-level validation errors for the selected filter.</td></tr>'}</tbody>
            </table>
          </div>
        </article>
        ${finalConfirmedBanner}
      </div>
    </section>
  `;
}

function _renderIngestionSummaryCard(res) {
  const b = res.batch || {};
  const dsId = res.dataset?.dataset_id || b.dataset_id || "";
  const skipped = Boolean(res.duplicate_skipped);
  const msg = skipped
    ? `Duplicate batch prevented (existing batch ${b.batch_id || "-"}). Raw data untouched.`
    : `Batch ${b.batch_id || "-"} completed: ${Number(b.clean_rows ?? b.clean_count ?? 0)} clean rows, ${Number(b.quarantined_rows ?? b.quarantined_count ?? 0)} quarantined, quality ${b.quality_score ?? "-"}%.`;
  return `
    <section class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">${skipped ? "Duplicate Batch Guard Triggered" : "Latest Ingestion Summary"}</h3>
          <p class="card-subtitle">${escapeHtml(msg)}</p>
        </div>
        <div style="display:flex;gap:8px;align-items:center;">
          ${dsId ? `<button class="btn btn-secondary btn-sm" type="button" data-bi-action="open-explorer-ds" data-ds-id="${escapeHtml(dsId)}">Inspect in Explorer</button>` : ""}
          ${_statusBadge(b.status || (skipped ? "completed" : "unknown"))}
        </div>
      </div>
    </section>
  `;
}

export async function renderCleaningView(state) {
  const st = state.biCleaning;
  const [batchesRes, rulesRes] = await Promise.all([
    apiGet("/dataops/ingestion/batches", { page: 1, page_size: 30 }, { requiresAuth: true }),
    apiGet("/dataops/cleaning/rules", { dataset_id: st.datasetId || undefined }, { requiresAuth: true }),
  ]);

  if (!batchesRes.ok) {
    return { html: renderErrorBoundary(batchesRes.message || "Unable to load batches.", batchesRes.kind) };
  }
  const batches = batchesRes.data?.items || [];
  const rules = rulesRes.ok ? rulesRes.data?.rules || [] : [];
  if (!st.batchId && batches.length > 0) {
    st.batchId = batches[0].batch_id;
    st.datasetId = batches[0].dataset_id;
  }

  let logs = [];
  let quarantine = [];
  let logsSummary = null;
  if (st.batchId) {
    const [logsRes, qRes] = await Promise.all([
      apiGet(`/dataops/cleaning/batches/${encodeURIComponent(st.batchId)}/logs`, null, { requiresAuth: true }),
      apiGet(`/dataops/cleaning/batches/${encodeURIComponent(st.batchId)}/quarantine`, { page: 1, page_size: 20 }, { requiresAuth: true }),
    ]);
    if (logsRes.ok) {
      logs = logsRes.data?.logs || [];
      logsSummary = logsRes.data || null;
    }
    if (qRes.ok) quarantine = qRes.data?.items || [];
  }

  const batchOpts = batches
    .map(
      (b) =>
        `<option value="${escapeHtml(b.batch_id)}"${b.batch_id === st.batchId ? " selected" : ""}>${escapeHtml(b.batch_id)} (${escapeHtml(b.dataset_id)} · ${Number(b.total_rows ?? b.row_count ?? 0)} rows)</option>`
    )
    .join("");

  const ruleRows = rules
    .map(
      (r) => `
      <tr>
        <td><strong>${escapeHtml(r.name)}</strong></td>
        <td class="mono">${escapeHtml(r.rule_type)}</td>
        <td>${escapeHtml(r.target_column || "*")}</td>
        <td>${escapeHtml(r.mode)}</td>
        <td>${r.approved ? '<span class="badge badge-success">Approved</span>' : '<span class="badge badge-warn">Pending</span>'}</td>
        <td>
          <button class="btn btn-secondary btn-sm" type="button" data-bi-action="toggle-rule-approval" data-rule-id="${escapeHtml(r.rule_id)}" data-approved="${r.approved ? "false" : "true"}">
            ${r.approved ? "Revoke" : "Approve"}
          </button>
        </td>
      </tr>
    `
    )
    .join("");

  const logRows = logs
    .map(
      (l) => `
      <tr>
        <td>${escapeHtml(l.rule_name)}</td>
        <td class="mono">${escapeHtml(l.rule_type)}</td>
        <td>${_statusBadge(l.action_status)}</td>
        <td>${Number(l.before_count || 0)} &rarr; ${Number(l.after_count || 0)}</td>
        <td>${Number(l.records_changed ?? l.changed_count ?? 0)} changed · ${Number(l.records_quarantined ?? l.quarantined_count ?? 0)} quarantined</td>
      </tr>
    `
    )
    .join("");

  const qRows = quarantine
    .map(
      (q) => `
      <tr>
        <td>#${Number(q.row_index)}</td>
        <td>${escapeHtml(Array.isArray(q.quarantine_reasons) ? q.quarantine_reasons.join("; ") : (q.quarantine_reason || "-"))}</td>
        <td class="mono" style="font-size:11.5px;">${escapeHtml(JSON.stringify(q.raw_data ?? q.raw_record ?? {}).slice(0, 140))}</td>
      </tr>
    `
    )
    .join("");

  const qbSaved = logsSummary?.quality_breakdown || {};
  const batchQualityCard = logsSummary
    ? `
      <section class="kpi-grid">
        <div class="kpi-card"><div class="kpi-label">Batch Quality Score</div><div class="kpi-value">${logsSummary.quality_score != null ? Number(logsSummary.quality_score).toFixed(1) + "%" : "-"}</div><div class="kpi-sub">Completeness ${Number(qbSaved.completeness_score ?? 0).toFixed(0)}% · Validity ${Number(qbSaved.validity_score ?? 0).toFixed(0)}%</div></div>
        <div class="kpi-card"><div class="kpi-label">Before / After Rows</div><div class="kpi-value">${Number(logsSummary.before_count || 0)} &rarr; ${Number(logsSummary.after_count || 0)}</div><div class="kpi-sub">Retained ${Number(logsSummary.records_retained || 0)} approved rows</div></div>
        <div class="kpi-card"><div class="kpi-label">Cells Changed</div><div class="kpi-value">${Number(logsSummary.records_changed || 0)}</div><div class="kpi-sub">Uniqueness ${Number(qbSaved.uniqueness_score ?? 0).toFixed(0)}% · Consistency ${Number(qbSaved.consistency_score ?? 0).toFixed(0)}%</div></div>
        <div class="kpi-card"><div class="kpi-label">Quarantined Rows</div><div class="kpi-value">${Number(logsSummary.records_quarantined || 0)}</div><div class="kpi-sub">Missing cells ${Number(qbSaved.missing_cell_count || 0)}</div></div>
      </section>
    `
    : "";

  const previewHtml = st.preview
    ? (() => {
        const pb = st.preview.quality_breakdown || {};
        const unapproved = Array.isArray(st.preview.unapproved_rules) ? st.preview.unapproved_rules : [];
        const samples = Array.isArray(st.preview.sample_changes) ? st.preview.sample_changes.slice(0, 10) : [];
        const steps = Array.isArray(st.preview.rule_steps) ? st.preview.rule_steps : [];
        const sampleRowsHtml = samples
          .map(
            (s) => `
              <tr>
                <td>#${Number(s.row_index ?? 0)}</td>
                <td class="mono">${escapeHtml(s.column || "-")}</td>
                <td class="mono">${escapeHtml(String(s.before ?? ""))}</td>
                <td class="mono">${escapeHtml(String(s.after ?? ""))}</td>
                <td>${escapeHtml(s.rule || "-")}</td>
              </tr>`
          )
          .join("");
        const stepChips = steps
          .map(
            (r) =>
              `<span class="badge ${r.action_status === "awaiting_approval" ? "badge-warn" : "badge-neutral"}" style="margin:2px 4px 2px 0;">${escapeHtml(r.rule_name)}: ${escapeHtml(r.action_status)} (${Number(r.records_changed || 0)} chg / ${Number(r.records_quarantined || 0)} q)</span>`
          )
          .join("");
        return `
      <section class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Cleaning Preview (Dry Run — Raw Data Preserved)</h3>
            <p class="card-subtitle">Quality ${Number(st.preview.quality_score || 0).toFixed(1)}% (C ${Number(pb.completeness_score ?? 0).toFixed(0)}% · V ${Number(pb.validity_score ?? 0).toFixed(0)}% · U ${Number(pb.uniqueness_score ?? 0).toFixed(0)}% · S ${Number(pb.consistency_score ?? 0).toFixed(0)}%) · Raw ${Number(st.preview.before_count || 0)} &rarr; Clean ${Number(st.preview.after_count ?? st.preview.clean_count ?? 0)} · Changed ${Number(st.preview.records_changed ?? st.preview.changed_count ?? 0)} · Quarantined ${Number(st.preview.records_quarantined ?? st.preview.quarantined_count ?? 0)}</p>
          </div>
          <button id="bi-apply-cleaning-btn" class="btn btn-primary btn-sm" type="button" data-batch-id="${escapeHtml(st.batchId)}">Apply Approved Rules</button>
        </div>
        <div class="card-body" style="display:flex;flex-direction:column;gap:10px;">
          ${unapproved.length > 0 ? `<div class="state-box" style="padding:8px 12px;text-align:left;"><strong>Pending Approval (${unapproved.length}):</strong> ${unapproved.map((u) => escapeHtml(u.name)).join(", ")}</div>` : ""}
          ${stepChips ? `<div style="display:flex;flex-wrap:wrap;gap:4px;">${stepChips}</div>` : ""}
          ${
            sampleRowsHtml
              ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Row</th><th>Column</th><th>Before</th><th>After</th><th>Rule</th></tr></thead><tbody>${sampleRowsHtml}</tbody></table></div>`
              : `<div style="font-size:12.5px;color:var(--text-secondary);">No cell mutations in dry-run preview.</div>`
          }
        </div>
      </section>
    `;
      })()
    : "";

  return {
    html: `
      ${_renderBanner(st.notice)}
      <section class="card">
        <div class="card-header" style="flex-wrap:wrap;gap:10px;">
          <div>
            <h2 class="card-title">Batch Cleaning &amp; Quarantine Inspector</h2>
            <p class="card-subtitle">Preview rule impacts before mutating approved datasets; raw data always stays immutable</p>
          </div>
          <div class="bi-inline-form">
            <select id="bi-clean-batch-select" class="input">${batchOpts || '<option value="">No batches</option>'}</select>
            ${
              st.batchId
                ? `<button id="bi-preview-cleaning-btn" class="btn btn-secondary btn-sm" type="button">Dry-Run Preview</button>
                   <button id="bi-apply-cleaning-top-btn" class="btn btn-primary btn-sm" type="button">Apply Rules</button>`
                : ""
            }
          </div>
        </div>
      </section>

      ${previewHtml}
      ${batchQualityCard}

      <section class="split-grid">
        <article class="card">
          <div class="card-header"><h3 class="card-title">Create Cleaning Rule</h3></div>
          <div class="card-body">
            <form id="bi-rule-form" class="bi-form-grid">
              <div class="form-field">
                <label class="field-label" for="bi-rule-name">Rule Name</label>
                <input id="bi-rule-name" class="input input-full" type="text" placeholder="e.g. Drop missing email rows" required />
              </div>
              <div class="form-field">
                <label class="field-label" for="bi-rule-type">Rule Type</label>
                <select id="bi-rule-type" class="input input-full">
                  <option value="whitespace_text">whitespace_text (deterministic auto)</option>
                  <option value="numeric_normalize">numeric_normalize (currency/commas)</option>
                  <option value="date_normalize">date_normalize (ISO-8601)</option>
                  <option value="duplicate">duplicate (exact row quarantine)</option>
                  <option value="missing_value">missing_value (quarantine/fill — approval)</option>
                  <option value="type_cast">type_cast (int/float validation — approval)</option>
                  <option value="invalid_category">invalid_category (allowed values — approval)</option>
                  <option value="outlier">outlier (z-score/IQR flag or quarantine)</option>
                  <option value="format_check">format_check (regex validation)</option>
                  <option value="schema_mismatch">schema_mismatch (required column)</option>
                  <option value="referential_integrity">referential_integrity (known ID check)</option>
                </select>
              </div>
              <div class="form-field">
                <label class="field-label" for="bi-rule-col">Target Column (optional)</label>
                <input id="bi-rule-col" class="input input-full" type="text" placeholder="e.g. revenue" />
              </div>
              <div class="form-field">
                <label class="field-label" for="bi-rule-mode">Execution Mode</label>
                <select id="bi-rule-mode" class="input input-full">
                  <option value="approval_required">approval_required</option>
                  <option value="deterministic">deterministic</option>
                </select>
              </div>
              <div class="form-field">
                <label class="field-label" for="bi-rule-cfg">Rule Config JSON</label>
                <input id="bi-rule-cfg" class="input input-full mono" type="text" value="{}" />
              </div>
              <div><button class="btn btn-primary btn-sm" type="submit">Save Cleaning Rule</button></div>
            </form>
          </div>
        </article>

        <article class="card">
          <div class="card-header"><h3 class="card-title">Configured Rules (${rules.length})</h3></div>
          <div class="card-body table-wrap">
            <table class="data-table">
              <thead><tr><th>Rule</th><th>Type</th><th>Column</th><th>Mode</th><th>Approval</th><th>Action</th></tr></thead>
              <tbody>${ruleRows || '<tr><td colspan="6">Default safe rules apply automatically.</td></tr>'}</tbody>
            </table>
          </div>
        </article>
      </section>

      <section class="split-grid">
        <article class="card">
          <div class="card-header"><h3 class="card-title">Transformation Audit Logs</h3></div>
          <div class="card-body table-wrap">
            <table class="data-table">
              <thead><tr><th>Rule</th><th>Type</th><th>Status</th><th>Counts</th><th>Details</th></tr></thead>
              <tbody>${logRows || '<tr><td colspan="5">Select a processed batch to inspect cleaning logs.</td></tr>'}</tbody>
            </table>
          </div>
        </article>

        <article class="card">
          <div class="card-header"><h3 class="card-title">Quarantined Records (${quarantine.length})</h3></div>
          <div class="card-body table-wrap">
            <table class="data-table">
              <thead><tr><th>Row #</th><th>Reason</th><th>Raw Record Snapshot</th></tr></thead>
              <tbody>${qRows || '<tr><td colspan="3">Zero quarantined records for this batch.</td></tr>'}</tbody>
            </table>
          </div>
        </article>
      </section>
    `,
  };
}

export async function renderDailyInsightsView(state) {
  const st = state.biInsights || {};
  const ecomGran = st.ecomGranularity || "daily";
  const ecomCur = st.ecomCurrency || "";
  const batchesRes = await apiGet("/dataops/ingestion/batches", { page: 1, page_size: 20 }, { requiresAuth: true });
  const batches = batchesRes.ok ? batchesRes.data?.items || [] : [];
  if (!st.batchId && batches.length > 0) st.batchId = batches[0].batch_id;

  const [insightsRes, reportRes, ecomSumRes, ecomCovRes, ecomRepListRes, ecomRepDetailRes] = await Promise.all([
    apiGet(
      "/dataops/insights",
      {
        batch_id: st.batchId || undefined,
        severity: st.severity || undefined,
        page: 1,
        page_size: 40,
      },
      { requiresAuth: true }
    ),
    st.batchId
      ? apiGet(`/dataops/insights/batches/${encodeURIComponent(st.batchId)}`, null, { requiresAuth: true })
      : Promise.resolve({ ok: false }),
    apiGet(
      `/dataops/ecom/summaries/${encodeURIComponent(ecomGran)}`,
      { currency: ecomCur || undefined, limit: 24 },
      { requiresAuth: true }
    ),
    apiGet(
      "/dataops/ecom/returns/coverages",
      { currency: ecomCur || undefined, limit: 12 },
      { requiresAuth: true }
    ),
    apiGet(
      "/dataops/ecom/reports",
      { report_type: ecomGran, currency: ecomCur || undefined, limit: 15 },
      { requiresAuth: true }
    ),
    st.ecomReportId
      ? apiGet(`/dataops/ecom/reports/${encodeURIComponent(st.ecomReportId)}`, null, { requiresAuth: true })
      : Promise.resolve({ ok: false }),
  ]);

  if (!insightsRes.ok) {
    return { html: renderErrorBoundary(insightsRes.message || "Unable to load daily insights.", insightsRes.kind) };
  }

  const insights = insightsRes.data?.items || [];
  const kpiSnap = reportRes.ok ? reportRes.data?.kpis || reportRes.data?.kpi_snapshot || {} : {};
  const numKpis = kpiSnap.numeric_kpis || {};
  const numSummary = Object.entries(numKpis)
    .slice(0, 3)
    .map(([col, stats]) => `${col}: total ${Number(stats?.sum ?? 0).toLocaleString()} (avg ${Number(stats?.avg ?? 0).toLocaleString()})`)
    .join(" · ");
  const issueMap = kpiSnap.quarantine_issue_counts || {};
  const topIssueText = Object.entries(issueMap)
    .sort((a, b) => Number(b[1]) - Number(a[1]))
    .slice(0, 2)
    .map(([reason, cnt]) => `${reason}: ${Number(cnt).toLocaleString()}`)
    .join(" · ");
  const totalRec = Number(kpiSnap.total_records_received ?? 0);
  const cleanRec = Number(kpiSnap.clean_records ?? 0);
  const validPct = kpiSnap.valid_row_percentage != null
    ? Number(kpiSnap.valid_row_percentage)
    : (totalRec > 0 ? (cleanRec / totalRec) * 100 : 100);
  const kpiCardsHtml =
    reportRes.ok && Object.keys(kpiSnap).length > 0
      ? `
        <section class="kpi-grid">
          <div class="kpi-card"><div class="kpi-label">Batch Received</div><div class="kpi-value">${totalRec.toLocaleString()}</div><div class="kpi-sub">Clean ${cleanRec.toLocaleString()} (${validPct.toFixed(1)}% valid)</div></div>
          <div class="kpi-card"><div class="kpi-label">Quarantined Rows</div><div class="kpi-value">${Number(kpiSnap.quarantined_records ?? 0).toLocaleString()}</div><div class="kpi-sub">${escapeHtml(topIssueText || `Duplicates ${Number(kpiSnap.duplicate_records ?? 0).toLocaleString()}`)}</div></div>
          <div class="kpi-card"><div class="kpi-label">Missing Cells %</div><div class="kpi-value">${Number(kpiSnap.missing_value_percentage ?? kpiSnap.missing_value_pct ?? 0).toFixed(1)}%</div><div class="kpi-sub">${kpiSnap.missing_cell_count != null ? `${Number(kpiSnap.missing_cell_count).toLocaleString()} null/blank cells · ` : ""}${escapeHtml(numSummary || "Cell completeness")}</div></div>
          <div class="kpi-card"><div class="kpi-label">Data Quality Score</div><div class="kpi-value">${kpiSnap.data_quality_score != null ? Number(kpiSnap.data_quality_score).toFixed(1) + "%" : "-"}</div><div class="kpi-sub">${insights.length} generated insight(s)</div></div>
        </section>
      `
      : "";

  const batchOpts = batches
    .map(
      (b) =>
        `<option value="${escapeHtml(b.batch_id)}"${b.batch_id === st.batchId ? " selected" : ""}>${escapeHtml(b.batch_id)} (${escapeHtml(b.dataset_id)})</option>`
    )
    .join("");

  const cards = insights
    .map(
      (ins) => `
      <article class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">${escapeHtml(ins.title)}</h3>
            <p class="card-subtitle">${escapeHtml(ins.comparison_period || "Current Batch")} · ${escapeHtml((ins.relevant_columns || []).join(", ") || "dataset-wide")}</p>
          </div>
          ${_statusBadge(ins.severity)}
        </div>
        <div class="card-body" style="display:flex;flex-direction:column;gap:8px;">
          <p style="margin:0;">${escapeHtml(ins.explanation)}</p>
          ${ins.supporting_metric ? `<div class="kv-item"><div class="kv-label">Supporting Metric</div><div class="kv-value">${escapeHtml(ins.supporting_metric)}</div></div>` : ""}
          ${ins.suggested_action ? `<div style="font-size:12.5px;color:var(--text-secondary);"><strong>Suggested Action:</strong> ${escapeHtml(ins.suggested_action)}</div>` : ""}
        </div>
      </article>
    `
    )
    .join("");

  const ecomSumData = ecomSumRes.ok && ecomSumRes.data ? ecomSumRes.data : {};
  const ecomItems = Array.isArray(ecomSumData.items) ? ecomSumData.items : [];
  const ecomCurrencies = Array.isArray(ecomSumData.currencies) ? ecomSumData.currencies : [];
  const ecomCoverages = ecomCovRes.ok && Array.isArray(ecomCovRes.data?.items) ? ecomCovRes.data.items : [];
  const ecomReports = ecomRepListRes.ok && Array.isArray(ecomRepListRes.data?.items) ? ecomRepListRes.data.items : [];
  const activeEcomReport =
    ecomRepDetailRes.ok && ecomRepDetailRes.data
      ? ecomRepDetailRes.data
      : null;

  const _fmtNullableMoney = (val, cur) =>
    val == null ? `<span class="badge">NULL</span>` : `${Number(val).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })} ${escapeHtml(cur || "")}`;
  const _fmtDelta = (val) =>
    val == null ? "-" : `${Number(val) >= 0 ? "+" : ""}${Number(val).toFixed(2)}%`;

  const ecomCurOpts = ecomCurrencies
    .map((c) => `<option value="${escapeHtml(c)}"${c === ecomCur ? " selected" : ""}>${escapeHtml(c)}</option>`)
    .join("");

  const ecomRowsHtml = ecomItems
    .map((row) => {
      const qualTxt = row.qualifying_orders == null ? "Pending Backfill" : `${Number(row.qualifying_orders)} / ${Number(row.cancelled_orders ?? 0)}`;
      const deltaPct = ecomGran === "weekly" ? row.wow_revenue_delta_pct : (ecomGran === "monthly" ? row.mom_revenue_delta_pct : null);
      return `
      <tr>
        <td class="mono">${escapeHtml(row.period_key || row.summary_date || "-")}</td>
        <td><strong>${escapeHtml(row.currency || "")}</strong></td>
        <td>${escapeHtml(qualTxt)}</td>
        <td>${_fmtNullableMoney(row.net_revenue, row.currency)}</td>
        <td>${_fmtNullableMoney(row.refund_amount, row.currency)}</td>
        <td>${_fmtNullableMoney(row.net_revenue_after_refunds, row.currency)}</td>
        <td>${_fmtNullableMoney(row.net_profit, row.currency)}</td>
        <td><span class="badge">${escapeHtml(row.returns_coverage_status || "no_returns_feed")}</span></td>
        <td>${ecomGran === "daily" ? "-" : escapeHtml(_fmtDelta(deltaPct))}</td>
        <td>v${Number(row.recalculation_version ?? 1)}${row.is_stale ? ' <span class="badge">stale</span>' : ""}</td>
      </tr>`;
    })
    .join("");

  const ecomCovHtml = ecomCoverages
    .map(
      (c) => `
      <tr>
        <td>${escapeHtml(c.currency)}</td>
        <td class="mono">${escapeHtml(c.coverage_start_date)} to ${escapeHtml(c.coverage_end_date)}</td>
        <td><span class="badge">${escapeHtml(c.attestation_type)}</span></td>
        <td>${c.is_authoritative ? "Authoritative" : "Observed Bounds Only (Not Zero-Proof)"}</td>
        <td>${escapeHtml(c.declared_by_actor || "-")}</td>
      </tr>`
    )
    .join("");

  const ecomRepRowsHtml = ecomReports
    .map(
      (r) => `
      <tr>
        <td class="mono">${escapeHtml(r.period_key)}</td>
        <td>${escapeHtml(r.currency)}</td>
        <td>v${Number(r.version_number)}${r.is_latest ? ' <span class="badge">latest</span>' : ""}</td>
        <td>${_statusBadge(r.status)}</td>
        <td>${escapeHtml(r.generation_trigger)}</td>
        <td style="display:flex;gap:6px;flex-wrap:wrap;">
          <button class="btn btn-secondary btn-sm" type="button" data-bi-action="inspect-ecom-report" data-report-id="${escapeHtml(r.report_id)}">Inspect</button>
          ${
            r.status === "completed"
              ? `<button class="btn btn-primary btn-sm" type="button" data-bi-action="export-ecom-report" data-report-id="${escapeHtml(r.report_id)}" data-fmt="xlsx">XLSX</button>
                 <button class="btn btn-secondary btn-sm" type="button" data-bi-action="export-ecom-report" data-report-id="${escapeHtml(r.report_id)}" data-fmt="json">JSON</button>
                 <button class="btn btn-secondary btn-sm" type="button" data-bi-action="export-ecom-report" data-report-id="${escapeHtml(r.report_id)}" data-fmt="csv">CSV</button>
                 <button class="btn btn-secondary btn-sm" type="button" data-bi-action="export-ecom-report" data-report-id="${escapeHtml(r.report_id)}" data-fmt="markdown">MD</button>
                 <button class="btn btn-secondary btn-sm" type="button" data-bi-action="export-ecom-report" data-report-id="${escapeHtml(r.report_id)}" data-fmt="pdf" title="Download complete 9-section vector PDF report">PDF</button>`
              : r.status === "failed"
                ? `<button class="btn btn-primary btn-sm" type="button" data-bi-action="retry-ecom-report" data-report-id="${escapeHtml(r.report_id)}">Retry</button>`
                : ""
          }
        </td>
      </tr>`
    )
    .join("");

  const ecomPeriodKeys = Array.from(
    new Set(ecomItems.map((row) => String(row.period_key || row.summary_date || "")).filter(Boolean))
  );
  const cmpPeriodOptsA = ecomPeriodKeys
    .map((pk, idx) => `<option value="${escapeHtml(pk)}"${(st.ecomCompareA ? st.ecomCompareA === pk : idx === 0) ? " selected" : ""}>${escapeHtml(pk)}</option>`)
    .join("");
  const cmpPeriodOptsB = ecomPeriodKeys
    .map((pk, idx) => `<option value="${escapeHtml(pk)}"${(st.ecomCompareB ? st.ecomCompareB === pk : idx === 1) ? " selected" : ""}>${escapeHtml(pk)}</option>`)
    .join("");
  const cmpData = st.ecomComparison && typeof st.ecomComparison === "object" ? st.ecomComparison : null;
  const cmpRowsHtml = cmpData?.deltas
    ? Object.entries(cmpData.deltas)
        .map(([metricKey, d]) => {
          const pctTxt =
            d?.pct_delta != null
              ? `${Number(d.pct_delta) >= 0 ? "+" : ""}${Number(d.pct_delta).toFixed(2)}%`
              : "N/A";
          return `
          <tr>
            <td><strong>${escapeHtml(metricKey.replaceAll("_", " "))}</strong></td>
            <td class="mono">${d?.current != null ? escapeHtml(String(d.current)) : '<span class="badge">N/A</span>'}</td>
            <td class="mono">${d?.previous != null ? escapeHtml(String(d.previous)) : '<span class="badge">N/A</span>'}</td>
            <td class="mono">${d?.absolute_delta != null ? escapeHtml(String(d.absolute_delta)) : '<span class="badge">N/A</span>'}</td>
            <td class="mono">${escapeHtml(pctTxt)} <span class="health-sub">(${escapeHtml(d?.status || "-")})</span></td>
          </tr>`;
        })
        .join("")
    : "";

  const activeEcomDetailHtml = activeEcomReport
    ? `
      <div class="card" style="margin-top:12px;">
        <div class="card-header">
          <div>
            <h4 class="card-title">Report Detail: ${escapeHtml(activeEcomReport.report_type)} ${escapeHtml(activeEcomReport.period_key)} (${escapeHtml(activeEcomReport.currency)} v${Number(activeEcomReport.version_number)})</h4>
            <p class="card-subtitle">Status: ${escapeHtml(activeEcomReport.status)} · Anomalies: ${Number((activeEcomReport.kpi_snapshot?.anomalies || []).length)} · Low-Stock ATP: ${Number((activeEcomReport.kpi_snapshot?.inventory_atp?.low_stock_items || []).length)} · Oversell Risks: ${Number((activeEcomReport.kpi_snapshot?.inventory_atp?.oversell_risks || []).length)}</p>
          </div>
          ${_statusBadge(activeEcomReport.status)}
        </div>
        <div class="card-body" style="display:flex;flex-direction:column;gap:8px;">
          ${(activeEcomReport.insights_snapshot || [])
            .map(
              (ins) => `<div style="border-left:3px solid var(--accent-color,#2563eb);padding-left:10px;">
                <strong>[${escapeHtml(String(ins.severity || "info").toUpperCase())}] ${escapeHtml(ins.title)}</strong>
                <div style="font-size:12.5px;color:var(--text-secondary);">${escapeHtml(ins.explanation)}</div>
              </div>`
            )
            .join("")}
        </div>
      </div>`
    : "";

  const ecomSectionHtml = `
    <section id="ecom-periodic-panel" class="card" style="margin-top:16px;">
      <div class="card-header" style="flex-wrap:wrap;gap:10px;">
        <div>
          <h3 class="card-title">E-Commerce Periodic Summaries &amp; Intelligence Reports (IST)</h3>
          <p class="card-subtitle">Currency-isolated rollups, explicit NULL preservation on missing cost/returns, and versioned report exports</p>
        </div>
        <div class="bi-inline-form">
          <select id="ecom-rep-granularity" class="input">
            <option value="daily"${ecomGran === "daily" ? " selected" : ""}>Daily (IST)</option>
            <option value="weekly"${ecomGran === "weekly" ? " selected" : ""}>Weekly (Mon-Sun IST)</option>
            <option value="monthly"${ecomGran === "monthly" ? " selected" : ""}>Monthly (YYYY-MM IST)</option>
          </select>
          <select id="ecom-rep-cur" class="input">
            <option value="">All Currencies (Separated)</option>
            ${ecomCurOpts}
          </select>
          <input id="ecom-rep-date" class="input" type="date" aria-label="Report period date" />
          <button id="ecom-recalc-btn" class="btn btn-secondary btn-sm" type="button">Recalculate Stale</button>
          <button id="ecom-rep-gen-btn" class="btn btn-primary btn-sm" type="button">Generate E-Com Report</button>
        </div>
      </div>
      <div class="card-body">
        ${ecomSumData.backfill_required ? `<div class="banner error" style="margin-bottom:10px;">Historical summary backfill required for ${Number(ecomSumData.backfill_required_count ?? 0)} pre-014 row(s). Click "Recalculate Stale" before interpreting qualifying/cancelled order counts.</div>` : ""}
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>Period</th><th>Currency</th><th>Orders (Qual/Canc)</th><th>Net Revenue</th><th>Refunds</th><th>Post-Refund Net</th><th>Net Profit</th><th>Returns Coverage</th><th>Delta %</th><th>Ver</th></tr></thead>
            <tbody>${ecomRowsHtml || '<tr><td colspan="10">No periodic e-commerce summaries computed yet.</td></tr>'}</tbody>
          </table>
        </div>

        <div class="charts-grid" style="margin-top:14px;">
          <article class="card">
            <div class="card-header">
              <div>
                <h4 class="card-title">Returns-Feed Coverage Windows</h4>
                <p class="card-subtitle">Only explicit declared windows or empty-period attestations prove zero-refund dates</p>
              </div>
            </div>
            <div class="card-body">
              <div class="bi-inline-form" style="margin-bottom:10px;flex-wrap:wrap;gap:6px;">
                <input id="ecom-cov-start" class="input" type="date" aria-label="Coverage start date" />
                <input id="ecom-cov-end" class="input" type="date" aria-label="Coverage end date" />
                <input id="ecom-cov-cur" class="input" type="text" value="INR" maxlength="3" style="width:72px;" aria-label="Coverage currency" />
                <select id="ecom-cov-type" class="input" aria-label="Attestation type">
                  <option value="empty_period_attestation">empty_period_attestation</option>
                  <option value="declared_upload_window">declared_upload_window</option>
                </select>
                <button id="ecom-cov-submit-btn" class="btn btn-secondary btn-sm" type="button">Record Coverage</button>
              </div>
              <div class="table-wrap">
                <table class="data-table">
                  <thead><tr><th>Currency</th><th>Window (IST)</th><th>Attestation Type</th><th>Authority</th><th>Actor</th></tr></thead>
                  <tbody>${ecomCovHtml || '<tr><td colspan="5">No returns coverage records yet.</td></tr>'}</tbody>
                </table>
              </div>
            </div>
          </article>

          <article class="card">
            <div class="card-header">
              <div>
                <h4 class="card-title">Versioned Intelligence Reports (9-Sheet XLSX / PDF / CSV / MD / JSON)</h4>
                <p class="card-subtitle">Failed regenerations preserve previous latest completed versions · Complete XLSX &amp; PyMuPDF vector PDF exports enabled offline</p>
              </div>
            </div>
            <div class="card-body">
              <div class="table-wrap">
                <table class="data-table">
                  <thead><tr><th>Period</th><th>Currency</th><th>Version</th><th>Status</th><th>Trigger</th><th>Actions</th></tr></thead>
                  <tbody>${ecomRepRowsHtml || '<tr><td colspan="6">No versioned e-commerce intelligence reports generated yet.</td></tr>'}</tbody>
                </table>
              </div>
            </div>
          </article>
        </div>

        <article class="card" style="margin-top:14px;">
          <div class="card-header" style="flex-wrap:wrap;gap:8px;">
            <div>
              <h4 class="card-title">Period-over-Period Comparison (${escapeHtml(ecomGran.toUpperCase())} · ${escapeHtml(ecomCur || "INR")})</h4>
              <p class="card-subtitle">Single-currency side-by-side KPI comparison preserving NULLs and zero-base N/A semantics</p>
            </div>
            <div class="bi-inline-form">
              <select id="ecom-cmp-period-a" class="input" aria-label="Current period A">${cmpPeriodOptsA || '<option value="">No periods</option>'}</select>
              <span class="health-sub">vs</span>
              <select id="ecom-cmp-period-b" class="input" aria-label="Baseline period B">${cmpPeriodOptsB || '<option value="">Latest prior</option>'}</select>
              <button id="ecom-compare-btn" class="btn btn-secondary btn-sm" type="button">Compare Periods</button>
            </div>
          </div>
          <div class="card-body">
            ${
              cmpData
                ? `${cmpData.any_stale_or_unbackfilled ? '<div class="banner error" style="margin-bottom:8px;">Warning: one or more compared summaries are stale or unbackfilled.</div>' : ""}
                   <div class="table-wrap"><table class="data-table"><thead><tr><th>KPI Metric</th><th>Period A (${escapeHtml(cmpData.period_a?.period_key || "-")})</th><th>Period B (${escapeHtml(cmpData.period_b?.period_key || "None")})</th><th>Absolute Delta</th><th>% Delta</th></tr></thead><tbody>${cmpRowsHtml}</tbody></table></div>`
                : '<p class="health-sub" style="margin:0;">Select two summary periods and click "Compare Periods" to inspect WoW/MoM/DoD deltas.</p>'
            }
          </div>
        </article>
        ${activeEcomDetailHtml}
      </div>
    </section>
  `;

  return {
    html: `
      ${_renderBanner(st.notice)}
      <section class="card">
        <div class="card-header" style="flex-wrap:wrap;gap:10px;">
          <div>
            <h2 class="card-title">Daily Business &amp; Quality Insights</h2>
            <p class="card-subtitle">Deterministic anomaly, trend, delta, and segment analytics grounded in verified database records</p>
          </div>
          <div class="bi-inline-form">
            <select id="bi-ins-batch" class="input"><option value="">All Batches</option>${batchOpts}</select>
            <select id="bi-ins-severity" class="input">
              <option value="">All Severities</option>
              <option value="high"${st.severity === "high" ? " selected" : ""}>High</option>
              <option value="medium"${st.severity === "medium" ? " selected" : ""}>Medium</option>
              <option value="info"${st.severity === "info" ? " selected" : ""}>Info</option>
            </select>
            ${
              st.batchId
                ? `<button id="bi-ins-generate-btn" class="btn btn-primary btn-sm" type="button">Regenerate Insights</button>
                   <button class="btn btn-secondary btn-sm" type="button" data-bi-action="export-report" data-fmt="json">Export JSON</button>
                   <button class="btn btn-secondary btn-sm" type="button" data-bi-action="export-report" data-fmt="csv">Export CSV</button>
                   <button class="btn btn-secondary btn-sm" type="button" data-bi-action="export-report" data-fmt="markdown">Export MD</button>`
                : ""
            }
          </div>
        </div>
      </section>

      ${kpiCardsHtml}

      <section class="charts-grid">
        ${cards || `<article class="card"><div class="card-body">${renderEmptyChart("No insights generated yet. Ingest a batch first.")}</div></article>`}
      </section>

      ${ecomSectionHtml}
    `,
  };
}

export async function renderDatasetExplorerView(state) {
  const st = state.biDatasets;
  const dsListRes = await apiGet("/dataops/bi/datasets", null, { requiresAuth: true });
  if (!dsListRes.ok) {
    return { html: renderErrorBoundary(dsListRes.message || "Unable to load datasets.", dsListRes.kind) };
  }
  const datasets = dsListRes.data?.datasets || [];
  if (datasets.length === 0) {
    return {
      html: `<section class="card"><div class="state-box"><h3>No Datasets Available</h3><p>Upload a dataset first to inspect schemas and records.</p><button class="btn btn-primary" type="button" data-nav-view="ingestion">Go to Data Ingestion</button></div></section>`,
    };
  }
  if (!st.datasetId || !datasets.some((d) => d.dataset_id === st.datasetId)) {
    st.datasetId = datasets[0].dataset_id;
    st.page = 1;
  }

  const detailRes = await apiGet(
    `/dataops/bi/datasets/${encodeURIComponent(st.datasetId)}`,
    {
      page: st.page || 1,
      page_size: 25,
      include_sensitive: st.includeSensitive ? "true" : "false",
    },
    { requiresAuth: true }
  );

  if (!detailRes.ok) {
    return { html: renderErrorBoundary(detailRes.message || "Unable to load dataset records.", detailRes.kind) };
  }

  const ds = detailRes.data?.dataset || {};
  const cols = _renderColumns(ds.columns_meta);
  const rows = detailRes.data?.records || [];
  const dsOpts = datasets
    .map(
      (d) =>
        `<option value="${escapeHtml(d.dataset_id)}"${d.dataset_id === st.datasetId ? " selected" : ""}>${escapeHtml(d.name)}</option>`
    )
    .join("");

  const visibleCols = cols.map((c) => String(c.name));
  const schemaRows = cols
    .map(
      (c) => `
      <tr>
        <td class="mono">${escapeHtml(c.name)}</td>
        <td>${escapeHtml(c.inferred_type || c.dtype || "string")}</td>
        <td>${c.is_sensitive ? '<span class="badge badge-danger">Sensitive (Masked Default)</span>' : '<span class="badge badge-neutral">Standard</span>'}</td>
        <td>${c.is_date || c.inferred_type === "datetime" ? "Yes" : "No"}</td>
      </tr>
    `
    )
    .join("");

  const ths = visibleCols.map((c) => `<th>${escapeHtml(c)}</th>`).join("");
  const trs = rows
    .map((r) => {
      const rowObj = r.data || r;
      const tds = visibleCols.map((c) => `<td>${escapeHtml(rowObj[c] ?? "")}</td>`).join("");
      return `<tr>${tds}</tr>`;
    })
    .join("");

  return {
    html: `
      <section class="card">
        <div class="card-header" style="flex-wrap:wrap;gap:10px;">
          <div>
            <h2 class="card-title">Dataset Explorer: ${escapeHtml(ds.name || st.datasetId)}</h2>
            <p class="card-subtitle">${Number(detailRes.data?.total || 0)} cleaned records · Sensitive columns masked unless role is authorized &amp; enabled</p>
          </div>
          <div class="bi-inline-form">
            <select id="bi-exp-ds" class="input">${dsOpts}</select>
            <label style="display:inline-flex;align-items:center;gap:6px;font-size:12.5px;">
              <input id="bi-exp-sensitive" type="checkbox"${st.includeSensitive ? " checked" : ""} />
              Reveal Sensitive
            </label>
          </div>
        </div>
      </section>

      <section class="card">
        <div class="card-header"><h3 class="card-title">Schema &amp; Privacy Metadata</h3></div>
        <div class="card-body table-wrap">
          <table class="data-table">
            <thead><tr><th>Column</th><th>Type</th><th>Sensitivity</th><th>Date Field</th></tr></thead>
            <tbody>${schemaRows}</tbody>
          </table>
        </div>
      </section>

      <section class="card">
        <div class="card-header">
          <h3 class="card-title">Dataset Records (Page ${Number(detailRes.data?.page || 1)})</h3>
          <div style="display:flex;gap:8px;">
            <button id="bi-exp-prev" class="btn btn-secondary btn-sm" type="button"${(st.page || 1) <= 1 ? " disabled" : ""}>Previous</button>
            <button id="bi-exp-next" class="btn btn-secondary btn-sm" type="button"${Number(detailRes.data?.page || st.page || 1) * Number(detailRes.data?.page_size || 25) < Number(detailRes.data?.total || 0) && rows.length > 0 ? "" : " disabled"}>Next</button>
          </div>
        </div>
        <div class="card-body table-wrap">
          <table class="data-table">
            <thead><tr>${ths}</tr></thead>
            <tbody>${trs || `<tr><td colspan="${Math.max(1, visibleCols.length)}">No records in page.</td></tr>`}</tbody>
          </table>
        </div>
      </section>
    `,
  };
}

export async function renderChartBuilderView(state) {
  const st = state.biChartBuilder;
  const [dsRes, chartsRes, catRes, ecomFiltersRes] = await Promise.all([
    apiGet("/dataops/bi/datasets", null, { requiresAuth: true }),
    apiGet("/dataops/bi/charts", { include_data: "true" }, { requiresAuth: true }),
    apiGet("/dataops/bi/charts/canonical-catalog", null, { requiresAuth: true }),
    apiGet("/dataops/ecom/analytics/filters", null, { requiresAuth: true }),
  ]);

  if (!dsRes.ok) {
    return { html: renderErrorBoundary(dsRes.message || "Unable to load datasets for Chart Builder.", dsRes.kind) };
  }

  const datasets = dsRes.data?.datasets || [];
  const catalogMetrics = Array.isArray(catRes.data?.metrics) ? catRes.data.metrics : [];
  if (datasets.length === 0 && catalogMetrics.length === 0) {
    return {
      html: `<section class="card"><div class="state-box"><h3>No Datasets Available</h3><p>Ingest a dataset first to build and save interactive charts.</p><button class="btn btn-primary" type="button" data-nav-view="ingestion">Upload Dataset</button></div></section>`,
    };
  }

  if (!st.sourceKind || (st.sourceKind === "uploaded_dataset" && datasets.length === 0 && catalogMetrics.length > 0)) {
    const prevKind = st.sourceKind;
    st.sourceKind = datasets.length > 0 ? "uploaded_dataset" : "canonical_ecom";
    if (prevKind !== st.sourceKind) {
      st.chartType = "";
      st.aggregation = "";
    }
  }
  if (st.sourceKind === "canonical_ecom" && catalogMetrics.length === 0 && datasets.length > 0) {
    st.sourceKind = "uploaded_dataset";
  }
  const isCanonical = st.sourceKind === "canonical_ecom";

  const ecomCurrencies =
    ecomFiltersRes.ok && Array.isArray(ecomFiltersRes.data?.currencies) && ecomFiltersRes.data.currencies.length
      ? ecomFiltersRes.data.currencies
      : ["INR"];
  if (!st.defaultCurrency || !ecomCurrencies.includes(st.defaultCurrency)) {
    st.defaultCurrency = ecomCurrencies[0];
  }

  const selectedCanon = isCanonical
    ? catalogMetrics.find((m) => m.metric_id === st.canonicalMetricId) || catalogMetrics[0]
    : null;
  if (isCanonical && selectedCanon) {
    st.canonicalMetricId = selectedCanon.metric_id;
    const acTypes = selectedCanon.allowed_chart_types || ["bar", "line"];
    if (!acTypes.includes(st.chartType)) st.chartType = selectedCanon.default_chart_type || acTypes[0];
    const acAggs = selectedCanon.allowed_aggregations || ["SUM"];
    if (!acAggs.includes(st.aggregation)) st.aggregation = selectedCanon.default_aggregation || acAggs[0];
    const acX = selectedCanon.allowed_x_fields || [];
    if (!acX.includes(st.xField)) st.xField = selectedCanon.default_x_field || acX[0] || "";
    const acY = selectedCanon.allowed_y_fields || [];
    if (acY.length && st.yField && !acY.includes(st.yField)) {
      st.yField = selectedCanon.default_y_field || acY[0];
    } else if (acY.length && !st.yField) {
      st.yField = selectedCanon.default_y_field || acY[0];
    }
  }

  const selectedDs = datasets.find((d) => d.dataset_id === st.datasetId) || datasets[0] || null;
  if (!isCanonical && selectedDs) {
    st.datasetId = selectedDs.dataset_id;
  }
  const cols = selectedDs ? _renderColumns(selectedDs.columns_meta).filter((c) => !c.is_sensitive) : [];
  if (!isCanonical && !st.xField && cols.length > 0) st.xField = cols[0].name;

  const savedCharts = chartsRes.ok ? chartsRes.data?.charts || [] : [];
  if (st.editingChartId && !savedCharts.some((c) => c.chart_id === st.editingChartId)) {
    st.editingChartId = null;
    st.previewResult = null;
  }
  const dsOpts = datasets
    .map(
      (d) =>
        `<option value="${escapeHtml(d.dataset_id)}"${d.dataset_id === st.datasetId ? " selected" : ""}>${escapeHtml(d.name)}</option>`
    )
    .join("");
  const canonMetricOpts = catalogMetrics
    .map(
      (m) =>
        `<option value="${escapeHtml(m.metric_id)}"${m.metric_id === st.canonicalMetricId ? " selected" : ""}>${escapeHtml(m.title)}</option>`
    )
    .join("");
  const canonCurOpts = ecomCurrencies
    .map((c) => `<option value="${escapeHtml(c)}"${c === st.defaultCurrency ? " selected" : ""}>${escapeHtml(c)}</option>`)
    .join("");

  const allChartTypes = [
    ["bar", "Bar"],
    ["line", "Line"],
    ["area", "Area"],
    ["pie", "Pie"],
    ["donut", "Donut"],
    ["scatter", "Scatter"],
    ["histogram", "Histogram"],
    ["kpi", "KPI Card"],
    ["table", "Table"],
  ];
  const allowedTypes = isCanonical && selectedCanon ? selectedCanon.allowed_chart_types || [] : null;
  const chartTypeOpts = allChartTypes
    .filter(([v]) => !allowedTypes || allowedTypes.length === 0 || allowedTypes.includes(v))
    .map(([v, lbl]) => `<option value="${v}"${st.chartType === v ? " selected" : ""}>${lbl}</option>`)
    .join("");

  const allowedAggs = isCanonical && selectedCanon ? selectedCanon.allowed_aggregations || ["SUM"] : ["COUNT", "SUM", "AVG", "MIN", "MAX"];
  const aggOpts = allowedAggs
    .map((a) => `<option value="${escapeHtml(a)}"${st.aggregation === a ? " selected" : ""}>${escapeHtml(a)}</option>`)
    .join("");

  const opOpts = [
    ["eq", "="],
    ["neq", "!="],
    ["contains", "contains"],
    ["gt", ">"],
    ["gte", ">="],
    ["lt", "<"],
    ["lte", "<="],
  ]
    .map(([op, lbl]) => `<option value="${op}"${st.filterOp === op ? " selected" : ""}>${lbl}</option>`)
    .join("");

  const _canonFieldOpts = (fields, selectedValue, { includeEmpty = false, emptyLabel = "(None)" } = {}) => {
    const out = [];
    if (includeEmpty) out.push(`<option value="">${escapeHtml(emptyLabel)}</option>`);
    for (const f of fields || []) {
      out.push(`<option value="${escapeHtml(f)}"${selectedValue === f ? " selected" : ""}>${escapeHtml(f)}</option>`);
    }
    return out.join("");
  };

  const savedHtml = savedCharts
    .map(
      (sc) => `
      <article class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">${escapeHtml(sc.title)}</h3>
            <p class="card-subtitle">${escapeHtml((sc.chart_type || "bar").toUpperCase())} · ${escapeHtml(sc.source_kind === "canonical_ecom" ? `${sc.canonical_metric_id} (${sc.default_currency || "INR"})` : (sc.dataset_id || "-"))} · ${sc.is_pinned_to_dashboard ? "Pinned" : "Saved"}</p>
          </div>
          <div style="display:flex;gap:6px;">
            <button class="btn btn-secondary btn-sm" type="button" data-bi-action="edit-saved-chart" data-chart-id="${escapeHtml(sc.chart_id)}">Reopen / Edit</button>
            <button class="btn btn-secondary btn-sm" type="button" data-bi-action="delete-saved-chart" data-chart-id="${escapeHtml(sc.chart_id)}">Delete</button>
          </div>
        </div>
        <div class="card-body">${renderBIChart(sc.data, 200)}</div>
      </article>
    `
    )
    .join("");

  return {
    html: `
      ${_renderBanner(st.notice)}
      <section class="split-grid">
        <article class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">${st.editingChartId ? "Edit Saved Chart" : "Interactive Chart Builder"}</h2>
              <p class="card-subtitle">${isCanonical ? `Canonical E-Commerce Catalog (${escapeHtml(selectedCanon?.population_label || "Qualifying Purchases (Confirmed Order Base)")})` : "Parameterized server-side aggregations over verified columns (zero raw SQL)"}</p>
            </div>
            ${st.editingChartId ? '<button id="bi-cb-reset" class="btn btn-secondary btn-sm" type="button">New Chart</button>' : ""}
          </div>
          <div class="card-body">
            <form id="bi-chart-builder-form" class="bi-form-grid">
              ${
                catalogMetrics.length > 0
                  ? `
                <div class="form-field">
                  <label class="field-label" for="bi-cb-source-kind">Chart Data Source</label>
                  <select id="bi-cb-source-kind" class="input input-full"${st.editingChartId ? " disabled" : ""}>
                    <option value="uploaded_dataset"${!isCanonical ? " selected" : ""}>Uploaded BI Dataset</option>
                    <option value="canonical_ecom"${isCanonical ? " selected" : ""}>Canonical E-Commerce Analytics (IST)</option>
                  </select>
                </div>`
                  : ""
              }
              ${
                isCanonical
                  ? `
                <div class="bi-two-col">
                  <div class="form-field">
                    <label class="field-label" for="bi-cb-canonical-metric">Canonical E-Commerce Metric</label>
                    <select id="bi-cb-canonical-metric" class="input input-full">${canonMetricOpts}</select>
                  </div>
                  <div class="form-field">
                    <label class="field-label" for="bi-cb-currency">Currency (Isolated)</label>
                    <select id="bi-cb-currency" class="input input-full">${canonCurOpts}</select>
                  </div>
                </div>`
                  : `
                <div class="form-field">
                  <label class="field-label" for="bi-cb-ds">Dataset</label>
                  <select id="bi-cb-ds" class="input input-full">${dsOpts}</select>
                </div>`
              }
              <div class="form-field">
                <label class="field-label" for="bi-cb-title">Chart Title</label>
                <input id="bi-cb-title" class="input input-full" type="text" value="${escapeHtml(st.title || (isCanonical ? selectedCanon?.title || "" : ""))}" placeholder="e.g. Revenue by Region" required />
              </div>
              <div class="form-field">
                <label class="field-label" for="bi-cb-desc">Description</label>
                <input id="bi-cb-desc" class="input input-full" type="text" value="${escapeHtml(st.description || "")}" placeholder="Optional business context" />
              </div>
              <div class="bi-two-col">
                <div class="form-field">
                  <label class="field-label" for="bi-cb-type">Chart Type</label>
                  <select id="bi-cb-type" class="input input-full">${chartTypeOpts}</select>
                </div>
                <div class="form-field">
                  <label class="field-label" for="bi-cb-agg">Aggregation</label>
                  <select id="bi-cb-agg" class="input input-full">${aggOpts}</select>
                </div>
              </div>
              <div class="bi-two-col">
                <div class="form-field">
                  <label class="field-label" for="bi-cb-x">X-Axis Field</label>
                  <select id="bi-cb-x" class="input input-full">${isCanonical ? _canonFieldOpts(selectedCanon?.allowed_x_fields, st.xField) : _buildColOptions(cols, st.xField)}</select>
                </div>
                <div class="form-field">
                  <label class="field-label" for="bi-cb-y">Y-Axis Metric Field</label>
                  <select id="bi-cb-y" class="input input-full">${isCanonical ? _canonFieldOpts(selectedCanon?.allowed_y_fields, st.yField, { includeEmpty: !(selectedCanon?.allowed_y_fields?.length), emptyLabel: "(Metric Default)" }) : _buildColOptions(cols, st.yField, { includeEmpty: true, emptyLabel: "(Record Count)" })}</select>
                </div>
              </div>
              <div class="bi-two-col">
                <div class="form-field">
                  <label class="field-label" for="bi-cb-group">Group-By Field</label>
                  <select id="bi-cb-group" class="input input-full">${isCanonical ? _canonFieldOpts(selectedCanon?.allowed_group_by_fields, st.groupByField, { includeEmpty: true, emptyLabel: "(None)" }) : _buildColOptions(cols, st.groupByField, { includeEmpty: true, emptyLabel: "(None)" })}</select>
                </div>
                <div class="form-field">
                  <label class="field-label" for="bi-cb-date-field">Date Range Column</label>
                  <select id="bi-cb-date-field" class="input input-full"${isCanonical ? " disabled" : ""}>${isCanonical ? '<option value="">(IST Canonical Date Window)</option>' : _buildColOptions(cols, st.dateField, { includeEmpty: true, emptyLabel: "(Record Date)" })}</select>
                </div>
              </div>
              <div class="bi-two-col">
                <div class="form-field">
                  <label class="field-label" for="bi-cb-dfrom">Date From</label>
                  <input id="bi-cb-dfrom" class="input input-full" type="date" value="${escapeHtml(st.dateFrom || "")}" />
                </div>
                <div class="form-field">
                  <label class="field-label" for="bi-cb-dto">Date To</label>
                  <input id="bi-cb-dto" class="input input-full" type="date" value="${escapeHtml(st.dateTo || "")}" />
                </div>
              </div>
              <div class="bi-three-col">
                <div class="form-field">
                  <label class="field-label" for="bi-cb-fcol">Filter Field</label>
                  <select id="bi-cb-fcol" class="input input-full">${isCanonical ? _canonFieldOpts(selectedCanon?.allowed_filter_fields, st.filterCol, { includeEmpty: true, emptyLabel: "(No Filter)" }) : _buildColOptions(cols, st.filterCol, { includeEmpty: true, emptyLabel: "(No Filter)" })}</select>
                </div>
                <div class="form-field">
                  <label class="field-label" for="bi-cb-fop">Op</label>
                  <select id="bi-cb-fop" class="input input-full">${opOpts}</select>
                </div>
                <div class="form-field">
                  <label class="field-label" for="bi-cb-fval">Filter Value</label>
                  <input id="bi-cb-fval" class="input input-full" type="text" value="${escapeHtml(st.filterVal || "")}" placeholder="Value" />
                </div>
              </div>
              <div class="form-field" style="flex-direction:row;align-items:center;gap:8px;">
                <input id="bi-cb-pin" type="checkbox"${st.pinToDashboard !== false ? " checked" : ""} />
                <label class="field-label" for="bi-cb-pin">Pin chart to Dashboard (${isCanonical ? "Executive E-Commerce BI + Overview" : "BI Overview"})</label>
              </div>
              <div style="display:flex;gap:10px;flex-wrap:wrap;">
                <button id="bi-cb-preview-btn" class="btn btn-secondary" type="button">Preview Chart</button>
                <button class="btn btn-primary" type="submit">${st.editingChartId ? "Update Saved Chart" : "Save &amp; Add to Dashboard"}</button>
              </div>
            </form>
          </div>
        </article>

        <article class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Live Chart Preview</h2>
              <p class="card-subtitle">${escapeHtml(st.title || `${st.aggregation || "COUNT"} by ${st.xField || "-"}`)}</p>
            </div>
          </div>
          <div id="bi-cb-preview-stage" class="card-body">
            ${st.previewResult ? renderBIChart(st.previewResult, 240) : renderEmptyChart("Click 'Preview Chart' to execute a live query against the dataset.")}
          </div>
        </article>
      </section>

      <section>
        <h3 class="drawer-section-title" style="margin:6px 0 10px 0;">Saved Custom Charts (${savedCharts.length})</h3>
        <div class="charts-grid">
          ${savedHtml || `<article class="card"><div class="card-body">${renderEmptyChart("No saved charts yet. Create your first custom chart above.")}</div></article>`}
        </div>
      </section>
    `,
  };
}

function _readBuilderFormValues(st) {
  const sourceKind = document.getElementById("bi-cb-source-kind")?.value || st.sourceKind || "uploaded_dataset";
  const isCanonical = sourceKind === "canonical_ecom";
  const ds = isCanonical ? null : (document.getElementById("bi-cb-ds")?.value || st.datasetId || null);
  const canonicalMetricId = isCanonical ? (document.getElementById("bi-cb-canonical-metric")?.value || st.canonicalMetricId || null) : null;
  const defaultCurrency = isCanonical ? (document.getElementById("bi-cb-currency")?.value || st.defaultCurrency || "INR") : null;
  const title = document.getElementById("bi-cb-title")?.value?.trim() || "";
  const description = document.getElementById("bi-cb-desc")?.value?.trim() || "";
  const chartType = document.getElementById("bi-cb-type")?.value || "bar";
  const aggregation = document.getElementById("bi-cb-agg")?.value || (isCanonical ? "SUM" : "COUNT");
  const xField = document.getElementById("bi-cb-x")?.value || "";
  const yField = document.getElementById("bi-cb-y")?.value || "";
  const groupByField = document.getElementById("bi-cb-group")?.value || "";
  const dateField = isCanonical ? "" : (document.getElementById("bi-cb-date-field")?.value || "");
  const dateFrom = document.getElementById("bi-cb-dfrom")?.value || "";
  const dateTo = document.getElementById("bi-cb-dto")?.value || "";
  const filterCol = document.getElementById("bi-cb-fcol")?.value || "";
  const filterOp = document.getElementById("bi-cb-fop")?.value || "eq";
  const filterVal = document.getElementById("bi-cb-fval")?.value || "";
  const pinToDashboard = document.getElementById("bi-cb-pin")?.checked !== false;

  Object.assign(st, {
    sourceKind,
    canonicalMetricId: canonicalMetricId || st.canonicalMetricId,
    defaultCurrency: defaultCurrency || st.defaultCurrency,
    datasetId: ds || st.datasetId,
    title,
    description,
    chartType,
    aggregation,
    xField,
    yField,
    groupByField,
    dateField,
    dateFrom,
    dateTo,
    filterCol,
    filterOp,
    filterVal,
    pinToDashboard,
  });

  const filters =
    filterCol && filterVal !== ""
      ? [{ field: filterCol, op: filterOp, value: filterVal }]
      : [];

  return {
    source_kind: sourceKind,
    dataset_id: ds,
    canonical_metric_id: canonicalMetricId,
    default_currency: defaultCurrency,
    title: title || `${aggregation}(${yField || xField})`,
    description: description || null,
    chart_type: chartType,
    x_field: xField || null,
    y_field: yField || null,
    aggregation,
    group_by_field: groupByField || null,
    filters,
    date_field: dateField || null,
    date_from: dateFrom || null,
    date_to: dateTo || null,
    limit_rows: 50,
    is_pinned_to_dashboard: pinToDashboard,
  };
}

export async function renderUserManagementView(state) {
  const st = state.userMgmt || (state.userMgmt = { page: 1, notice: null });
  const identity = getSessionIdentity();
  if (!identity) {
    return {
      html: `${_renderBanner(st.notice)}${renderErrorBoundary("Please sign in to manage your password or user accounts.", "auth")}`,
    };
  }

  const isAdmin = String(identity.role || "").toLowerCase() === "admin";
  let usersData = null;
  let adminSection = `
    <section class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Directory &amp; Role Administration</h3>
          <p class="card-subtitle">Signed in as <strong>${escapeHtml(identity.username)}</strong> (${escapeHtml(identity.role)}). Full user administration requires the <code>admin</code> role.</p>
        </div>
      </div>
    </section>
  `;

  if (isAdmin) {
    const usersRes = await apiGet("/auth/users", { page: st.page || 1, page_size: 25 }, { requiresAuth: true });
    if (!usersRes.ok) {
      return { html: renderErrorBoundary(usersRes.message || "Unable to load users.", usersRes.kind) };
    }
    usersData = usersRes.data || {};
    const items = Array.isArray(usersData.items) ? usersData.items : [];
    const userRows = items
      .map((u) => {
        const isSelf = String(u.username || "").toLowerCase() === String(identity.username || "").toLowerCase();
        const roleOpts = ["viewer", "reviewer", "data_steward", "admin"]
          .map((r) => `<option value="${r}"${u.role === r ? " selected" : ""}>${r}</option>`)
          .join("");
        return `
          <tr>
            <td class="mono">${Number(u.id)}</td>
            <td><strong>${escapeHtml(u.username)}</strong>${u.is_bootstrap_admin ? ' <span class="badge badge-neutral">bootstrap</span>' : ""}</td>
            <td class="mono">${escapeHtml(u.email)}</td>
            <td>
              <div class="bi-inline-form">
                <select id="bi-user-role-${Number(u.id)}" class="input"${isSelf ? " disabled" : ""}>${roleOpts}</select>
                <button class="btn btn-secondary btn-sm bi-user-role-btn" type="button" data-user-id="${Number(u.id)}"${isSelf ? " disabled" : ""}>Save Role</button>
              </div>
            </td>
            <td class="mono">v${Number(u.token_version || 1)}</td>
            <td>${u.is_active ? '<span class="badge badge-success">Active</span>' : '<span class="badge badge-danger">Inactive</span>'}</td>
            <td>
              <div class="bi-inline-form">
                <button class="btn btn-secondary btn-sm bi-user-active-btn" type="button" data-user-id="${Number(u.id)}" data-next-active="${u.is_active ? "false" : "true"}"${isSelf ? " disabled" : ""}>
                  ${u.is_active ? "Deactivate" : "Activate"}
                </button>
                <input id="bi-user-resetpw-${Number(u.id)}" name="reset_password_${Number(u.id)}" class="input" type="password" autocomplete="new-password" data-lpignore="true" placeholder="New password (8+ chars)" minlength="8" style="max-width:165px;" />
                <button class="btn btn-secondary btn-sm bi-user-resetpw-btn" type="button" data-user-id="${Number(u.id)}">Reset PW</button>
              </div>
            </td>
          </tr>
        `;
      })
      .join("");

    adminSection = `
      <section class="split-grid">
        <article class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">Create User Account</h3>
              <p class="card-subtitle">Secondary admins require verified active admin authorization inside advisory lock</p>
            </div>
          </div>
          <div class="card-body">
            <form id="bi-create-user-form" class="bi-form-grid" autocomplete="off">
              <div class="form-field">
                <label class="field-label" for="bi-cu-username">Username</label>
                <input id="bi-cu-username" name="new_account_username" class="input input-full" type="text" autocomplete="off" data-lpignore="true" placeholder="Enter new username" required />
              </div>
              <div class="form-field">
                <label class="field-label" for="bi-cu-email">Email</label>
                <input id="bi-cu-email" name="new_account_email" class="input input-full" type="email" autocomplete="off" data-lpignore="true" placeholder="Enter work email address" required />
              </div>
              <div class="form-field">
                <label class="field-label" for="bi-cu-password">Temporary Password</label>
                <input id="bi-cu-password" name="new_account_password" class="input input-full" type="password" autocomplete="new-password" data-lpignore="true" minlength="8" placeholder="Enter temporary password (8+ chars)" required />
              </div>
              <div class="form-field">
                <label class="field-label" for="bi-cu-role">RBAC Role</label>
                <select id="bi-cu-role" class="input input-full">
                  <option value="viewer">viewer</option>
                  <option value="reviewer">reviewer</option>
                  <option value="data_steward">data_steward</option>
                  <option value="admin">admin</option>
                </select>
              </div>
              <div>
                <button class="btn btn-primary btn-sm" type="submit">Create User</button>
              </div>
            </form>
          </div>
        </article>

        <article class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">Account &amp; Session Controls</h3>
              <p class="card-subtitle">All role, activation, and password mutations increment <code>token_version</code> atomically</p>
            </div>
          </div>
          <div class="card-body">
            <p style="margin:0;color:var(--text-secondary);">Active Users Loaded: <strong>${Number(usersData.total || items.length)}</strong>. Changing a role or deactivating an account immediately rejects previously issued JWTs on subsequent API requests across all workers.</p>
          </div>
        </article>
      </section>

      <section class="card">
        <div class="card-header"><h3 class="card-title">Registered Platform Users</h3></div>
        <div class="card-body table-wrap">
          <table class="data-table">
            <thead><tr><th>ID</th><th>Username</th><th>Email</th><th>Role</th><th>Token Ver</th><th>Status</th><th>Actions</th></tr></thead>
            <tbody>${userRows || '<tr><td colspan="7">No registered users found.</td></tr>'}</tbody>
          </table>
        </div>
      </section>
    `;
  }

  return {
    html: `
      ${_renderBanner(st.notice)}
      <section class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Change My Password</h2>
            <p class="card-subtitle">Signed in as <strong>${escapeHtml(identity.username)}</strong> (${escapeHtml(identity.role)}). Rotating your password invalidates existing JWT sessions.</p>
          </div>
        </div>
        <div class="card-body">
          <form id="bi-self-password-form" class="bi-inline-form" autocomplete="off">
            <input id="bi-self-cur-pw" name="current_password" class="input" type="password" autocomplete="current-password" placeholder="Current password" required />
            <input id="bi-self-new-pw" name="new_password" class="input" type="password" autocomplete="new-password" placeholder="New password (min 8 chars)" minlength="8" required />
            <button class="btn btn-primary btn-sm" type="submit">Update Password</button>
          </form>
        </div>
      </section>

      ${adminSection}
    `,
  };
}

export function attachBIViewHandlers(activeView, state, { rerender, navigateTo, onAuthChanged } = {}) {
  document.querySelectorAll("[data-nav-view]").forEach((el) => {
    el.addEventListener("click", () => navigateTo(el.dataset.navView));
  });

  document.querySelectorAll("[data-bi-action]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const action = btn.dataset.biAction;
      if (action === "select-overview-ds") {
        state.biOverview.datasetId = btn.dataset.dsId;
        await rerender();
      } else if (action === "open-explorer-ds") {
        state.biDatasets.datasetId = btn.dataset.dsId || "";
        state.biDatasets.page = 1;
        navigateTo("datasets");
      } else if (action === "open-builder-ds") {
        state.biChartBuilder.datasetId = btn.dataset.dsId;
        state.biChartBuilder.editingChartId = null;
        state.biChartBuilder.title = "";
        state.biChartBuilder.description = "";
        state.biChartBuilder.xField = "";
        state.biChartBuilder.yField = "";
        state.biChartBuilder.previewResult = null;
        navigateTo("charts");
      } else if (action === "retry-batch") {
        const res = await apiPost(`/dataops/ingestion/batches/${encodeURIComponent(btn.dataset.batchId)}/retry`);
        state.biIngestion.notice = res.ok
          ? { kind: "info", title: "Batch Retried", text: `Batch ${btn.dataset.batchId} reprocessed.` }
          : { kind: "error", text: res.message };
        if (res.ok) {
          state.biIngestion.lastResult = res.data;
          if (res.data?.dataset?.dataset_id) {
            state.biDatasets.datasetId = res.data.dataset.dataset_id;
            state.biDatasets.page = 1;
            state.biOverview.datasetId = res.data.dataset.dataset_id;
          }
        }
        await rerender();
      } else if (action === "inspect-batch-insights") {
        state.biInsights.batchId = btn.dataset.batchId;
        navigateTo("insights");
      } else if (action === "toggle-rule-approval") {
        const res = await apiPost(
          `/dataops/cleaning/rules/${encodeURIComponent(btn.dataset.ruleId)}/approval`,
          { approved: btn.dataset.approved === "true" }
        );
        state.biCleaning.notice = res.ok
          ? { kind: "info", title: "Rule Updated", text: "Cleaning rule approval status updated." }
          : { kind: "error", text: res.message };
        await rerender();
      } else if (action === "export-report") {
        const batchId = state.biInsights.batchId;
        const fmt = btn.dataset.fmt || "json";
        if (!batchId) return;
        const dl = await apiDownload(`/dataops/insights/batches/${encodeURIComponent(batchId)}/export`, { fmt });
        if (dl.ok && dl.blob) {
          _triggerBlobDownload(dl.blob, dl.filename);
        } else {
          state.biInsights.notice = { kind: "error", text: dl.message || "Unable to export report." };
          await rerender();
        }
      } else if (action === "inspect-ecom-report") {
        state.biInsights.ecomReportId = btn.dataset.reportId || "";
        await rerender();
      } else if (action === "export-ecom-report") {
        const repId = btn.dataset.reportId;
        const fmt = btn.dataset.fmt || "json";
        if (!repId) return;
        const dl = await apiDownload(`/dataops/ecom/reports/${encodeURIComponent(repId)}/export`, { format: fmt });
        if (dl.ok && dl.blob) {
          _triggerBlobDownload(dl.blob, dl.filename);
        } else {
          state.biInsights.notice = { kind: "error", text: dl.message || "Unable to export e-commerce report." };
          await rerender();
        }
      } else if (action === "retry-ecom-report") {
        const repId = btn.dataset.reportId;
        if (!repId) return;
        const rRes = await apiPost(`/dataops/ecom/reports/${encodeURIComponent(repId)}/retry`, {});
        state.biInsights.notice = rRes.ok
          ? {
              kind: "info",
              title: "Report Retried",
              text: `Retried report ${repId} -> new version v${Number(rRes.data?.version_number || 1)} (${rRes.data?.status || "ok"}).`,
            }
          : { kind: "error", text: rRes.message };
        if (rRes.ok && rRes.data?.report_id) {
          state.biInsights.ecomReportId = rRes.data.report_id;
        }
        await rerender();
      } else if (action === "edit-saved-chart") {
        const chartId = btn.dataset.chartId;
        const listRes = await apiGet("/dataops/bi/charts", { include_data: "true" }, { requiresAuth: true });
        const found = (listRes.data?.charts || []).find((c) => c.chart_id === chartId);
        if (found) {
          const cb = state.biChartBuilder;
          cb.editingChartId = found.chart_id;
          cb.sourceKind = found.source_kind || "uploaded_dataset";
          cb.canonicalMetricId = found.canonical_metric_id || "";
          cb.defaultCurrency = found.default_currency || cb.defaultCurrency || "INR";
          cb.datasetId = found.dataset_id || "";
          cb.title = found.title;
          cb.description = found.description || "";
          cb.chartType = found.chart_type;
          cb.xField = found.x_field || "";
          cb.yField = found.y_field || "";
          cb.aggregation = found.aggregation;
          cb.groupByField = found.group_by_field || "";
          cb.dateField = found.date_field || "";
          cb.dateFrom = found.date_from ? String(found.date_from).slice(0, 10) : "";
          cb.dateTo = found.date_to ? String(found.date_to).slice(0, 10) : "";
          const f0 = Array.isArray(found.filters) && found.filters.length > 0 ? found.filters[0] : null;
          cb.filterCol = f0?.field || f0?.column || "";
          cb.filterOp = f0?.op || "eq";
          cb.filterVal = f0?.value ?? "";
          cb.pinToDashboard = Boolean(found.is_pinned_to_dashboard);
          cb.previewResult = found.data || null;
          cb.notice = { kind: "info", title: "Loaded Chart", text: `Editing saved chart '${found.title}'.` };
          navigateTo("charts");
        } else {
          state.biChartBuilder.editingChartId = null;
          state.biChartBuilder.previewResult = null;
          const targetNotice = activeView === "charts" ? state.biChartBuilder : state.biOverview;
          targetNotice.notice = { kind: "error", text: `Saved chart not found: ${chartId}` };
          await rerender();
        }
      } else if (action === "delete-saved-chart") {
        const deletedChartId = btn.dataset.chartId;
        const delRes = await apiDelete(`/dataops/bi/charts/${encodeURIComponent(deletedChartId)}`);
        const targetNotice = activeView === "charts" ? state.biChartBuilder : state.biOverview;
        const isNotFound = delRes.status === 404 || /not found/i.test(delRes.message || "");
        if ((delRes.ok || isNotFound) && state.biChartBuilder.editingChartId === deletedChartId) {
          state.biChartBuilder.editingChartId = null;
          state.biChartBuilder.previewResult = null;
        }
        targetNotice.notice = delRes.ok
          ? { kind: "info", title: "Deleted", text: "Saved chart removed." }
          : { kind: "error", text: delRes.message };
        await rerender();
      } else if (action === "ecom-remove-file") {
        const idx = Number(btn.dataset.fileIdx ?? -1);
        if (Array.isArray(state.biIngestion.ecomQueuedFiles) && idx >= 0 && idx < state.biIngestion.ecomQueuedFiles.length) {
          state.biIngestion.ecomQueuedFiles.splice(idx, 1);
          await rerender();
        }
      } else if (action === "ecom-select-file") {
        state.biIngestion.ecomActiveFileId = btn.dataset.fileId || "";
        state.biIngestion.ecomErrorsPage = 1;
        await rerender();
      } else if (action === "ecom-inspect-run") {
        const srId = btn.dataset.syncRunId || "";
        const res = await apiGet(`/dataops/ecom/sync-runs/${encodeURIComponent(srId)}`, null, { requiresAuth: true });
        if (res.ok) {
          state.biIngestion.ecomStageResult = res.data;
          state.biIngestion.ecomActiveFileId = res.data?.files?.[0]?.file_history_id || "";
          state.biIngestion.ecomErrorsPage = 1;
        } else {
          state.biIngestion.notice = { kind: "error", text: res.message };
        }
        await rerender();
      } else if (action === "ecom-errors-prev") {
        state.biIngestion.ecomErrorsPage = Math.max(1, Number(state.biIngestion.ecomErrorsPage || 1) - 1);
        await rerender();
      } else if (action === "ecom-errors-next") {
        state.biIngestion.ecomErrorsPage = Number(state.biIngestion.ecomErrorsPage || 1) + 1;
        await rerender();
      } else if (action === "ecom-delete-profile") {
        const pid = btn.dataset.profileId || "";
        const res = await apiDelete(`/dataops/ecom/mapping-profiles/${encodeURIComponent(pid)}`);
        state.biIngestion.notice = res.ok
          ? { kind: "info", title: "Profile Deleted", text: `Mapping profile ${pid} removed.` }
          : { kind: "error", text: res.message };
        await rerender();
      }
    });
  });

  if (activeView === "bi-overview") {
    const form = document.getElementById("bi-overview-filter-form");
    const resetBtn = document.getElementById("bi-ov-reset");
    if (form) {
      form.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        state.biOverview.datasetId = document.getElementById("bi-ov-dataset")?.value || "";
        state.biOverview.dateFrom = document.getElementById("bi-ov-from")?.value || "";
        state.biOverview.dateTo = document.getElementById("bi-ov-to")?.value || "";
        await rerender();
      });
    }
    if (resetBtn) {
      resetBtn.addEventListener("click", async () => {
        state.biOverview.datasetId = "";
        state.biOverview.dateFrom = "";
        state.biOverview.dateTo = "";
        state.biOverview.notice = null;
        await rerender();
      });
    }
  } else if (activeView === "ingestion") {
    const dropzone = document.getElementById("ecom-dropzone");
    const stageInput = document.getElementById("ecom-stage-files");
    const addStageFiles = (fileList) => {
      if (!Array.isArray(state.biIngestion.ecomQueuedFiles)) state.biIngestion.ecomQueuedFiles = [];
      for (const f of Array.from(fileList || [])) {
        if (!state.biIngestion.ecomQueuedFiles.some((x) => x.name === f.name && x.size === f.size)) {
          state.biIngestion.ecomQueuedFiles.push(f);
        }
      }
    };
    if (dropzone) {
      dropzone.addEventListener("click", (ev) => {
        if (ev.target !== stageInput) stageInput?.click();
      });
      dropzone.addEventListener("dragover", (ev) => {
        ev.preventDefault();
        dropzone.classList.add("is-dragover");
      });
      dropzone.addEventListener("dragleave", () => {
        dropzone.classList.remove("is-dragover");
      });
      dropzone.addEventListener("drop", async (ev) => {
        ev.preventDefault();
        dropzone.classList.remove("is-dragover");
        addStageFiles(ev.dataTransfer?.files);
        await rerender();
      });
    }
    stageInput?.addEventListener("change", async (ev) => {
      addStageFiles(ev.target.files);
      await rerender();
    });
    document.getElementById("ecom-clear-queue-btn")?.addEventListener("click", async () => {
      state.biIngestion.ecomQueuedFiles = [];
      state.biIngestion.ecomUploadProgress = 0;
      await rerender();
    });
    document.getElementById("ecom-stage-form")?.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const inputFiles = Array.from(stageInput?.files || []);
      const filesToSend = (state.biIngestion.ecomQueuedFiles?.length ? state.biIngestion.ecomQueuedFiles : inputFiles);
      if (!filesToSend || filesToSend.length === 0) {
        state.biIngestion.notice = { kind: "error", text: "Please select or drop at least one .csv or .zip file." };
        await rerender();
        return;
      }
      const fd = new FormData();
      for (const f of filesToSend) fd.append("files", f);
      fd.append("ingest_mode", "validation_only");
      fd.append("hydrate_parent_entities", document.getElementById("ecom-hydrate-parents")?.checked ? "true" : "false");

      const bar = document.getElementById("ecom-upload-progress");
      const lbl = document.getElementById("ecom-progress-label");
      const res = await apiUploadWithProgress("/dataops/ecom/sync/stage", fd, {
        onProgress: (pct) => {
          state.biIngestion.ecomUploadProgress = pct;
          if (bar) bar.style.width = `${pct}%`;
          if (lbl) lbl.textContent = `${pct}%`;
        },
      });
      if (res.ok) {
        state.biIngestion.ecomStageResult = res.data;
        state.biIngestion.ecomActiveFileId = res.data?.files?.[0]?.file_history_id || "";
        state.biIngestion.ecomQueuedFiles = [];
        state.biIngestion.ecomErrorsPage = 1;
        state.biIngestion.ecomUploadProgress = 100;
        state.biIngestion.notice = {
          kind: res.data?.requires_confirmation ? "error" : "info",
          title: res.data?.requires_confirmation ? "Mapping Confirmation Needed" : "Validation Preview Complete",
          text: res.data?.requires_confirmation
            ? "Review detected entities / column mappings below and click Confirm Mapping & Re-Run Validation Preview."
            : `Validated ${res.data?.processed_files ?? 0} file(s) in validation_only mode (0 canonical records modified).`,
        };
      } else {
        state.biIngestion.ecomUploadProgress = 0;
        state.biIngestion.notice = { kind: "error", text: res.message };
      }
      await rerender();
    });
    document.getElementById("ecom-confirm-mapping-btn")?.addEventListener("click", async (ev) => {
      const btn = ev.currentTarget;
      const syncRunId = btn.dataset.syncRunId;
      const fileId = btn.dataset.fileId;
      const entityType = document.getElementById("ecom-map-entity-select")?.value || "orders";
      const profileName = document.getElementById("ecom-save-profile-name")?.value?.trim() || null;
      const hydrate = Boolean(document.getElementById("ecom-file-hydrate")?.checked);
      const colMapping = {};
      document.querySelectorAll(".ecom-col-target-select").forEach((sel) => {
        const src = sel.dataset.sourceCol;
        if (src) colMapping[src] = sel.value === "__extra__" ? null : sel.value;
      });
      const res = await apiPost(`/dataops/ecom/sync-runs/${encodeURIComponent(syncRunId)}/confirm-mapping`, {
        hydrate_parent_entities: hydrate,
        files: [
          {
            file_history_id: fileId,
            entity_type: entityType,
            column_mapping: colMapping,
            hydrate_parent_entities: hydrate,
            save_profile_name: profileName,
          },
        ],
      });
      if (res.ok) {
        state.biIngestion.ecomStageResult = res.data;
        state.biIngestion.ecomErrorsPage = 1;
        state.biIngestion.notice = {
          kind: "info",
          title: "Mapping Confirmed & Re-Validated",
          text: `Re-validation completed for ${syncRunId} in validation_only mode.`,
        };
      } else {
        state.biIngestion.notice = { kind: "error", text: res.message };
      }
      await rerender();
    });
    document.getElementById("ecom-error-stage-filter")?.addEventListener("change", async (ev) => {
      state.biIngestion.ecomErrorStage = ev.target.value || "";
      state.biIngestion.ecomErrorsPage = 1;
      await rerender();
    });
    document.getElementById("ecom-map-entity-select")?.addEventListener("change", async (ev) => {
      const newEntity = ev.target.value;
      const f = (state.biIngestion.ecomStageResult?.files || []).find(
        (x) => x.file_history_id === state.biIngestion.ecomActiveFileId
      );
      if (f && newEntity) {
        f.entity_type = newEntity;
        await rerender();
      }
    });

    const upForm = document.getElementById("bi-upload-form");
    if (upForm) {
      upForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const fileEl = document.getElementById("bi-up-file");
        const f = fileEl?.files?.[0];
        if (!f) {
          state.biIngestion.notice = { kind: "error", text: "Please select a CSV, XLSX, or JSON file." };
          await rerender();
          return;
        }
        const fd = new FormData();
        fd.append("file", f);
        const dsName = document.getElementById("bi-up-name")?.value?.trim();
        const srcName = document.getElementById("bi-up-source")?.value?.trim();
        const idemKey = document.getElementById("bi-up-idem")?.value?.trim();
        const force = Boolean(document.getElementById("bi-up-force")?.checked);
        if (dsName) fd.append("dataset_name", dsName);
        if (srcName) fd.append("source_name", srcName);
        if (idemKey) fd.append("idempotency_key", idemKey);
        fd.append("force_reingest", force ? "true" : "false");

        const res = await apiUpload("/dataops/ingestion/upload", fd);
        if (res.ok) {
          state.biIngestion.lastResult = res.data;
          if (res.data?.dataset?.dataset_id) {
            state.biDatasets.datasetId = res.data.dataset.dataset_id;
            state.biDatasets.page = 1;
            state.biOverview.datasetId = res.data.dataset.dataset_id;
          }
          state.biIngestion.notice = {
            kind: "info",
            title: "Ingestion Processed",
            text: res.data?.duplicate_skipped ? "Duplicate batch skipped safely." : "Dataset ingested, cleaned, and insights generated.",
          };
        } else {
          state.biIngestion.notice = { kind: "error", text: res.message };
        }
        await rerender();
      });
    }
    document.getElementById("bi-trigger-daily-btn")?.addEventListener("click", async () => {
      const connTable = document.getElementById("bi-daily-conn-table")?.value || "quality_runs";
      const res = await apiPost("/dataops/automation/daily/trigger", {
        connector_table: connTable,
        dataset_name: `daily_${connTable}`,
        force_reingest: false,
      });
      if (res.ok) {
        state.biIngestion.lastResult = res.data;
        if (res.data?.dataset?.dataset_id) {
          state.biDatasets.datasetId = res.data.dataset.dataset_id;
          state.biDatasets.page = 1;
          state.biOverview.datasetId = res.data.dataset.dataset_id;
        }
        state.biIngestion.notice = {
          kind: "info",
          title: "Daily Pipeline Complete",
          text: res.data?.duplicate_skipped ? "Latest snapshot already processed (idempotent skip)." : "Daily database connector pipeline ingested, cleaned, and generated insights.",
        };
      } else {
        state.biIngestion.notice = { kind: "error", text: res.message };
      }
      await rerender();
    });
  } else if (activeView === "cleaning") {
    document.getElementById("bi-clean-batch-select")?.addEventListener("change", async (ev) => {
      state.biCleaning.batchId = ev.target.value;
      state.biCleaning.preview = null;
      await rerender();
    });
    document.getElementById("bi-preview-cleaning-btn")?.addEventListener("click", async () => {
      const res = await apiPost(`/dataops/cleaning/batches/${encodeURIComponent(state.biCleaning.batchId)}/preview`);
      if (res.ok) {
        state.biCleaning.preview = res.data;
        state.biCleaning.notice = null;
      } else {
        state.biCleaning.notice = { kind: "error", text: res.message };
      }
      await rerender();
    });
    const applyFn = async () => {
      const res = await apiPost(`/dataops/cleaning/batches/${encodeURIComponent(state.biCleaning.batchId)}/apply`);
      if (res.ok) {
        state.biCleaning.preview = null;
        const scoreVal = res.data?.batch?.quality_score ?? res.data?.quality_score ?? "-";
        state.biCleaning.notice = { kind: "info", title: "Cleaning Applied", text: `Quality score updated to ${scoreVal}%.` };
      } else {
        state.biCleaning.notice = { kind: "error", text: res.message };
      }
      await rerender();
    };
    document.getElementById("bi-apply-cleaning-btn")?.addEventListener("click", applyFn);
    document.getElementById("bi-apply-cleaning-top-btn")?.addEventListener("click", applyFn);

    document.getElementById("bi-rule-form")?.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      let cfg = {};
      try {
        cfg = JSON.parse(document.getElementById("bi-rule-cfg")?.value || "{}");
      } catch {
        state.biCleaning.notice = { kind: "error", text: "Rule Config must be valid JSON." };
        await rerender();
        return;
      }
      const res = await apiPost("/dataops/cleaning/rules", {
        name: document.getElementById("bi-rule-name")?.value?.trim(),
        rule_type: document.getElementById("bi-rule-type")?.value,
        target_column: document.getElementById("bi-rule-col")?.value?.trim() || null,
        dataset_id: state.biCleaning.datasetId || null,
        mode: document.getElementById("bi-rule-mode")?.value || "approval_required",
        config: cfg,
      });
      state.biCleaning.notice = res.ok
        ? { kind: "info", title: "Rule Saved", text: `Created rule '${res.data?.name}'.` }
        : { kind: "error", text: res.message };
      await rerender();
    });
  } else if (activeView === "insights") {
    document.getElementById("bi-ins-batch")?.addEventListener("change", async (ev) => {
      state.biInsights.batchId = ev.target.value;
      await rerender();
    });
    document.getElementById("bi-ins-severity")?.addEventListener("change", async (ev) => {
      state.biInsights.severity = ev.target.value;
      await rerender();
    });
    document.getElementById("bi-ins-generate-btn")?.addEventListener("click", async () => {
      if (!state.biInsights.batchId) return;
      const res = await apiPost(`/dataops/insights/batches/${encodeURIComponent(state.biInsights.batchId)}/generate`);
      state.biInsights.notice = res.ok
        ? { kind: "info", title: "Insights Regenerated", text: `Generated ${Number(res.data?.insights_count ?? res.data?.items?.length ?? 0)} insights for batch ${state.biInsights.batchId}.` }
        : { kind: "error", text: res.message };
      await rerender();
    });
    document.getElementById("ecom-rep-granularity")?.addEventListener("change", async (ev) => {
      state.biInsights.ecomGranularity = ev.target.value || "daily";
      state.biInsights.ecomReportId = "";
      await rerender();
    });
    document.getElementById("ecom-rep-cur")?.addEventListener("change", async (ev) => {
      state.biInsights.ecomCurrency = ev.target.value || "";
      state.biInsights.ecomReportId = "";
      await rerender();
    });
    document.getElementById("ecom-recalc-btn")?.addEventListener("click", async () => {
      const res = await apiPost("/dataops/ecom/summaries/recalculate", {
        currency: state.biInsights.ecomCurrency || null,
      });
      state.biInsights.notice = res.ok
        ? {
            kind: "info",
            title: "Summaries Recalculated",
            text: `Daily=${Number(res.data?.daily_recalculated ?? 0)}, Weekly=${Number(res.data?.weekly_recalculated ?? 0)}, Monthly=${Number(res.data?.monthly_recalculated ?? 0)}.`,
          }
        : { kind: "error", text: res.message };
      await rerender();
    });
    document.getElementById("ecom-rep-gen-btn")?.addEventListener("click", async () => {
      const pDate = document.getElementById("ecom-rep-date")?.value || null;
      const res = await apiPost("/dataops/ecom/reports/generate", {
        report_type: state.biInsights.ecomGranularity || "daily",
        period_date: pDate,
        currency: state.biInsights.ecomCurrency || "INR",
      });
      if (res.ok && res.data?.report_id) {
        state.biInsights.ecomReportId = res.data.report_id;
        state.biInsights.notice = {
          kind: "info",
          title: "Intelligence Report Generated",
          text: `Generated ${res.data.report_type} report ${res.data.period_key} (${res.data.currency} v${res.data.version_number}).`,
        };
      } else {
        state.biInsights.notice = { kind: "error", text: res.message };
      }
      await rerender();
    });
    document.getElementById("ecom-compare-btn")?.addEventListener("click", async () => {
      const pa = document.getElementById("ecom-cmp-period-a")?.value || "";
      const pb = document.getElementById("ecom-cmp-period-b")?.value || "";
      state.biInsights.ecomCompareA = pa;
      state.biInsights.ecomCompareB = pb;
      const cmpRes = await apiGet(
        "/dataops/ecom/reports/compare",
        {
          granularity: state.biInsights.ecomGranularity || "daily",
          currency: state.biInsights.ecomCurrency || "INR",
          period_a: pa || undefined,
          period_b: pb || undefined,
        },
        { requiresAuth: true }
      );
      if (cmpRes.ok) {
        state.biInsights.ecomComparison = cmpRes.data;
        state.biInsights.notice = null;
      } else {
        state.biInsights.notice = { kind: "error", text: cmpRes.message };
      }
      await rerender();
    });
    document.getElementById("ecom-cov-submit-btn")?.addEventListener("click", async () => {
      const startD = document.getElementById("ecom-cov-start")?.value;
      const endD = document.getElementById("ecom-cov-end")?.value;
      const curVal = (document.getElementById("ecom-cov-cur")?.value || "INR").trim().toUpperCase();
      const attType = document.getElementById("ecom-cov-type")?.value || "empty_period_attestation";
      if (!startD || !endD) {
        state.biInsights.notice = { kind: "error", text: "Provide both coverage start and end dates." };
        await rerender();
        return;
      }
      const res = await apiPost("/dataops/ecom/returns/coverage-attestations", {
        coverage_start_date: startD,
        coverage_end_date: endD,
        currency: curVal,
        attestation_type: attType,
      });
      state.biInsights.notice = res.ok
        ? {
            kind: "info",
            title: "Returns Coverage Recorded",
            text: `Recorded ${res.data?.attestation_type} (${res.data?.coverage_start_date} to ${res.data?.coverage_end_date}, ${res.data?.currency}).`,
          }
        : { kind: "error", text: res.message };
      await rerender();
    });
  } else if (activeView === "datasets") {
    document.getElementById("bi-exp-ds")?.addEventListener("change", async (ev) => {
      state.biDatasets.datasetId = ev.target.value;
      state.biDatasets.page = 1;
      await rerender();
    });
    document.getElementById("bi-exp-sensitive")?.addEventListener("change", async (ev) => {
      state.biDatasets.includeSensitive = Boolean(ev.target.checked);
      await rerender();
    });
    document.getElementById("bi-exp-prev")?.addEventListener("click", async () => {
      state.biDatasets.page = Math.max(1, (state.biDatasets.page || 1) - 1);
      await rerender();
    });
    document.getElementById("bi-exp-next")?.addEventListener("click", async () => {
      state.biDatasets.page = (state.biDatasets.page || 1) + 1;
      await rerender();
    });
  } else if (activeView === "charts") {
    document.getElementById("bi-cb-source-kind")?.addEventListener("change", async (ev) => {
      state.biChartBuilder.editingChartId = null;
      state.biChartBuilder.sourceKind = ev.target.value || "uploaded_dataset";
      state.biChartBuilder.title = "";
      state.biChartBuilder.description = "";
      state.biChartBuilder.chartType = state.biChartBuilder.sourceKind === "uploaded_dataset" ? "bar" : "";
      state.biChartBuilder.aggregation = state.biChartBuilder.sourceKind === "uploaded_dataset" ? "COUNT" : "";
      state.biChartBuilder.xField = "";
      state.biChartBuilder.yField = "";
      state.biChartBuilder.groupByField = "";
      state.biChartBuilder.filterCol = "";
      state.biChartBuilder.filterVal = "";
      state.biChartBuilder.previewResult = null;
      state.biChartBuilder.notice = null;
      await rerender();
    });
    document.getElementById("bi-cb-canonical-metric")?.addEventListener("change", async (ev) => {
      state.biChartBuilder.editingChartId = null;
      state.biChartBuilder.canonicalMetricId = ev.target.value || "";
      state.biChartBuilder.title = "";
      state.biChartBuilder.chartType = "";
      state.biChartBuilder.aggregation = "";
      state.biChartBuilder.xField = "";
      state.biChartBuilder.yField = "";
      state.biChartBuilder.groupByField = "";
      state.biChartBuilder.filterCol = "";
      state.biChartBuilder.filterVal = "";
      state.biChartBuilder.previewResult = null;
      await rerender();
    });
    document.getElementById("bi-cb-ds")?.addEventListener("change", async (ev) => {
      state.biChartBuilder.editingChartId = null;
      state.biChartBuilder.datasetId = ev.target.value;
      state.biChartBuilder.title = "";
      state.biChartBuilder.description = "";
      state.biChartBuilder.xField = "";
      state.biChartBuilder.yField = "";
      state.biChartBuilder.groupByField = "";
      state.biChartBuilder.filterCol = "";
      state.biChartBuilder.filterVal = "";
      state.biChartBuilder.dateField = "";
      state.biChartBuilder.dateFrom = "";
      state.biChartBuilder.dateTo = "";
      state.biChartBuilder.previewResult = null;
      state.biChartBuilder.notice = null;
      await rerender();
    });
    document.getElementById("bi-cb-reset")?.addEventListener("click", async () => {
      state.biChartBuilder.editingChartId = null;
      state.biChartBuilder.title = "";
      state.biChartBuilder.description = "";
      state.biChartBuilder.previewResult = null;
      state.biChartBuilder.notice = null;
      await rerender();
    });
    document.getElementById("bi-chart-builder-form")?.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const payload = _readBuilderFormValues(state.biChartBuilder);
      const isEditing = Boolean(state.biChartBuilder.editingChartId);
      let res;
      if (isEditing) {
        const { dataset_id: _ignored, source_kind: _ignoredSk, ...updates } = payload;
        res = await apiPatch(
          `/dataops/bi/charts/${encodeURIComponent(state.biChartBuilder.editingChartId)}`,
          updates
        );
      } else {
        res = await apiPost("/dataops/bi/charts", payload);
      }
      if (res.ok) {
        state.biChartBuilder.previewResult = res.data?.data || state.biChartBuilder.previewResult;
        state.biChartBuilder.editingChartId = isEditing ? (res.data?.chart_id || state.biChartBuilder.editingChartId) : null;
        state.biChartBuilder.notice = {
          kind: "info",
          title: isEditing ? "Chart Updated" : "Chart Saved",
          text: `'${payload.title}' saved to your BI dashboard.`,
        };
      } else {
        if (isEditing && (res.status === 404 || /not found/i.test(res.message || ""))) {
          state.biChartBuilder.editingChartId = null;
          state.biChartBuilder.notice = {
            kind: "error",
            text: `${res.message}. Switched to New Chart mode so you can save it again.`,
          };
        } else {
          state.biChartBuilder.notice = { kind: "error", text: res.message };
        }
      }
      await rerender();
    });
    document.getElementById("bi-cb-preview-btn")?.addEventListener("click", async () => {
      const payload = _readBuilderFormValues(state.biChartBuilder);
      const res = await apiPost("/dataops/bi/charts/query", {
        source_kind: payload.source_kind,
        dataset_id: payload.dataset_id,
        canonical_metric_id: payload.canonical_metric_id,
        default_currency: payload.default_currency,
        chart_type: payload.chart_type,
        x_field: payload.x_field,
        y_field: payload.y_field,
        aggregation: payload.aggregation,
        group_by_field: payload.group_by_field,
        filters: payload.filters,
        date_field: payload.date_field,
        date_from: payload.date_from,
        date_to: payload.date_to,
        limit_rows: payload.limit_rows,
      });
      if (res.ok) {
        state.biChartBuilder.previewResult = res.data;
        state.biChartBuilder.notice = null;
        const stage = document.getElementById("bi-cb-preview-stage");
        if (stage) {
          stage.innerHTML = renderBIChart(res.data, 240);
        } else {
          await rerender();
        }
      } else {
        state.biChartBuilder.notice = { kind: "error", text: res.message };
        await rerender();
      }
    });
  } else if (activeView === "users") {
    const um = state.userMgmt || (state.userMgmt = { page: 1, notice: null });
    document.getElementById("bi-self-password-form")?.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const curPw = document.getElementById("bi-self-cur-pw")?.value || "";
      const newPw = document.getElementById("bi-self-new-pw")?.value || "";
      const res = await apiPost("/auth/me/password", { current_password: curPw, new_password: newPw });
      if (res.ok) {
        clearSessionToken();
        onAuthChanged?.();
        um.notice = {
          kind: "info",
          title: "Password Updated",
          text: "Password updated and token version rotated. Existing JWT sessions are now invalidated; please sign in again with your new password.",
        };
      } else {
        um.notice = { kind: "error", text: res.message };
      }
      await rerender();
    });

    document.getElementById("bi-create-user-form")?.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const res = await apiPost("/auth/users", {
        username: document.getElementById("bi-cu-username")?.value?.trim(),
        email: document.getElementById("bi-cu-email")?.value?.trim(),
        password: document.getElementById("bi-cu-password")?.value || "",
        role: document.getElementById("bi-cu-role")?.value || "viewer",
      });
      um.notice = res.ok
        ? { kind: "info", title: "User Created", text: `Created user '${res.data?.username}' (${res.data?.role}).` }
        : { kind: "error", text: res.message };
      await rerender();
    });

    document.querySelectorAll(".bi-user-role-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const uid = btn.dataset.userId;
        const role = document.getElementById(`bi-user-role-${uid}`)?.value;
        const res = await apiPatch(`/auth/users/${encodeURIComponent(uid)}/role`, { role });
        um.notice = res.ok
          ? { kind: "info", title: "Role Updated", text: `Updated user #${uid} role to '${res.data?.role}' (token_version v${res.data?.token_version}).` }
          : { kind: "error", text: res.message };
        await rerender();
      });
    });

    document.querySelectorAll(".bi-user-active-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const uid = btn.dataset.userId;
        const nextActive = btn.dataset.nextActive === "true";
        const res = await apiPatch(`/auth/users/${encodeURIComponent(uid)}/active`, { is_active: nextActive });
        um.notice = res.ok
          ? { kind: "info", title: "Status Updated", text: `User #${uid} active=${res.data?.is_active} (token_version v${res.data?.token_version}).` }
          : { kind: "error", text: res.message };
        await rerender();
      });
    });

    document.querySelectorAll(".bi-user-resetpw-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const uid = btn.dataset.userId;
        const newPw = document.getElementById(`bi-user-resetpw-${uid}`)?.value || "";
        if (!newPw || newPw.length < 8) {
          um.notice = { kind: "error", text: "Reset password must be at least 8 characters." };
          await rerender();
          return;
        }
        const res = await apiPost(`/auth/users/${encodeURIComponent(uid)}/password`, { new_password: newPw });
        um.notice = res.ok
          ? { kind: "info", title: "Password Reset", text: `Password reset for user #${uid}; prior sessions revoked (v${res.data?.token_version}).` }
          : { kind: "error", text: res.message };
        await rerender();
      });
    });
  }
}
