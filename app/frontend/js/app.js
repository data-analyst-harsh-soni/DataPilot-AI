import {
  apiGet,
  apiRequest,
  clearSessionToken,
  escapeHtml,
  getSessionIdentity,
  hasSessionToken,
  loginWithCredentials,
  logoutSession,
  setSessionToken,
} from "./apiClient.js";
import {
  renderApprovalsView,
  renderArtifactDetailInspectorHtml,
  renderErrorBoundary,
  renderExecutionsView,
  renderFailuresView,
  renderIntelligenceView,
  renderJobDetailInspectorHtml,
  renderJobsView,
  renderLoadingSkeleton,
  renderNotificationDetailInspectorHtml,
  renderNotificationsView,
  renderOverviewView,
  renderQualityView,
  renderRecommendationsView,
  renderRemediationView,
  renderRunDetailInspectorHtml,
  renderRunsView,
  renderStorageView,
} from "./views.js";
import {
  attachBIViewHandlers,
  renderBIOverviewView,
  renderChartBuilderView,
  renderCleaningView,
  renderDailyInsightsView,
  renderDatasetExplorerView,
  renderIngestionView,
  renderUserManagementView,
} from "./biViews.js";
import { attachEcomViewHandlers, renderEcomExecutiveView } from "./ecomViews.js";

const VIEW_META = {
  overview: {
    title: "Unified Platform Overview",
    subtitle: "Real-time DataOps execution, data quality, governance & staging health",
  },
  runs: {
    title: "DataOps Pipeline Runs",
    subtitle: "Execution history, duration trends, and per-run stage observability",
  },
  failures: {
    title: "Pipeline Failure Monitoring",
    subtitle: "Failed execution tracking, error classification, and safe redacted summaries",
  },
  jobs: {
    title: "Background Jobs & Scheduling",
    subtitle: "Durable job queue, retry backoff, single-leader schedules, and worker health",
  },
  notifications: {
    title: "Alerts & Notifications",
    subtitle: "Event-driven operational alerts, delivery outbox telemetry, and alert rule governance",
  },
  quality: {
    title: "Data Quality Monitoring",
    subtitle: "Historical validation trends, dataset scores, and quality rule frequency",
  },
  intelligence: {
    title: "Root Cause Intelligence",
    subtitle: "Schema-aware violation insights, affected columns, and recurring defects",
  },
  recommendations: {
    title: "Intelligent Recommendations",
    subtitle: "Actionable governance guidance separating severity and risk levels",
  },
  approvals: {
    title: "Human Approval Workflows",
    subtitle: "Phase 7.4 recommendation triage & Phase 8.4 validated plan sign-off",
  },
  remediation: {
    title: "Remediation Plans & Validation",
    subtitle: "Read-only inspection of Phase 8.1 plans, previews, and SHA-256 evidence",
  },
  executions: {
    title: "Staging Execution & Recovery",
    subtitle: "Isolated staging artifacts, source diffs, recovery state & retention preview",
  },
  storage: {
    title: "Storage & Artifact Governance",
    subtitle: "Unified artifact registry, legacy discovery, checksum integrity & retention policies",
  },
  "ecom-executive": {
    title: "Executive E-Commerce BI & Operations",
    subtitle: "Currency-isolated revenue, customer cohorts, SKU return attribution, dual-population SLA & safe full-refresh controls",
  },
  "bi-overview": {
    title: "Database BI Overview",
    subtitle: "Connected datasets, data quality scores, processing batches & pinned interactive charts",
  },
  ingestion: {
    title: "Autonomous Data Ingestion & Staging",
    subtitle: "Upload multiple CSVs or ZIP archives, detect entities, map columns & preview validation safely",
  },
  cleaning: {
    title: "Configurable Data Cleaning",
    subtitle: "Preview rule impacts safely, manage approvals, inspect logs & quarantined rows",
  },
  insights: {
    title: "Daily Business Insights",
    subtitle: "Deterministic trends, anomalies, segment performance & downloadable daily reports",
  },
  datasets: {
    title: "Dataset Explorer",
    subtitle: "Inspect schemas, sensitive column masking & paginated clean dataset records",
  },
  charts: {
    title: "Interactive Chart Builder",
    subtitle: "Build, preview, save, edit & pin database-driven charts using safe parameterized queries",
  },
  users: {
    title: "User Management & Account Security",
    subtitle: "Change your password or manage RBAC roles, account status, and session invalidation",
  },
};

const BI_VIEWS = new Set(["bi-overview", "ingestion", "cleaning", "insights", "datasets", "charts", "users"]);
const ECOM_VIEWS = new Set(["ecom-executive"]);

const state = {
  activeView: "overview",
  isLoading: false,
  runs: {
    status: "",
    dataset: "",
    schema: "",
    start_date: "",
    end_date: "",
    sort_by: "started_at",
    sort_order: "desc",
    page: 1,
  },
  failures: { dataset: "", category: "", start_date: "", end_date: "", page: 1 },
  jobs: { status: "", dataset: "", start_date: "", end_date: "", page: 1 },
  notifications: { severity: "", status: "", event_type: "", start_date: "", end_date: "", page: 1 },
  quality: { dataset: "", granularity: "daily" },
  intelligence: { dataset: "", schema: "", severity: "", page: 1 },
  recommendations: { schema: "", severity: "", risk_level: "", page: 1 },
  approvals: { recStatus: "", planStatus: "", recPage: 1, planPage: 1 },
  executions: { status: "", dataset: "", page: 1 },
  storage: { artifact_type: "", artifact_status: "", integrity_status: "", registered: "", page: 1 },
  biOverview: { datasetId: "", dateFrom: "", dateTo: "", notice: null },
  biIngestion: {
    lastResult: null,
    notice: null,
    ecomQueuedFiles: [],
    ecomUploadProgress: 0,
    ecomUploading: false,
    ecomStageResult: null,
    ecomActiveFileId: "",
    ecomErrorsPage: 1,
    ecomErrorStage: "",
    ecomErrorRows: null,
  },
  biCleaning: { batchId: "", datasetId: "", preview: null, notice: null },
  biInsights: { batchId: "", severity: "", ecomGranularity: "daily", ecomCurrency: "", ecomReportId: "", ecomCompareA: "", ecomCompareB: "", ecomComparison: null, notice: null },
  ecomExec: { currency: "", dateFrom: "", dateTo: "", category: "", salesChannel: "", region: "", paymentMethod: "", tab: "overview", notice: null },
  biDatasets: { datasetId: "", page: 1, includeSensitive: false },
  biChartBuilder: {
    editingChartId: null,
    sourceKind: "uploaded_dataset",
    canonicalMetricId: "",
    defaultCurrency: "INR",
    datasetId: "",
    title: "",
    description: "",
    chartType: "bar",
    aggregation: "COUNT",
    xField: "",
    yField: "",
    groupByField: "",
    dateField: "",
    dateFrom: "",
    dateTo: "",
    filterCol: "",
    filterOp: "eq",
    filterVal: "",
    pinToDashboard: true,
    previewResult: null,
    notice: null,
  },
  userMgmt: { page: 1, notice: null },
};

const elMain = document.getElementById("main-content");
const elTitle = document.getElementById("page-title");
const elSubtitle = document.getElementById("page-subtitle");
const elDatePill = document.getElementById("current-date-pill");
const elApiPill = document.getElementById("api-status-pill");
const elLastUpdated = document.getElementById("last-updated-text");
const elAuthNotice = document.getElementById("view-auth-notice");
const elRefreshBtn = document.getElementById("refresh-btn");
const elRefreshSpinner = document.getElementById("refresh-spinner");
const elAuthBtn = document.getElementById("auth-btn");
const elAuthLabel = document.getElementById("auth-label");
const elLogoutBtn = document.getElementById("logout-btn");

const elSidebar = document.getElementById("sidebar");
const elSidebarBackdrop = document.getElementById("sidebar-backdrop");
const elTooltip = document.getElementById("chart-tooltip");

const elDrawer = document.getElementById("detail-drawer");
const elDrawerBackdrop = document.getElementById("detail-drawer-backdrop");
const elDrawerTitle = document.getElementById("drawer-title");
const elDrawerBody = document.getElementById("drawer-body");

const elAuthModal = document.getElementById("auth-modal");
const elAuthModalBackdrop = document.getElementById("auth-modal-backdrop");
const elLoginForm = document.getElementById("login-form");
const elLoginUsername = document.getElementById("login-username");
const elLoginPassword = document.getElementById("login-password");
const elTogglePasswordBtn = document.getElementById("toggle-password-btn");
const elLoginSubmitBtn = document.getElementById("login-submit-btn");
const elLoginSpinner = document.getElementById("login-spinner");
const elLoginSubmitLabel = document.getElementById("login-submit-label");
const elAuthForm = document.getElementById("auth-form");
const elJwtInput = document.getElementById("jwt-input");
const elJwtFallbackPanel = document.getElementById("jwt-fallback-panel");
const elAuthError = document.getElementById("auth-form-error");

function updateHeaderDate() {
  if (elDatePill) {
    elDatePill.textContent = new Date().toLocaleDateString(undefined, {
      weekday: "short",
      year: "numeric",
      month: "short",
      day: "numeric",
    });
  }
}

function updateAuthIndicator() {
  const id = getSessionIdentity();
  if (id && id.authenticated) {
    const label = [id.username || id.sub || "Authenticated", id.role || "user"].join(" · ");
    elAuthLabel.textContent = label;
    elLogoutBtn?.classList.remove("hidden");
    elAuthNotice.textContent = `Signed in as ${id.username || id.sub || "user"} (${id.role || "user"}) — Role-scoped session active`;
    elAuthNotice.classList.remove("hidden");
  } else {
    elAuthLabel.textContent = "Sign In";
    elLogoutBtn?.classList.add("hidden");
    elAuthNotice.textContent = "Public telemetry active — Sign in with your account for Governance & Staging views";
    elAuthNotice.classList.remove("hidden");
  }
}

function updateApiHealthPill(health) {
  if (!health) return;
  elApiPill.className = "status-pill";
  if (health.apiUp && health.dbState === "connected") {
    elApiPill.classList.add("status-ok");
    elApiPill.textContent = "API & DB Connected";
  } else if (health.apiUp) {
    elApiPill.classList.add("status-warn");
    elApiPill.textContent = "API Online · DB Check Unavailable";
  } else {
    elApiPill.classList.add("status-err");
    elApiPill.textContent = "Backend Unreachable";
  }
}

function openDrawer(title, htmlContent) {
  elDrawerTitle.textContent = title;
  elDrawerBody.innerHTML = htmlContent;
  elDrawer.classList.remove("hidden");
  elDrawerBackdrop.classList.remove("hidden");
}

function closeDrawer() {
  elDrawer.classList.add("hidden");
  elDrawerBackdrop.classList.add("hidden");
}

function resetPasswordVisibility() {
  if (!elLoginPassword || !elTogglePasswordBtn) return;
  elLoginPassword.type = "password";
  elTogglePasswordBtn.textContent = "Show";
  elTogglePasswordBtn.setAttribute("aria-label", "Show password");
  elTogglePasswordBtn.setAttribute("aria-pressed", "false");
}

function setLoginSubmitting(submitting) {
  if (!elLoginSubmitBtn) return;
  elLoginSubmitBtn.disabled = submitting;
  if (elLoginUsername) elLoginUsername.disabled = submitting;
  if (elLoginPassword) elLoginPassword.disabled = submitting;
  elLoginSpinner?.classList.toggle("hidden", !submitting);
  if (elLoginSubmitLabel) {
    elLoginSubmitLabel.textContent = submitting ? "Signing in..." : "Sign In";
  }
}

function openAuthModal() {
  elAuthError.textContent = "";
  elAuthError.classList.add("hidden");
  if (elLoginPassword) elLoginPassword.value = "";
  if (elJwtInput) elJwtInput.value = "";
  if (elJwtFallbackPanel) elJwtFallbackPanel.open = false;
  resetPasswordVisibility();
  setLoginSubmitting(false);
  elAuthModal.classList.remove("hidden");
  elAuthModalBackdrop.classList.remove("hidden");
  elLoginUsername?.focus();
}

function closeAuthModal() {
  if (elLoginPassword) elLoginPassword.value = "";
  resetPasswordVisibility();
  setLoginSubmitting(false);
  elAuthModal.classList.add("hidden");
  elAuthModalBackdrop.classList.add("hidden");
}

function closeSidebar() {
  elSidebar.classList.remove("open");
  elSidebarBackdrop.classList.add("hidden");
}

let _renderSeq = 0;

async function renderCurrentView() {
  const seq = ++_renderSeq;
  const targetView = state.activeView;
  state.isLoading = true;
  elRefreshBtn.disabled = true;
  elRefreshSpinner.classList.remove("hidden");

  const meta = VIEW_META[targetView] || VIEW_META.overview;
  elTitle.textContent = meta.title;
  elSubtitle.textContent = meta.subtitle;
  elMain.innerHTML = renderLoadingSkeleton();

  try {
    let result;
    switch (targetView) {
      case "overview":
        result = await renderOverviewView();
        if (result.health) updateApiHealthPill(result.health);
        break;
      case "runs":
        result = await renderRunsView(state);
        break;
      case "failures":
        result = await renderFailuresView(state);
        break;
      case "jobs":
        result = await renderJobsView(state);
        break;
      case "notifications":
        result = await renderNotificationsView(state);
        break;
      case "quality":
        result = await renderQualityView(state);
        break;
      case "intelligence":
        result = await renderIntelligenceView(state);
        break;
      case "recommendations":
        result = await renderRecommendationsView(state);
        break;
      case "approvals":
        result = await renderApprovalsView(state);
        break;
      case "remediation":
        result = await renderRemediationView();
        break;
      case "executions":
        result = await renderExecutionsView(state);
        break;
      case "storage":
        result = await renderStorageView(state);
        break;
      case "ecom-executive":
        result = await renderEcomExecutiveView(state);
        break;
      case "bi-overview":
        result = await renderBIOverviewView(state);
        break;
      case "ingestion":
        result = await renderIngestionView(state);
        break;
      case "cleaning":
        result = await renderCleaningView(state);
        break;
      case "insights":
        result = await renderDailyInsightsView(state);
        break;
      case "datasets":
        result = await renderDatasetExplorerView(state);
        break;
      case "charts":
        result = await renderChartBuilderView(state);
        break;
      case "users":
        result = await renderUserManagementView(state);
        break;
      default:
        result = await renderOverviewView();
    }
    if (seq !== _renderSeq) return;
    elMain.innerHTML = result.html;
    elLastUpdated.textContent = `Last refreshed: ${new Date().toLocaleTimeString()}`;
    if (BI_VIEWS.has(targetView)) {
      attachBIViewHandlers(targetView, state, {
        rerender: renderCurrentView,
        navigateTo: navigateToView,
        onAuthChanged: updateAuthIndicator,
      });
    } else if (ECOM_VIEWS.has(targetView)) {
      attachEcomViewHandlers(targetView, state, {
        rerender: renderCurrentView,
        navigateTo: navigateToView,
      });
    }

    // Refresh health pill silently when not on overview
    if (targetView !== "overview") {
      const [h, d] = await Promise.all([apiGet("/health"), apiGet("/health/db")]);
      if (seq !== _renderSeq) return;
      updateApiHealthPill({
        apiUp: Boolean(h.ok),
        dbState: d.ok && d.data?.status === "connected" ? "connected" : "unavailable",
      });
    }
  } catch (err) {
    if (seq !== _renderSeq) return;
    elMain.innerHTML = renderErrorBoundary(err?.message || "Unexpected error loading dashboard view.");
  } finally {
    if (seq === _renderSeq) {
      state.isLoading = false;
      elRefreshBtn.disabled = false;
      elRefreshSpinner.classList.add("hidden");
    }
  }
}

function navigateToView(viewName) {
  document.querySelectorAll(".nav-item").forEach((n) => {
    n.classList.toggle("active", n.dataset.view === viewName);
  });
  state.activeView = viewName;
  closeSidebar();
  renderCurrentView();
}

async function handleInspectAction(btn) {
  const jsonCard = (label, res) => {
    if (!res.ok) {
      return `<div class="state-box error">${escapeHtml(res.message)}</div>`;
    }
    return `<div><div class="field-label" style="margin-bottom:6px;">${escapeHtml(label)}</div><pre class="json-pre">${escapeHtml(JSON.stringify(res.data, null, 2))}</pre></div>`;
  };

  if (btn.dataset.inspectRun) {
    openDrawer(`Run Details: ${btn.dataset.inspectRun}`, renderLoadingSkeleton());
    const res = hasSessionToken()
      ? await apiGet(`/dataops/monitoring/runs/${encodeURIComponent(btn.dataset.inspectRun)}`, null, { requiresAuth: true })
      : await apiGet(`/dataops/history/${encodeURIComponent(btn.dataset.inspectRun)}`, null, { requiresAuth: true });
    openDrawer(`Run Details: ${btn.dataset.inspectRun}`, renderRunDetailInspectorHtml(res));
  } else if (btn.dataset.inspectJob) {
    openDrawer(`Job Details: ${btn.dataset.inspectJob}`, renderLoadingSkeleton());
    const res = await apiGet(`/dataops/jobs/${encodeURIComponent(btn.dataset.inspectJob)}`, null, { requiresAuth: true });
    openDrawer(`Job Details: ${btn.dataset.inspectJob}`, renderJobDetailInspectorHtml(res));
  } else if (btn.dataset.inspectSchedule) {
    openDrawer(`Schedule Details: ${btn.dataset.inspectSchedule}`, renderLoadingSkeleton());
    const res = await apiGet(`/dataops/schedules/${encodeURIComponent(btn.dataset.inspectSchedule)}`, null, { requiresAuth: true });
    openDrawer(`Schedule Details: ${btn.dataset.inspectSchedule}`, jsonCard("Schedule & Recent Executions", res));
  } else if (btn.dataset.inspectNotification) {
    openDrawer(`Alert Details: ${btn.dataset.inspectNotification}`, renderLoadingSkeleton());
    const res = await apiGet(`/dataops/notifications/${encodeURIComponent(btn.dataset.inspectNotification)}`, null, { requiresAuth: true });
    openDrawer(`Alert Details: ${btn.dataset.inspectNotification}`, renderNotificationDetailInspectorHtml(res));
  } else if (btn.dataset.inspectArtifact) {
    openDrawer(`Artifact Details: ${btn.dataset.inspectArtifact}`, renderLoadingSkeleton());
    const res = await apiGet(`/dataops/storage/artifacts/${encodeURIComponent(btn.dataset.inspectArtifact)}`, null, { requiresAuth: true });
    openDrawer(`Artifact Details: ${btn.dataset.inspectArtifact}`, renderArtifactDetailInspectorHtml(res));
  } else if (btn.dataset.inspectIntel) {
    openDrawer(`Run Intelligence: ${btn.dataset.inspectIntel}`, renderLoadingSkeleton());
    const res = await apiGet(`/dataops/intelligence/${encodeURIComponent(btn.dataset.inspectIntel)}`, null, { requiresAuth: true });
    openDrawer(`Run Intelligence: ${btn.dataset.inspectIntel}`, jsonCard("Intelligence Report", res));
  } else if (btn.dataset.inspectRecApproval) {
    openDrawer(`Phase 7.4 Approval: ${btn.dataset.inspectRecApproval}`, renderLoadingSkeleton());
    const res = await apiGet(`/dataops/approvals/${encodeURIComponent(btn.dataset.inspectRecApproval)}`, null, { requiresAuth: true });
    openDrawer(`Phase 7.4 Approval: ${btn.dataset.inspectRecApproval}`, jsonCard("Approval & Audit History", res));
  } else if (btn.dataset.inspectPlanApproval) {
    openDrawer(`Phase 8.4 Proposal: ${btn.dataset.inspectPlanApproval}`, renderLoadingSkeleton());
    const res = await apiGet(`/dataops/remediation-approvals/${encodeURIComponent(btn.dataset.inspectPlanApproval)}`, null, { requiresAuth: true });
    openDrawer(`Phase 8.4 Proposal: ${btn.dataset.inspectPlanApproval}`, jsonCard("Plan, Preview, Validation & Fingerprints", res));
  } else if (btn.dataset.inspectPlan) {
    openDrawer(`Phase 8.1 Remediation Plan`, renderLoadingSkeleton());
    const res = await apiGet(`/dataops/remediation-plans/${encodeURIComponent(btn.dataset.inspectPlan)}`, null, { requiresAuth: true });
    openDrawer(`Phase 8.1 Remediation Plan: ${btn.dataset.inspectPlan}`, jsonCard("Generated Remediation Plan (Non-Executable)", res));
  } else if (btn.dataset.inspectExecDiff) {
    openDrawer(`Source vs Staging Diff: ${btn.dataset.inspectExecDiff}`, renderLoadingSkeleton());
    const res = await apiGet(`/dataops/remediation-executions/${encodeURIComponent(btn.dataset.inspectExecDiff)}/diff`, null, { requiresAuth: true });
    openDrawer(`Source vs Staging Diff: ${btn.dataset.inspectExecDiff}`, jsonCard("Verified Artifact Diff", res));
  } else if (btn.dataset.inspectExecRecovery) {
    openDrawer(`Recovery State: ${btn.dataset.inspectExecRecovery}`, renderLoadingSkeleton());
    const res = await apiGet(`/dataops/remediation-executions/${encodeURIComponent(btn.dataset.inspectExecRecovery)}/recovery`, null, { requiresAuth: true });
    openDrawer(`Recovery Inspection (Read-Only): ${btn.dataset.inspectExecRecovery}`, jsonCard("Filesystem vs DB State", res));
  } else if (btn.dataset.inspectExecAudit) {
    openDrawer(`Complete Execution Audit: ${btn.dataset.inspectExecAudit}`, renderLoadingSkeleton());
    const res = await apiGet(`/dataops/remediation-executions/${encodeURIComponent(btn.dataset.inspectExecAudit)}/audit`, null, { requiresAuth: true });
    openDrawer(`Complete Audit Trail: ${btn.dataset.inspectExecAudit}`, jsonCard("Execution & Lifecycle Audits", res));
  }
}

document.addEventListener("click", (event) => {
  const navBtn = event.target.closest(".nav-item[data-view]");
  if (navBtn) {
    document.querySelectorAll(".nav-item").forEach((n) => n.classList.remove("active"));
    navBtn.classList.add("active");
    state.activeView = navBtn.dataset.view;
    closeSidebar();
    renderCurrentView();
    return;
  }

  const pageBtn = event.target.closest("button[data-page-target]");
  if (pageBtn && !pageBtn.disabled) {
    const view = pageBtn.dataset.pageTarget;
    const nextPage = Math.max(1, Number(pageBtn.dataset.page || 1));
    if (state[view]) {
      state[view].page = nextPage;
      renderCurrentView();
    }
    return;
  }

  const inspectBtn = event.target.closest(
    "button[data-inspect-run],button[data-inspect-job],button[data-inspect-schedule],button[data-inspect-notification],button[data-inspect-artifact],button[data-inspect-intel],button[data-inspect-rec-approval],button[data-inspect-plan-approval],button[data-inspect-plan],button[data-inspect-exec-diff],button[data-inspect-exec-recovery],button[data-inspect-exec-audit]"
  );
  if (inspectBtn) {
    handleInspectAction(inspectBtn);
    return;
  }

  const notifActionBtn = event.target.closest("button[data-notif-action][data-notif-id]");
  if (notifActionBtn) {
    const action = notifActionBtn.dataset.notifAction;
    const id = notifActionBtn.dataset.notifId;
    apiRequest("POST", `/dataops/notifications/${encodeURIComponent(id)}/${encodeURIComponent(action)}`, {}).then((res) => {
      if (!res.ok) {
        openDrawer("Notification Action Failed", `<div class="state-box error">${escapeHtml(res.message)}</div>`);
      } else {
        renderCurrentView();
      }
    });
    return;
  }

  const toggleRuleBtn = event.target.closest("button[data-toggle-rule]");
  if (toggleRuleBtn) {
    const ruleId = toggleRuleBtn.dataset.toggleRule;
    const currentlyEnabled = toggleRuleBtn.dataset.ruleEnabled === "true";
    apiRequest("PATCH", `/dataops/alert-rules/${encodeURIComponent(ruleId)}`, { enabled: !currentlyEnabled }).then((res) => {
      if (!res.ok) {
        openDrawer("Rule Update Failed", `<div class="state-box error">${escapeHtml(res.message)}</div>`);
      } else {
        renderCurrentView();
      }
    });
    return;
  }

  const verifyArtBtn = event.target.closest("button[data-verify-artifact]");
  if (verifyArtBtn) {
    const artId = verifyArtBtn.dataset.verifyArtifact;
    apiRequest("POST", "/dataops/storage/integrity-check", { artifact_id: artId, limit: 1 }).then((res) => {
      if (!res.ok) {
        openDrawer("Integrity Verification Failed", `<div class="state-box error">${escapeHtml(res.message)}</div>`);
      } else {
        renderCurrentView();
      }
    });
    return;
  }

  const togglePolicyBtn = event.target.closest("button[data-toggle-policy]");
  if (togglePolicyBtn) {
    const policyId = togglePolicyBtn.dataset.togglePolicy;
    const currentlyEnabled = togglePolicyBtn.dataset.policyEnabled === "true";
    apiRequest("PATCH", `/dataops/storage/retention-policies/${encodeURIComponent(policyId)}`, { enabled: !currentlyEnabled }).then((res) => {
      if (!res.ok) {
        openDrawer("Policy Update Failed", `<div class="state-box error">${escapeHtml(res.message)}</div>`);
      } else {
        renderCurrentView();
      }
    });
    return;
  }

  if (event.target.id === "runs-apply-btn") {
    state.runs.dataset = document.getElementById("runs-dataset-filter")?.value || "";
    state.runs.schema = document.getElementById("runs-schema-filter")?.value || "";
    state.runs.status = document.getElementById("runs-status-filter")?.value || "";
    state.runs.start_date = document.getElementById("runs-start-date-filter")?.value || "";
    state.runs.end_date = document.getElementById("runs-end-date-filter")?.value || "";
    state.runs.sort_by = document.getElementById("runs-sort-by")?.value || "started_at";
    state.runs.sort_order = document.getElementById("runs-sort-order")?.value || "desc";
    state.runs.page = 1;
    renderCurrentView();
  } else if (event.target.id === "failures-apply-btn") {
    state.failures.dataset = document.getElementById("failures-dataset-filter")?.value || "";
    state.failures.category = document.getElementById("failures-category-filter")?.value || "";
    state.failures.start_date = document.getElementById("failures-start-date")?.value || "";
    state.failures.end_date = document.getElementById("failures-end-date")?.value || "";
    state.failures.page = 1;
    renderCurrentView();
  } else if (event.target.id === "jobs-apply-btn") {
    state.jobs.dataset = document.getElementById("jobs-dataset-filter")?.value || "";
    state.jobs.status = document.getElementById("jobs-status-filter")?.value || "";
    state.jobs.start_date = document.getElementById("jobs-start-date")?.value || "";
    state.jobs.end_date = document.getElementById("jobs-end-date")?.value || "";
    state.jobs.page = 1;
    renderCurrentView();
  } else if (event.target.id === "notif-apply-btn") {
    state.notifications.severity = document.getElementById("notif-severity-filter")?.value || "";
    state.notifications.status = document.getElementById("notif-status-filter")?.value || "";
    state.notifications.event_type = document.getElementById("notif-event-filter")?.value || "";
    state.notifications.start_date = document.getElementById("notif-start-date")?.value || "";
    state.notifications.end_date = document.getElementById("notif-end-date")?.value || "";
    state.notifications.page = 1;
    renderCurrentView();
  } else if (event.target.id === "quality-apply-btn") {
    state.quality.dataset = document.getElementById("quality-dataset-filter")?.value || "";
    state.quality.granularity = document.getElementById("quality-granularity-filter")?.value || "daily";
    renderCurrentView();
  } else if (event.target.id === "intel-apply-btn") {
    state.intelligence.dataset = document.getElementById("intel-dataset-filter")?.value || "";
    state.intelligence.schema = document.getElementById("intel-schema-filter")?.value || "";
    state.intelligence.severity = document.getElementById("intel-severity-filter")?.value || "";
    state.intelligence.page = 1;
    renderCurrentView();
  } else if (event.target.id === "rec-apply-btn") {
    state.recommendations.schema = document.getElementById("rec-schema-filter")?.value || "";
    state.recommendations.severity = document.getElementById("rec-sev-filter")?.value || "";
    state.recommendations.risk_level = document.getElementById("rec-risk-filter")?.value || "";
    state.recommendations.page = 1;
    renderCurrentView();
  } else if (event.target.id === "apr-rec-apply" || event.target.id === "apr-plan-apply") {
    state.approvals.recStatus = document.getElementById("apr-rec-status")?.value || "";
    state.approvals.planStatus = document.getElementById("apr-plan-status")?.value || "";
    renderCurrentView();
  } else if (event.target.id === "exec-apply-btn") {
    state.executions.dataset = document.getElementById("exec-dataset-filter")?.value || "";
    state.executions.status = document.getElementById("exec-status-filter")?.value || "";
    state.executions.page = 1;
    renderCurrentView();
  } else if (event.target.id === "storage-apply-btn") {
    state.storage.artifact_type = document.getElementById("storage-type-filter")?.value || "";
    state.storage.artifact_status = document.getElementById("storage-status-filter")?.value || "";
    state.storage.registered = document.getElementById("storage-registered-filter")?.value || "";
    state.storage.page = 1;
    renderCurrentView();
  }
});

// Interactive Chart Tooltips
document.addEventListener("mousemove", (event) => {
  const target = event.target.closest("[data-tooltip]");
  if (!target) {
    elTooltip.classList.add("hidden");
    return;
  }
  elTooltip.textContent = target.dataset.tooltip || "";
  elTooltip.style.left = `${Math.min(window.innerWidth - 270, event.clientX + 14)}px`;
  elTooltip.style.top = `${Math.max(10, event.clientY - 32)}px`;
  elTooltip.classList.remove("hidden");
});

document.getElementById("sidebar-open-btn").addEventListener("click", () => {
  elSidebar.classList.add("open");
  elSidebarBackdrop.classList.remove("hidden");
});
document.getElementById("sidebar-close-btn").addEventListener("click", closeSidebar);
elSidebarBackdrop.addEventListener("click", closeSidebar);
document.getElementById("drawer-close-btn").addEventListener("click", closeDrawer);
elDrawerBackdrop.addEventListener("click", closeDrawer);

elRefreshBtn.addEventListener("click", () => renderCurrentView());
elAuthBtn.addEventListener("click", openAuthModal);
document.getElementById("auth-modal-close").addEventListener("click", closeAuthModal);
document.getElementById("auth-cancel-btn")?.addEventListener("click", closeAuthModal);
elAuthModalBackdrop.addEventListener("click", closeAuthModal);

elTogglePasswordBtn?.addEventListener("click", () => {
  if (!elLoginPassword) return;
  const showing = elLoginPassword.type === "text";
  elLoginPassword.type = showing ? "password" : "text";
  elTogglePasswordBtn.textContent = showing ? "Show" : "Hide";
  elTogglePasswordBtn.setAttribute("aria-label", showing ? "Show password" : "Hide password");
  elTogglePasswordBtn.setAttribute("aria-pressed", showing ? "false" : "true");
});

async function handleLogout() {
  const res = await logoutSession();
  closeDrawer();
  if (elLoginUsername) elLoginUsername.value = "";
  if (elLoginPassword) elLoginPassword.value = "";
  resetPasswordVisibility();
  updateAuthIndicator();
  if (res && res.token_revoked_server_side === false && res.status !== 200 && elAuthNotice) {
    elAuthNotice.textContent =
      res.message ||
      "Signed out locally, but server-side token revocation could not be confirmed (503).";
    elAuthNotice.classList.remove("hidden");
  }
  closeAuthModal();
  await renderCurrentView();
}

elLogoutBtn?.addEventListener("click", handleLogout);

document.getElementById("auth-clear-btn").addEventListener("click", handleLogout);

elLoginForm?.addEventListener("submit", async (event) => {
  event.preventDefault();
  elAuthError.textContent = "";
  elAuthError.classList.add("hidden");
  const usernameOrEmail = elLoginUsername ? elLoginUsername.value.trim() : "";
  const password = elLoginPassword ? elLoginPassword.value : "";

  if (!usernameOrEmail) {
    elAuthError.textContent = "Please enter your username or email address.";
    elAuthError.classList.remove("hidden");
    elLoginUsername?.focus();
    return;
  }
  if (!password) {
    elAuthError.textContent = "Please enter your password.";
    elAuthError.classList.remove("hidden");
    elLoginPassword?.focus();
    return;
  }

  setLoginSubmitting(true);
  try {
    const res = await loginWithCredentials(usernameOrEmail, password);
    if (!res.ok) {
      if (elLoginPassword) elLoginPassword.value = "";
      elAuthError.textContent = res.message || "Invalid username/email or password.";
      elAuthError.classList.remove("hidden");
      return;
    }
    if (elLoginUsername) elLoginUsername.value = "";
    if (elLoginPassword) elLoginPassword.value = "";
    updateAuthIndicator();
    closeAuthModal();
    await renderCurrentView();
  } finally {
    setLoginSubmitting(false);
  }
});

elAuthForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  elAuthError.textContent = "";
  elAuthError.classList.add("hidden");
  try {
    setSessionToken(elJwtInput.value);
    updateAuthIndicator();
    closeAuthModal();
    await renderCurrentView();
  } catch (err) {
    elAuthError.textContent = err?.message || "Invalid JWT token.";
    elAuthError.classList.remove("hidden");
  }
});

updateHeaderDate();
updateAuthIndicator();
renderCurrentView();
