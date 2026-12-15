import {
  apiDownload,
  apiGet,
  apiPost,
  apiUpload,
  escapeHtml,
  getSessionIdentity,
} from "./apiClient.js";
import {
  renderBIChart,
  renderBiAreaOrLineChart,
  renderBiPieOrDonut,
  renderEmptyChart,
  renderHorizontalBarChart,
} from "./charts.js";
import { renderErrorBoundary } from "./views.js";

const SHIPMENT_BUCKET_ORDER = [
  ["delivered_on_time", "S8: Delivered On-Time"],
  ["delivered_late", "S9: Delivered Late"],
  ["overdue_undelivered", "S10: Overdue Undelivered"],
  ["in_transit_within_eta", "S12: In-Transit Within ETA"],
  ["exception_within_eta", "S11: Exception Within ETA"],
  ["delivered_missing_eta", "S6: Delivered (Missing ETA)"],
  ["undelivered_missing_eta", "S7: Undelivered (Missing ETA)"],
  ["lost_breach", "S1: Lost (SLA Breach)"],
  ["returned_undelivered", "S5: Returned Undelivered"],
  ["cancelled_clean", "S4: Cancelled Clean"],
  ["conflicting_or_invalid_data", "S2: Conflicting / Invalid Data"],
  ["unknown_or_unrecognized_status", "S3: Unknown / Unrecognized Status"],
];

const ORDER_SLA_BUCKET_ORDER = [
  ["delivered_complete_on_time", "O14: Delivered Complete On-Time"],
  ["all_delivered_late", "O10: All Delivered Late"],
  ["all_in_transit_within_eta", "O13: All In-Transit Within ETA"],
  ["partial_delivery_in_progress", "O8: Partial Delivery In-Progress"],
  ["partial_delivery_breached", "O6: Partial Delivery Breached"],
  ["partial_delivery_missing_eta", "O7: Partial Delivery Missing ETA"],
  ["all_undelivered_breached", "O9: All Undelivered Breached"],
  ["undelivered_at_risk_within_eta", "O12: Undelivered At-Risk Within ETA"],
  ["unmeasured_missing_eta", "O11: Unmeasured Missing ETA"],
  ["unshipped_within_dispatch_sla", "O2: Unshipped Within Dispatch SLA"],
  ["unshipped_overdue", "O1: Unshipped Overdue Dispatch SLA"],
  ["order_has_lost_shipment", "O4: Order Has Lost Shipment"],
  ["all_shipments_cancelled", "O3: All Shipments Cancelled"],
  ["order_conflicting_invalid_or_unknown", "O5: Conflicting / Invalid / Unknown"],
];

function _fmtMoney(val, cur) {
  if (val === null || val === undefined || val === "") {
    return '<span class="badge badge-neutral">N/A</span>';
  }
  const n = Number(val);
  if (!Number.isFinite(n)) return `<span class="badge badge-neutral">${escapeHtml(String(val))}</span>`;
  const formatted = `${n.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}${cur ? " " + escapeHtml(cur) : ""}`;
  return n < 0
    ? `<span class="badge badge-danger" title="Signed negative financial value preserved">${formatted}</span>`
    : `<span class="mono">${formatted}</span>`;
}

function _fmtRateRatio(ratio) {
  if (ratio === null || ratio === undefined || ratio === "") {
    return '<span class="badge badge-neutral">N/A</span>';
  }
  const n = Number(ratio);
  if (!Number.isFinite(n)) return '<span class="badge badge-neutral">N/A</span>';
  return `${(n * 100).toFixed(2)}%`;
}

function _fmtPct(val, { signed = false } = {}) {
  if (val === null || val === undefined || val === "") {
    return '<span class="badge badge-neutral">N/A</span>';
  }
  const n = Number(val);
  if (!Number.isFinite(n)) return '<span class="badge badge-neutral">N/A</span>';
  const sign = signed && n > 0 ? "+" : "";
  return `${sign}${n.toFixed(2)}%`;
}

function _fmtInt(val) {
  if (val === null || val === undefined || val === "") {
    return '<span class="badge badge-neutral">N/A</span>';
  }
  const n = Number(val);
  return Number.isFinite(n) ? n.toLocaleString() : '<span class="badge badge-neutral">N/A</span>';
}

function _fmtDate(val) {
  if (!val) return "N/A";
  const d = new Date(val);
  if (Number.isNaN(d.getTime())) return escapeHtml(String(val));
  return escapeHtml(d.toISOString().replace("T", " ").slice(0, 19) + " UTC");
}

function _statusBadge(status) {
  const s = String(status || "unknown").toLowerCase();
  let cls = "neutral";
  if (["completed", "healthy", "active", "archived", "committed", "fully_covered", "fully_covered_zero_refunds", "ok", "exact_4_writer", "sqlite_local"].includes(s)) {
    cls = "success";
  } else if (["validated", "warning", "escalate_bulk", "global_serialized_bulk", "partial_historical_coverage", "incomplete_overlap", "observed_bounds_only", "retryable", "processing"].includes(s)) {
    cls = "warn";
  } else if (["failed", "critical", "fail_closed", "quarantined", "no_returns_feed", "conflicting_declarations", "rolled_back"].includes(s)) {
    cls = "danger";
  }
  return `<span class="badge badge-${cls}">${escapeHtml(s.replaceAll("_", " "))}</span>`;
}

function _renderNotice(notice) {
  if (!notice || !notice.text) return "";
  const kind = notice.kind === "error" ? "error" : notice.kind === "auth" ? "auth" : "";
  return `
    <div class="state-box ${kind}" style="text-align:left;padding:12px 16px;">
      <strong>${escapeHtml(notice.title || (notice.kind === "error" ? "Action failed" : "Status"))}:</strong>
      <span>${escapeHtml(notice.text)}</span>
      ${notice.token ? `<div style="margin-top:8px;"><strong>One-Time Confirmation Token:</strong> <code class="mono">${escapeHtml(notice.token)}</code> <span class="health-sub">(Copy into Activate input; never saved in browser storage)</span></div>` : ""}
    </div>
  `;
}

function _buildOverviewTab(ov, chartsList, cur) {
  const rec = ov.order_reconciliation || {};
  const trend = Array.isArray(ov.daily_trend) ? ov.daily_trend : [];
  const trendSeries = trend.map((d) => ({
    x: d.date,
    y: d.net_revenue !== null && d.net_revenue !== undefined ? Number(d.net_revenue) : 0,
    count: Number(d.qualifying_purchases || 0),
    group: cur,
  }));

  const cats = Array.isArray(ov.categories) ? ov.categories : [];
  const catPie = cats
    .filter((c) => c.net_revenue !== null && Number(c.net_revenue) > 0)
    .slice(0, 8)
    .map((c) => ({ x: c.category_name, y: Number(c.net_revenue), count: Number(c.orders_count || 0) }));

  const channels = Array.isArray(ov.channel_breakdown) ? ov.channel_breakdown : [];
  const chBars = channels.map((c) => ({
    label: c.sales_channel,
    value: c.net_revenue !== null ? Number(c.net_revenue) : 0,
    rows: Number(c.qualifying_purchases || 0),
  }));

  const pinnedCanonical = chartsList.filter(
    (sc) => sc.source_kind === "canonical_ecom" && sc.is_pinned_to_dashboard
  );

  const pinnedHtml = pinnedCanonical.length
    ? `
      <section>
        <h3 class="drawer-section-title" style="margin:6px 0 10px 0;">Pinned Canonical E-Commerce Charts (${pinnedCanonical.length})</h3>
        <div class="charts-grid">
          ${pinnedCanonical
            .map(
              (sc) => `
            <article class="card">
              <div class="card-header">
                <div>
                  <h4 class="card-title">${escapeHtml(sc.title)}</h4>
                  <p class="card-subtitle">${escapeHtml(sc.canonical_metric_id || "canonical")} · ${escapeHtml(sc.default_currency || cur)}</p>
                </div>
              </div>
              <div class="card-body">${renderBIChart(sc.data, 200)}</div>
            </article>`
            )
            .join("")}
        </div>
      </section>`
    : "";

  return `
    <section class="charts-grid">
      <article class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Daily Net Revenue Trajectory (IST)</h3>
            <p class="card-subtitle">${escapeHtml(ov.population_label || "Qualifying Purchases (Confirmed Order Base)")} · Currency: ${escapeHtml(cur)}</p>
          </div>
        </div>
        <div class="card-body">
          ${trendSeries.length ? renderBiAreaOrLineChart(trendSeries, { isArea: true, height: 220, yLabel: `Net (${cur})` }) : renderEmptyChart("No canonical orders in this date window.")}
        </div>
      </article>

      <article class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Category Net Revenue Share (${escapeHtml(cur)})</h3>
            <p class="card-subtitle">Top product categories under Phase 6 Qualifying Purchases</p>
          </div>
        </div>
        <div class="card-body">
          ${catPie.length ? renderBiPieOrDonut(catPie, "donut") : renderEmptyChart("No category revenue data in this window.")}
        </div>
      </article>
    </section>

    <section class="charts-grid">
      <article class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Dual-Population Order Reconciliation</h3>
            <p class="card-subtitle">Separates "${escapeHtml(ov.population_label || "Qualifying Purchases (Confirmed Order Base)")}" from "${escapeHtml(ov.phase5_population_label || "Qualifying Orders (Phase 5 Non-Cancelled)")}"</p>
          </div>
        </div>
        <div class="card-body">
          <div class="kv-grid">
            <div class="kv-item"><div class="kv-label">Total Orders (${escapeHtml(cur)})</div><div class="kv-value">${_fmtInt(rec.total_orders)}</div></div>
            <div class="kv-item"><div class="kv-label">Cancelled Orders</div><div class="kv-value">${_fmtInt(rec.cancelled_orders)}</div></div>
            <div class="kv-item"><div class="kv-label">Qualifying Orders (Phase 5 Non-Cancelled)</div><div class="kv-value">${_fmtInt(rec.qualifying_orders_phase5)}</div></div>
            <div class="kv-item"><div class="kv-label">Excluded (Order/Pay Failed / Unpaid Pending)</div><div class="kv-value">${Number(rec.order_failed_excluded || 0) + Number(rec.payment_failed_excluded || 0) + Number(rec.unpaid_pending_excluded || 0)}</div></div>
            <div class="kv-item"><div class="kv-label">Qualifying Purchases (Confirmed Order Base)</div><div class="kv-value">${_fmtInt(rec.qualifying_purchases)}</div></div>
            <div class="kv-item"><div class="kv-label">Net Retained Purchases (${escapeHtml(rec.net_retained_status || "complete")})</div><div class="kv-value">${rec.net_retained_purchases === null ? `<span class="badge badge-warn">Floor: ${_fmtInt(rec.net_retained_purchases_verified_floor)}</span>` : _fmtInt(rec.net_retained_purchases)}</div></div>
            <div class="kv-item"><div class="kv-label">Full / Partial Refund / Chargeback</div><div class="kv-value">${Number(rec.fully_refunded_purchases || 0)} / ${Number(rec.partially_refunded_purchases || 0)} / ${Number(rec.chargeback_purchases || 0)}</div></div>
            <div class="kv-item"><div class="kv-label">Refund Classification Unknown</div><div class="kv-value">${_fmtInt(rec.refund_classification_unknown)}</div></div>
          </div>
        </div>
      </article>

      <article class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Sales Channel Performance (${escapeHtml(cur)})</h3>
            <p class="card-subtitle">Qualifying Purchases &amp; Net Revenue by channel</p>
          </div>
        </div>
        <div class="card-body">
          ${chBars.length ? renderHorizontalBarChart(chBars, { labelKey: "label", valueKey: "value", secondaryKey: "rows", secondaryLabel: "orders", color: "#0284c7" }) : renderEmptyChart("No channel breakdown recorded.")}
        </div>
      </article>
    </section>

    <section class="card">
      <div class="card-header"><h3 class="card-title">Category Financial Summary (${escapeHtml(cur)})</h3></div>
      <div class="card-body table-wrap">
        <table class="data-table">
          <thead><tr><th>Category</th><th>Orders</th><th>Units Sold</th><th>Net Revenue</th><th>Total Cost</th><th>Gross Margin %</th></tr></thead>
          <tbody>
            ${
              cats.length
                ? cats
                    .map(
                      (c) => `
                  <tr>
                    <td><strong>${escapeHtml(c.category_name)}</strong></td>
                    <td>${_fmtInt(c.orders_count)}</td>
                    <td>${_fmtInt(c.units_sold)}</td>
                    <td>${_fmtMoney(c.net_revenue, cur)}</td>
                    <td>${_fmtMoney(c.total_cost, cur)}</td>
                    <td>${_fmtPct(c.margin_pct)}</td>
                  </tr>`
                    )
                    .join("")
                : '<tr><td colspan="6">No category sales recorded in this period.</td></tr>'
            }
          </tbody>
        </table>
      </div>
    </section>
    ${pinnedHtml}
  `;
}

function _buildCustomersTab(cust, cur) {
  if (!cust) return renderEmptyChart("Customer analytics unavailable.");
  const seg = cust.customer_segments || {};
  const rfm = cust.rfm_analysis || {};
  const cohorts = Array.isArray(cust.monthly_cohort_retention) ? cust.monthly_cohort_retention : [];
  const topCusts = Array.isArray(cust.top_customers) ? cust.top_customers : [];

  const maxOff = cohorts.reduce((m, r) => Math.max(m, Array.isArray(r.retention) ? r.retention.length : 0), 0);
  const cohortCols = Array.from({ length: Math.min(maxOff, 6) }, (_, i) => `<th>M+${i}</th>`).join("");
  const cohortRows = cohorts
    .map((row) => {
      const cells = Array.from({ length: Math.min(maxOff, 6) }, (_, idx) => {
        const cell = (row.retention || [])[idx];
        if (!cell) return "<td>-</td>";
        return `<td>${_fmtPct(cell.retention_pct)} <span class="health-sub">(${Number(cell.active_customers || 0)})</span></td>`;
      }).join("");
      return `<tr><td class="mono">${escapeHtml(row.cohort_month)}</td><td>${_fmtInt(row.cohort_size)}</td>${cells}</tr>`;
    })
    .join("");

  return `
    <section class="kpi-grid">
      <div class="kpi-card"><div class="kpi-label">Active Customers (Window)</div><div class="kpi-value">${_fmtInt(cust.active_customers)}</div><div class="kpi-sub">New ${Number(cust.new_customers || 0)} · Returning ${Number(cust.returning_customers || 0)}</div></div>
      <div class="kpi-card"><div class="kpi-label">Period Repeat Buyer Rate</div><div class="kpi-value">${_fmtRateRatio(cust.period_repeat_buyer_rate)}</div><div class="kpi-sub">Returning Share: ${_fmtRateRatio(cust.returning_customer_share)} · Cum Repeat: ${_fmtRateRatio(cust.cumulative_repeat_rate_to_date)}</div></div>
      <div class="kpi-card"><div class="kpi-label">Gross Customer LTV</div><div class="kpi-value">${_fmtMoney(cust.gross_customer_ltv, cur)}</div><div class="kpi-sub">Net Retained Customers: ${_fmtInt(cust.net_retained_customers)}</div></div>
      <div class="kpi-card"><div class="kpi-label">Refund-Adjusted LTV</div><div class="kpi-value">${_fmtMoney(cust.refund_adjusted_ltv, cur)}</div><div class="kpi-sub">Returns coverage: ${_statusBadge(cust.returns_coverage_status)}</div></div>
    </section>

    <section class="charts-grid">
      <article class="card">
        <div class="card-header"><h3 class="card-title">Customer Lifecycle Segments</h3></div>
        <div class="card-body">
          <div class="kv-grid">
            <div class="kv-item"><div class="kv-label">VIP Repeat (&ge;3 orders)</div><div class="kv-value">${_fmtInt(seg.vip_repeat)}</div></div>
            <div class="kv-item"><div class="kv-label">Loyal Returning</div><div class="kv-value">${_fmtInt(seg.loyal_returning)}</div></div>
            <div class="kv-item"><div class="kv-label">Multi-Order New</div><div class="kv-value">${_fmtInt(seg.multi_order_new)}</div></div>
            <div class="kv-item"><div class="kv-label">Single Purchase New</div><div class="kv-value">${_fmtInt(seg.single_purchase_new)}</div></div>
            <div class="kv-item"><div class="kv-label">At-Risk / Inactive</div><div class="kv-value">${_fmtInt(seg.at_risk_inactive)}</div></div>
            <div class="kv-item"><div class="kv-label">Avg Purchase Frequency</div><div class="kv-value">${cust.avg_purchase_frequency != null ? Number(cust.avg_purchase_frequency).toFixed(2) : '<span class="badge badge-neutral">N/A</span>'}</div></div>
          </div>
        </div>
      </article>

      <article class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">RFM Tier Distribution</h3>
            <p class="card-subtitle">Monetary complete: ${rfm.monetary_complete ? "Yes" : "Incomplete (missing net_revenue treated safely)"}</p>
          </div>
        </div>
        <div class="card-body">
          ${
            Array.isArray(rfm.tiers) && rfm.tiers.length
              ? renderHorizontalBarChart(rfm.tiers, { labelKey: "segment", valueKey: "customer_count", secondaryKey: null, color: "#6366f1" })
              : renderEmptyChart("No RFM tiers computed yet.")
          }
        </div>
      </article>
    </section>

    <section class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Monthly Cohort Retention Heatmap (IST Cohort Month)</h3>
          <p class="card-subtitle">Retention of acquired Qualifying Purchases over subsequent calendar months</p>
        </div>
      </div>
      <div class="card-body table-wrap">
        <table class="data-table">
          <thead><tr><th>Cohort Month</th><th>Acquired</th>${cohortCols}</tr></thead>
          <tbody>${cohortRows || `<tr><td colspan="${2 + Math.min(maxOff, 6)}">No cohorts formed yet.</td></tr>`}</tbody>
        </table>
      </div>
    </section>

    <section class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Top Customers (${escapeHtml(cur)})</h3>
          <p class="card-subtitle">${cust.pii_included ? "Privileged PII view unlocked" : "Masked view (customer_name/email hidden for standard roles)"}</p>
        </div>
      </div>
      <div class="card-body table-wrap">
        <table class="data-table">
          <thead><tr><th>Customer ID</th>${cust.pii_included ? "<th>Name</th><th>Email</th>" : ""}<th>Segment</th><th>Region / State</th><th>Orders</th><th>Recency (Days)</th><th>Gross Net Revenue</th></tr></thead>
          <tbody>
            ${
              topCusts.length
                ? topCusts
                    .map(
                      (c) => `
                  <tr>
                    <td class="mono">${escapeHtml(c.customer_id)}</td>
                    ${cust.pii_included ? `<td>${escapeHtml(c.customer_name || "-")}</td><td>${escapeHtml(c.customer_email || "-")}</td>` : ""}
                    <td>${escapeHtml(c.segment || "-")}</td>
                    <td>${escapeHtml([c.region, c.state].filter(Boolean).join(" / ") || "-")}</td>
                    <td>${_fmtInt(c.orders_count)}</td>
                    <td>${_fmtInt(c.recency_days)}</td>
                    <td>${_fmtMoney(c.gross_net_revenue, cur)}</td>
                  </tr>`
                    )
                    .join("")
                : `<tr><td colspan="${cust.pii_included ? 8 : 6}">No qualifying customers in selected period.</td></tr>`
            }
          </tbody>
        </table>
      </div>
    </section>
  `;
}

function _buildProductsTab(prod, cur) {
  if (!prod) return renderEmptyChart("Product & inventory analytics unavailable.");
  const items = Array.isArray(prod.items) ? prod.items : [];
  const inv = prod.inventory_summary || {};
  const lowItems = Array.isArray(inv.low_stock_items) ? inv.low_stock_items : [];
  const oosItems = Array.isArray(inv.out_of_stock_items) ? inv.out_of_stock_items : [];
  const unattrCount = Number(prod.unattributed_return_count || 0);
  const mismatchCount = Number(prod.mismatched_sku_count || 0);

  return `
    ${
      unattrCount > 0 || mismatchCount > 0
        ? `<div class="state-box error" style="text-align:left;padding:12px 16px;">
            <strong>Return Attribution Guard Active:</strong>
            ${unattrCount} order-level unattributed return(s) (${_fmtMoney(prod.unattributed_refund_amount, cur)}) and ${mismatchCount} mismatched SKU(s).
            Affected SKUs report return rate as <strong>N/A</strong> rather than inventing line-level attribution.
          </div>`
        : ""
    }

    <section class="kpi-grid">
      <div class="kpi-card"><div class="kpi-label">Active Catalog / Sold SKUs</div><div class="kpi-value">${_fmtInt(prod.active_products_catalog_count)} / ${_fmtInt(prod.products_sold_count)}</div><div class="kpi-sub">Returns coverage: ${_statusBadge(prod.returns_coverage_status)}</div></div>
      <div class="kpi-card"><div class="kpi-label">Tracked Inventory SKUs</div><div class="kpi-value">${_fmtInt(inv.total_tracked_skus)}</div><div class="kpi-sub">Available-to-Promise monitored</div></div>
      <div class="kpi-card"><div class="kpi-label">Low Stock SKUs</div><div class="kpi-value">${_fmtInt(inv.low_stock_count)}</div><div class="kpi-sub">Below reorder level</div></div>
      <div class="kpi-card"><div class="kpi-label">Out of Stock SKUs</div><div class="kpi-value">${_fmtInt(inv.out_of_stock_count)}</div><div class="kpi-sub">Zero ATP inventory</div></div>
    </section>

    <section class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">SKU Sales, Return Attribution &amp; Inventory ATP (${escapeHtml(cur)})</h3>
          <p class="card-subtitle">Line-level return rates require explicit attribution + full returns coverage</p>
        </div>
      </div>
      <div class="card-body table-wrap">
        <table class="data-table">
          <thead><tr><th>SKU / Product</th><th>Category</th><th>Units</th><th>Net Revenue</th><th>Margin %</th><th>Return Rate</th><th>Attribution</th><th>Stock / Res / ATP</th><th>Rating</th></tr></thead>
          <tbody>
            ${
              items.length
                ? items
                    .map(
                      (p) => `
                  <tr>
                    <td><strong>${escapeHtml(p.product_name || p.product_id)}</strong><div class="mono" style="font-size:11px;color:var(--text-muted);">${escapeHtml(p.sku || p.product_id)}</div></td>
                    <td>${escapeHtml(p.category_name || "Uncategorized")}</td>
                    <td>${_fmtInt(p.units_sold)}</td>
                    <td>${_fmtMoney(p.net_revenue, cur)}</td>
                    <td>${_fmtPct(p.margin_pct)}</td>
                    <td>${_fmtRateRatio(p.return_rate)}</td>
                    <td><span class="badge badge-neutral">${escapeHtml(p.return_attribution_status || "unknown")}</span></td>
                    <td class="mono">${Number(p.stock_on_hand || 0)} / ${Number(p.reserved_qty || 0)} / <strong>${Number(p.available_to_promise || 0)}</strong></td>
                    <td>${p.avg_rating != null ? `${Number(p.avg_rating).toFixed(2)} (${Number(p.review_count || 0)})` : '<span class="badge badge-neutral">N/A</span>'}</td>
                  </tr>`
                    )
                    .join("")
                : '<tr><td colspan="9">No SKU records in this period.</td></tr>'
            }
          </tbody>
        </table>
      </div>
    </section>

    <section class="charts-grid">
      <article class="card">
        <div class="card-header"><h3 class="card-title">Low-Stock Inventory Alerts (${lowItems.length})</h3></div>
        <div class="card-body table-wrap">
          <table class="data-table">
            <thead><tr><th>Product</th><th>ATP</th><th>Reorder Level</th></tr></thead>
            <tbody>
              ${
                lowItems.length
                  ? lowItems
                      .slice(0, 15)
                      .map((i) => `<tr><td>${escapeHtml(i.product_name || i.product_id)}</td><td class="mono">${Number(i.available_to_promise ?? 0)}</td><td class="mono">${Number(i.reorder_level ?? 0)}</td></tr>`)
                      .join("")
                  : '<tr><td colspan="3">No low-stock items detected.</td></tr>'
              }
            </tbody>
          </table>
        </div>
      </article>

      <article class="card">
        <div class="card-header"><h3 class="card-title">Out-of-Stock Inventory Alerts (${oosItems.length})</h3></div>
        <div class="card-body table-wrap">
          <table class="data-table">
            <thead><tr><th>Product</th><th>On Hand</th><th>Reserved</th></tr></thead>
            <tbody>
              ${
                oosItems.length
                  ? oosItems
                      .slice(0, 15)
                      .map((i) => `<tr><td>${escapeHtml(i.product_name || i.product_id)}</td><td class="mono">${Number(i.stock_on_hand ?? 0)}</td><td class="mono">${Number(i.reserved_qty ?? 0)}</td></tr>`)
                      .join("")
                  : '<tr><td colspan="3">No out-of-stock SKUs detected.</td></tr>'
              }
            </tbody>
          </table>
        </div>
      </article>
    </section>
  `;
}

function _buildGeoPaymentsTab(geo, pay, cur) {
  const byState = Array.isArray(geo?.by_region_state) ? geo.by_region_state : [];
  const methods = Array.isArray(pay?.method_breakdown) ? pay.method_breakdown : [];

  return `
    <section class="charts-grid">
      <article class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Geographic Revenue Breakdown (${escapeHtml(cur)})</h3>
            <p class="card-subtitle">Missing address orders preserved explicitly: ${Number(geo?.missing_address_orders || 0).toLocaleString()}</p>
          </div>
        </div>
        <div class="card-body table-wrap">
          <table class="data-table">
            <thead><tr><th>Region</th><th>State</th><th>Orders</th><th>Customers</th><th>Units</th><th>Net Revenue</th></tr></thead>
            <tbody>
              ${
                byState.length
                  ? byState
                      .slice(0, 30)
                      .map(
                        (r) => `
                    <tr>
                      <td>${escapeHtml(r.region)}</td>
                      <td>${escapeHtml(r.state)}</td>
                      <td>${_fmtInt(r.qualifying_purchases)}</td>
                      <td>${_fmtInt(r.unique_customers)}</td>
                      <td>${_fmtInt(r.units_sold)}</td>
                      <td>${_fmtMoney(r.net_revenue, cur)}</td>
                    </tr>`
                      )
                      .join("")
                  : '<tr><td colspan="6">No geographic records in this window.</td></tr>'
              }
            </tbody>
          </table>
        </div>
      </article>

      <article class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Payment Methods &amp; Reliability (${escapeHtml(cur)})</h3>
            <p class="card-subtitle">Total attempts: ${_fmtInt(pay?.total_payment_attempts)} · Overall Success Rate: ${_fmtRateRatio(pay?.payment_success_rate)} · Chargebacks: ${Number(pay?.chargeback_attempts || 0)}</p>
          </div>
        </div>
        <div class="card-body table-wrap">
          <table class="data-table">
            <thead><tr><th>Method</th><th>Attempts</th><th>Succeeded</th><th>Failed</th><th>Chargebacks</th><th>Success Rate</th><th>Captured</th></tr></thead>
            <tbody>
              ${
                methods.length
                  ? methods
                      .map(
                        (m) => `
                    <tr>
                      <td><strong>${escapeHtml(m.payment_method)}</strong></td>
                      <td>${_fmtInt(m.attempts)}</td>
                      <td>${_fmtInt(m.succeeded)}</td>
                      <td>${_fmtInt(m.failed)}</td>
                      <td>${_fmtInt(m.chargebacks)}</td>
                      <td>${_fmtRateRatio(m.success_rate)}</td>
                      <td>${_fmtMoney(m.captured_amount, cur)}</td>
                    </tr>`
                      )
                      .join("")
                  : '<tr><td colspan="7">No payment records in this window.</td></tr>'
              }
            </tbody>
          </table>
        </div>
      </article>
    </section>
  `;
}

function _buildSlaTab(ops) {
  if (!ops) return renderEmptyChart("Operations SLA analytics unavailable.");
  const cfg = ops.threshold_config || {};
  const sAll = ops.shipment_sla_all_currency || {};
  const sP6 = ops.shipment_sla_phase6_qualifying_purchases || {};
  const sP5 = ops.shipment_sla_phase5_qualifying_orders || {};
  const oP6 = ops.order_sla_phase6_qualifying_purchases || {};
  const oP5 = ops.order_sla_phase5_qualifying_orders || {};
  const carriers = Array.isArray(ops.carriers) ? ops.carriers : [];

  const shipRows = SHIPMENT_BUCKET_ORDER.map(
    ([k, label]) => `
    <tr>
      <td>${escapeHtml(label)}</td>
      <td class="mono">${Number((sP6.buckets || {})[k] || 0).toLocaleString()}</td>
      <td class="mono">${Number((sP5.buckets || {})[k] || 0).toLocaleString()}</td>
      <td class="mono">${Number((sAll.buckets || {})[k] || 0).toLocaleString()}</td>
    </tr>`
  ).join("");

  const orderRows = ORDER_SLA_BUCKET_ORDER.map(
    ([k, label]) => `
    <tr>
      <td>${escapeHtml(label)}</td>
      <td class="mono">${Number((oP6.buckets || {})[k] || 0).toLocaleString()}</td>
      <td class="mono">${Number((oP5.buckets || {})[k] || 0).toLocaleString()}</td>
    </tr>`
  ).join("");

  return `
    <section class="kpi-grid">
      <div class="kpi-card"><div class="kpi-label">Phase 6 Qualifying Purchases Order SLA</div><div class="kpi-value">${_fmtRateRatio(oP6.strict_resolved_order_sla_rate)}</div><div class="kpi-sub">Pop: ${Number(oP6.total_population_orders || 0)} (${escapeHtml(oP6.population_label || "Qualifying Purchases (Confirmed Order Base)")})</div></div>
      <div class="kpi-card"><div class="kpi-label">Phase 5 Non-Cancelled Order SLA</div><div class="kpi-value">${_fmtRateRatio(oP5.strict_resolved_order_sla_rate)}</div><div class="kpi-sub">Pop: ${Number(oP5.total_population_orders || 0)} (${escapeHtml(oP5.population_label || "Qualifying Orders (Phase 5 Non-Cancelled)")})</div></div>
      <div class="kpi-card"><div class="kpi-label">Shipment SLA Observability (P6)</div><div class="kpi-value">${_fmtPct(sP6.sla_observability_pct)}</div><div class="kpi-sub">Missing ETA shipments: ${Number(sP6.missing_eta_count || 0)}</div></div>
      <div class="kpi-card"><div class="kpi-label">Dispatch SLA Threshold (IST)</div><div class="kpi-value">${Number(cfg.dispatch_sla_hours || 48)}h</div><div class="kpi-sub">Source: ${escapeHtml(cfg.dispatch_sla_source || "default_fallback")} · TZ: ${escapeHtml(cfg.timezone_name || "Asia/Kolkata")}</div></div>
    </section>

    <section class="charts-grid">
      <article class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Shipment-Level SLA Buckets (S1–S12 Reconciled)</h3>
            <p class="card-subtitle">Unique shipments after normalized (order_id, tracking_number) deduplication</p>
          </div>
        </div>
        <div class="card-body table-wrap">
          <table class="data-table">
            <thead><tr><th>Bucket</th><th>Phase 6 Purchases</th><th>Phase 5 Non-Canc</th><th>All Currency</th></tr></thead>
            <tbody>
              ${shipRows}
              <tr>
                <td><strong>Total Reconciled Shipments</strong></td>
                <td class="mono"><strong>${Number(sP6.total_unique_shipments || 0)}</strong></td>
                <td class="mono"><strong>${Number(sP5.total_unique_shipments || 0)}</strong></td>
                <td class="mono"><strong>${Number(sAll.total_unique_shipments || 0)}</strong></td>
              </tr>
            </tbody>
          </table>
        </div>
      </article>

      <article class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Dual-Population Order SLA Matrix (O1–O14 Reconciled)</h3>
            <p class="card-subtitle">Conservative IST end-of-day anchors: ${Number(oP6.date_only_conservative_ist_eod_anchors || 0)}</p>
          </div>
        </div>
        <div class="card-body table-wrap">
          <table class="data-table">
            <thead><tr><th>Order SLA Bucket</th><th>Qualifying Purchases (Confirmed Order Base)</th><th>Qualifying Orders (Phase 5 Non-Cancelled)</th></tr></thead>
            <tbody>
              ${orderRows}
              <tr>
                <td><strong>Total Population Orders</strong></td>
                <td class="mono"><strong>${Number(oP6.total_population_orders || 0)}</strong></td>
                <td class="mono"><strong>${Number(oP5.total_population_orders || 0)}</strong></td>
              </tr>
            </tbody>
          </table>
        </div>
      </article>
    </section>

    <section class="card">
      <div class="card-header"><h3 class="card-title">Carrier Fulfillment Performance</h3></div>
      <div class="card-body table-wrap">
        <table class="data-table">
          <thead><tr><th>Carrier</th><th>Shipments</th><th>Resolved Due</th><th>On-Time</th><th>Late</th><th>Overdue</th><th>Lost</th><th>Missing ETA</th></tr></thead>
          <tbody>
            ${
              carriers.length
                ? carriers
                    .map(
                      (c) => `
                  <tr>
                    <td><strong>${escapeHtml(c.carrier)}</strong></td>
                    <td>${_fmtInt(c.total_shipments)}</td>
                    <td>${_fmtInt(c.resolved_due_shipments)}</td>
                    <td>${_fmtInt(c.delivered_on_time)}</td>
                    <td>${_fmtInt(c.delivered_late)}</td>
                    <td>${_fmtInt(c.overdue_undelivered)}</td>
                    <td>${_fmtInt(c.lost_breach)}</td>
                    <td>${_fmtInt(c.missing_eta)}</td>
                  </tr>`
                    )
                    .join("")
                : '<tr><td colspan="8">No carrier shipment metrics recorded.</td></tr>'
            }
          </tbody>
        </table>
      </div>
    </section>
  `;
}

function _buildOpsSyncTab(conc, syncFilesRes, snapsRes, cur, identity) {
  const plan = conc?.capacity_plan || {};
  const pressure = conc?.pg_locks_pressure || {};
  const epochs = Array.isArray(conc?.epochs) ? conc.epochs : [];
  const syncFiles = Array.isArray(syncFilesRes?.items) ? syncFilesRes.items : [];
  const snapshots = Array.isArray(snapsRes?.items) ? snapsRes.items : [];
  const isAdmin = String(identity?.role || "").toLowerCase() === "admin";

  return `
    <section class="charts-grid">
      <article class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Concurrency Lock Capacity &amp; PostgreSQL Epochs</h3>
            <p class="card-subtitle">Active lock mode: ${_statusBadge(plan.mode || "unknown")} (${escapeHtml(plan.dialect || "-")})</p>
          </div>
        </div>
        <div class="card-body">
          <div class="kv-grid" style="margin-bottom:12px;">
            <div class="kv-item"><div class="kv-label">Nominal Lock Slots</div><div class="kv-value">${plan.nominal_slots != null ? Number(plan.nominal_slots).toLocaleString() : "Unlimited (SQLite)"}</div></div>
            <div class="kv-item"><div class="kv-label">Max Concurrent Writers</div><div class="kv-value">${_fmtInt(plan.max_concurrent_writers)} (Exact Cap: ${Number(plan.effective_exact_cap ?? 0)})</div></div>
            <div class="kv-item"><div class="kv-label">Live pg_locks Pressure</div><div class="kv-value">${_statusBadge(pressure.status || "ok")} ${pressure.pressure_ratio != null ? `(${(Number(pressure.pressure_ratio) * 100).toFixed(1)}%)` : ""}</div></div>
            <div class="kv-item"><div class="kv-label">Active / Safe Target</div><div class="kv-value">${pressure.active_locks != null ? Number(pressure.active_locks).toLocaleString() : "-"} / ${plan.safe_target != null ? Number(plan.safe_target).toLocaleString() : "-"}</div></div>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>Currency</th><th>Mutation Epoch</th><th>Recalculated Epoch</th><th>State</th><th>Last Sync Run</th></tr></thead>
              <tbody>
                ${
                  epochs.length
                    ? epochs
                        .map(
                          (ep) => `
                      <tr>
                        <td><strong>${escapeHtml(ep.currency)}</strong></td>
                        <td class="mono">${Number(ep.mutation_epoch)}</td>
                        <td class="mono">${Number(ep.recalculated_epoch)}</td>
                        <td>${ep.stale_by_epoch ? '<span class="badge badge-warn">Stale</span>' : '<span class="badge badge-success">Fresh</span>'}</td>
                        <td class="mono">${escapeHtml(ep.last_sync_run_id || "-")}</td>
                      </tr>`
                        )
                        .join("")
                    : '<tr><td colspan="5">No canonical currency epochs initialized yet.</td></tr>'
                }
              </tbody>
            </table>
          </div>
        </div>
      </article>

      <article class="card">
        <div class="card-header" style="flex-wrap:wrap;gap:8px;">
          <div>
            <h3 class="card-title">Scheduled Inbox Watch &amp; Daily Orchestration</h3>
            <p class="card-subtitle">Automated folder scan, deduplicated ingestion, IST summary recalc &amp; XLSX report generation</p>
          </div>
        </div>
        <div class="card-body">
          <div class="bi-inline-form" style="margin-bottom:12px;">
            <label style="display:inline-flex;align-items:center;gap:6px;font-size:12.5px;">
              <input id="ecom-ops-hydrate" type="checkbox" checked /> Hydrate parent entities
            </label>
            <button id="ecom-ops-scan-btn" class="btn btn-secondary btn-sm" type="button">Scan Inbox Now</button>
            <button id="ecom-ops-orch-btn" class="btn btn-primary btn-sm" type="button">Run Daily E-Com Orchestration (${escapeHtml(cur)})</button>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>File</th><th>Status</th><th>Entity / Mode</th><th>Attempts</th><th>Sync Run</th><th>Action</th></tr></thead>
              <tbody>
                ${
                  syncFiles.length
                    ? syncFiles
                        .slice(0, 12)
                        .map(
                          (f) => `
                      <tr>
                        <td><strong>${escapeHtml(f.source_filename)}</strong></td>
                        <td>${_statusBadge(f.status)}</td>
                        <td>${escapeHtml(f.ingest_mode || "upsert")}</td>
                        <td>${Number(f.attempt_count || 0)}</td>
                        <td class="mono">${escapeHtml(f.last_sync_run_id || "-")}</td>
                        <td>${f.status === "RETRYABLE" || f.status === "FAILED" ? `<button class="btn btn-secondary btn-sm" type="button" data-ecom-action="retry-sync-file" data-sync-file-id="${escapeHtml(f.sync_file_id)}">Retry</button>` : "-"}</td>
                      </tr>`
                        )
                        .join("")
                    : '<tr><td colspan="6">No scheduled inbox sync files processed yet.</td></tr>'
                }
              </tbody>
            </table>
          </div>
        </div>
      </article>
    </section>

    <section class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Safe Non-Destructive Admin Full-Refresh Workflow</h3>
          <p class="card-subtitle">Prepare staged candidate &rarr; Verify epoch watermark &amp; backup &rarr; Atomic Activate or Rollback (Admin only)</p>
        </div>
      </div>
      <div class="card-body">
        ${
          isAdmin
            ? `
          <form id="ecom-full-refresh-prepare-form" class="bi-inline-form" style="margin-bottom:14px;">
            <input id="ecom-fr-files" class="input" type="file" multiple accept=".csv,.zip" />
            <input id="ecom-fr-currency" class="input" type="text" value="${escapeHtml(cur)}" maxlength="3" style="width:72px;" aria-label="Currency Scope" />
            <label style="display:inline-flex;align-items:center;gap:6px;font-size:12.5px;">
              <input id="ecom-fr-hydrate" type="checkbox" checked /> Hydrate parents
            </label>
            <button class="btn btn-primary btn-sm" type="submit">Prepare Full-Refresh Snapshot</button>
          </form>
        `
            : `<div class="state-box auth" style="margin-bottom:12px;">Admin privileges required to prepare, activate, or rollback full-refresh canonical replacements.</div>`
        }
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>Snapshot ID</th><th>Status</th><th>Active</th><th>Currency Scope</th><th>Created</th><th>Actions</th></tr></thead>
            <tbody>
              ${
                snapshots.length
                  ? snapshots
                      .map(
                        (s) => `
                    <tr>
                      <td class="mono">${escapeHtml(s.snapshot_id)}</td>
                      <td>${_statusBadge(s.status)}</td>
                      <td>${s.is_active ? '<span class="badge badge-success">ACTIVE</span>' : "No"}</td>
                      <td>${escapeHtml(s.currency_scope || "All")}</td>
                      <td>${_fmtDate(s.created_at)}</td>
                      <td style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
                        ${
                          isAdmin && s.status === "validated"
                            ? `<input id="fr-tok-${escapeHtml(s.snapshot_id)}" class="input" type="text" placeholder="Confirmation token" style="width:155px;" />
                               <button class="btn btn-primary btn-sm" type="button" data-ecom-action="activate-snapshot" data-snapshot-id="${escapeHtml(s.snapshot_id)}">Activate</button>`
                            : ""
                        }
                        ${
                          isAdmin && s.status === "active"
                            ? `<button class="btn btn-secondary btn-sm" type="button" data-ecom-action="rollback-snapshot" data-snapshot-id="${escapeHtml(s.snapshot_id)}">Rollback Backup</button>`
                            : ""
                        }
                        ${!isAdmin || (s.status !== "validated" && s.status !== "active") ? "-" : ""}
                      </td>
                    </tr>`
                      )
                      .join("")
                  : '<tr><td colspan="6">No full-refresh snapshots prepared yet.</td></tr>'
              }
            </tbody>
          </table>
        </div>
      </div>
    </section>
  `;
}

export async function renderEcomExecutiveView(state) {
  const st =
    state.ecomExec ||
    (state.ecomExec = {
      currency: "",
      dateFrom: "",
      dateTo: "",
      category: "",
      salesChannel: "",
      region: "",
      paymentMethod: "",
      tab: "overview",
      notice: null,
    });

  const filtersRes = await apiGet("/dataops/ecom/analytics/filters", null, { requiresAuth: true });
  if (!filtersRes.ok) {
    return {
      html: renderErrorBoundary(filtersRes.message || "Unable to load E-Commerce Analytics filters.", filtersRes.kind),
    };
  }
  const fData = filtersRes.data || {};
  const currencies = Array.isArray(fData.currencies) && fData.currencies.length ? fData.currencies : ["INR"];
  if (!st.currency || !currencies.includes(st.currency)) {
    st.currency = currencies[0];
  }
  const cur = st.currency;
  const baseParams = {
    currency: cur,
    date_from: st.dateFrom || undefined,
    date_to: st.dateTo || undefined,
  };
  const ovParams = {
    ...baseParams,
    category: st.category || undefined,
    sales_channel: st.salesChannel || undefined,
    region: st.region || undefined,
    payment_method: st.paymentMethod || undefined,
  };

  const tab = st.tab || "overview";
  const [ovRes, chartsRes, custRes, prodRes, geoRes, payRes, opsRes, concRes, syncFilesRes, snapsRes] = await Promise.all([
    apiGet("/dataops/ecom/analytics/overview", ovParams, { requiresAuth: true }),
    tab === "overview"
      ? apiGet("/dataops/bi/charts", { include_data: "true" }, { requiresAuth: true })
      : Promise.resolve({ ok: false }),
    tab === "customers"
      ? apiGet("/dataops/ecom/analytics/customers", baseParams, { requiresAuth: true })
      : Promise.resolve({ ok: false }),
    tab === "products"
      ? apiGet("/dataops/ecom/analytics/products", { ...baseParams, page_size: 25 }, { requiresAuth: true })
      : Promise.resolve({ ok: false }),
    tab === "geo_payments"
      ? apiGet("/dataops/ecom/analytics/geography", baseParams, { requiresAuth: true })
      : Promise.resolve({ ok: false }),
    tab === "geo_payments"
      ? apiGet("/dataops/ecom/analytics/payments", baseParams, { requiresAuth: true })
      : Promise.resolve({ ok: false }),
    tab === "sla"
      ? apiGet("/dataops/ecom/analytics/operations", baseParams, { requiresAuth: true })
      : Promise.resolve({ ok: false }),
    tab === "ops"
      ? apiGet("/dataops/ecom/concurrency/status", null, { requiresAuth: true })
      : Promise.resolve({ ok: false }),
    tab === "ops"
      ? apiGet("/dataops/ecom/sync/files", { limit: 30 }, { requiresAuth: true })
      : Promise.resolve({ ok: false }),
    tab === "ops"
      ? apiGet("/dataops/ecom/full-refresh/snapshots", { limit: 20 }, { requiresAuth: true })
      : Promise.resolve({ ok: false }),
  ]);

  if (!ovRes.ok) {
    return { html: renderErrorBoundary(ovRes.message || "Unable to load E-Commerce Executive overview.", ovRes.kind) };
  }

  const ov = ovRes.data || {};
  const k = ov.kpis || {};
  const identity = getSessionIdentity();

  const curOpts = currencies
    .map((c) => `<option value="${escapeHtml(c)}"${c === cur ? " selected" : ""}>${escapeHtml(c)}</option>`)
    .join("");
  const catOpts = (fData.categories || [])
    .map((c) => `<option value="${escapeHtml(c)}"${c === st.category ? " selected" : ""}>${escapeHtml(c)}</option>`)
    .join("");
  const chOpts = (fData.sales_channels || [])
    .map((c) => `<option value="${escapeHtml(c)}"${c === st.salesChannel ? " selected" : ""}>${escapeHtml(c)}</option>`)
    .join("");

  let tabBody = "";
  if (tab === "customers") {
    tabBody = _buildCustomersTab(custRes.ok ? custRes.data : null, cur);
  } else if (tab === "products") {
    tabBody = _buildProductsTab(prodRes.ok ? prodRes.data : null, cur);
  } else if (tab === "geo_payments") {
    tabBody = _buildGeoPaymentsTab(geoRes.ok ? geoRes.data : null, payRes.ok ? payRes.data : null, cur);
  } else if (tab === "sla") {
    tabBody = _buildSlaTab(opsRes.ok ? opsRes.data : null);
  } else if (tab === "ops") {
    tabBody = _buildOpsSyncTab(
      concRes.ok ? concRes.data : null,
      syncFilesRes.ok ? syncFilesRes.data : null,
      snapsRes.ok ? snapsRes.data : null,
      cur,
      identity
    );
  } else {
    tabBody = _buildOverviewTab(ov, chartsRes.ok ? chartsRes.data?.charts || [] : [], cur);
  }

  const tabs = [
    ["overview", "Overview & Categories"],
    ["customers", "Customers & Cohorts"],
    ["products", "Products, Returns & ATP"],
    ["geo_payments", "Geography & Payments"],
    ["sla", "Fulfillment & SLA (S1-S12 / O1-O14)"],
    ["ops", "Ops Sync, Locks & Full Refresh"],
  ]
    .map(
      ([tid, tlabel]) =>
        `<button class="tab-btn${tab === tid ? " active" : ""}" type="button" data-ecom-tab="${tid}">${escapeHtml(tlabel)}</button>`
    )
    .join("");

  const conflicts = Array.isArray(ov.coverage_conflicts) ? ov.coverage_conflicts : [];
  const conflictHtml = conflicts.length
    ? `<div class="state-box error" style="text-align:left;padding:10px 14px;"><strong>Returns Coverage Conflicts (${conflicts.length}):</strong> ${conflicts.map((c) => escapeHtml(c.message || JSON.stringify(c))).join("; ")}</div>`
    : "";

  return {
    html: `
      ${_renderNotice(st.notice)}
      ${conflictHtml}
      <section class="card">
        <div class="card-header" style="flex-wrap:wrap;gap:10px;">
          <div>
            <h2 class="card-title">Executive E-Commerce BI (${escapeHtml(cur)})</h2>
            <p class="card-subtitle">All dates &amp; cohorts evaluated in <strong>${escapeHtml(ov.timezone_name || "Asia/Kolkata")} (IST)</strong> · Population: <strong>${escapeHtml(ov.population_label || "Qualifying Purchases (Confirmed Order Base)")}</strong> vs <strong>${escapeHtml(ov.phase5_population_label || "Qualifying Orders (Phase 5 Non-Cancelled)")}</strong></p>
          </div>
          <form id="ecom-exec-filter-form" class="bi-inline-form">
            <select id="ecom-ex-currency" class="input" aria-label="Currency (isolated)">${curOpts}</select>
            <input id="ecom-ex-from" class="input" type="date" value="${escapeHtml(st.dateFrom || ov.date_from || "")}" aria-label="Date From (IST)" />
            <input id="ecom-ex-to" class="input" type="date" value="${escapeHtml(st.dateTo || ov.date_to || "")}" aria-label="Date To (IST)" />
            <select id="ecom-ex-category" class="input"><option value="">All Categories</option>${catOpts}</select>
            <select id="ecom-ex-channel" class="input"><option value="">All Channels</option>${chOpts}</select>
            <button class="btn btn-primary btn-sm" type="submit">Apply</button>
            <button id="ecom-ex-reset" class="btn btn-secondary btn-sm" type="button">Reset</button>
            <button class="btn btn-secondary btn-sm" type="button" data-nav-view="charts">+ Canonical Chart</button>
            <button class="btn btn-secondary btn-sm" type="button" data-nav-view="insights">Reports Center</button>
          </form>
        </div>
      </section>

      <section class="kpi-grid">
        <div class="kpi-card"><div class="kpi-label">Net Revenue (${escapeHtml(cur)})</div><div class="kpi-value">${_fmtMoney(k.net_revenue, cur)}</div><div class="kpi-sub">Gross: ${_fmtMoney(k.gross_sales, cur)} · Growth: ${_fmtPct(k.revenue_growth_pct, { signed: true })}</div></div>
        <div class="kpi-card"><div class="kpi-label">Post-Refund Net / Refunds</div><div class="kpi-value">${_fmtMoney(k.net_revenue_after_refunds, cur)}</div><div class="kpi-sub">Refunds: ${_fmtMoney(k.refund_amount, cur)} · Coverage: ${_statusBadge(ov.returns_coverage_status)}</div></div>
        <div class="kpi-card"><div class="kpi-label">Net Profit / Margin</div><div class="kpi-value">${_fmtMoney(k.net_profit, cur)}</div><div class="kpi-sub">Gross Profit: ${_fmtMoney(k.gross_profit, cur)} · AOV: ${_fmtMoney(k.avg_order_value, cur)}</div></div>
        <div class="kpi-card"><div class="kpi-label">Qualifying Purchases</div><div class="kpi-value">${_fmtInt(k.qualifying_purchases)}</div><div class="kpi-sub">Phase 5 Non-Canc: ${_fmtInt(k.qualifying_orders_phase5)} · OTD SLA: ${_fmtRateRatio(k.on_time_delivery_rate)} · Pay Succ: ${_fmtRateRatio(k.payment_success_rate)}</div></div>
      </section>

      <div class="ecom-tab-strip">${tabs}</div>

      ${tabBody}
    `,
  };
}

export function attachEcomViewHandlers(_activeView, state, { rerender, navigateTo } = {}) {
  const st = state.ecomExec || (state.ecomExec = {});

  document.querySelectorAll("[data-nav-view]").forEach((el) => {
    el.addEventListener("click", () => navigateTo?.(el.dataset.navView));
  });

  document.querySelectorAll("[data-ecom-tab]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      st.tab = btn.dataset.ecomTab || "overview";
      await rerender?.();
    });
  });

  document.getElementById("ecom-exec-filter-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    st.currency = document.getElementById("ecom-ex-currency")?.value || st.currency || "INR";
    st.dateFrom = document.getElementById("ecom-ex-from")?.value || "";
    st.dateTo = document.getElementById("ecom-ex-to")?.value || "";
    st.category = document.getElementById("ecom-ex-category")?.value || "";
    st.salesChannel = document.getElementById("ecom-ex-channel")?.value || "";
    st.notice = null;
    await rerender?.();
  });

  document.getElementById("ecom-ex-reset")?.addEventListener("click", async () => {
    st.dateFrom = "";
    st.dateTo = "";
    st.category = "";
    st.salesChannel = "";
    st.region = "";
    st.paymentMethod = "";
    st.notice = null;
    await rerender?.();
  });

  document.getElementById("ecom-ops-scan-btn")?.addEventListener("click", async () => {
    const hydrate = Boolean(document.getElementById("ecom-ops-hydrate")?.checked);
    const res = await apiPost("/dataops/ecom/sync/scan", {
      ingest_mode: "upsert",
      hydrate_parent_entities: hydrate,
      process_files: true,
    });
    st.notice = res.ok
      ? {
          kind: "info",
          title: "Inbox Scan Completed",
          text: `Processed ${(res.data?.processed || []).length} file(s); skipped ${Number(res.data?.skipped_duplicate_count || 0)} duplicate(s).`,
        }
      : { kind: "error", text: res.message };
    await rerender?.();
  });

  document.getElementById("ecom-ops-orch-btn")?.addEventListener("click", async () => {
    const hydrate = Boolean(document.getElementById("ecom-ops-hydrate")?.checked);
    const res = await apiPost("/dataops/ecom/orchestration/run", {
      currency: st.currency || "INR",
      run_scan: true,
      ingest_mode: "upsert",
      hydrate_parent_entities: hydrate,
    });
    st.notice = res.ok
      ? {
          kind: "info",
          title: "Daily Orchestration Executed",
          text: `Pipeline outcome=${res.data?.outcome || "completed"} (currency ${res.data?.currency || st.currency || "INR"}).`,
        }
      : { kind: "error", text: res.message };
    await rerender?.();
  });

  document.getElementById("ecom-full-refresh-prepare-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const filesInput = document.getElementById("ecom-fr-files");
    const files = filesInput?.files ? Array.from(filesInput.files) : [];
    if (!files.length) {
      st.notice = { kind: "error", text: "Select one or more CSV/ZIP files to prepare full_refresh." };
      await rerender?.();
      return;
    }
    const fd = new FormData();
    for (const f of files) fd.append("files", f);
    fd.append("hydrate_parent_entities", String(Boolean(document.getElementById("ecom-fr-hydrate")?.checked)));
    const scopeVal = (document.getElementById("ecom-fr-currency")?.value || "").trim().toUpperCase();
    if (scopeVal) fd.append("currency_scope", scopeVal);
    const res = await apiUpload("/dataops/ecom/full-refresh/prepare", fd);
    st.notice = res.ok
      ? {
          kind: "info",
          title: "Full-Refresh Snapshot Validated",
          text: `Prepared ${res.data?.snapshot_id}. Ready for two-step confirmation.`,
          token: res.data?.confirmation_token || "",
        }
      : { kind: "error", text: res.message };
    await rerender?.();
  });

  document.querySelectorAll("[data-ecom-action]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const action = btn.dataset.ecomAction;
      if (action === "retry-sync-file") {
        const fid = btn.dataset.syncFileId;
        const hydrate = Boolean(document.getElementById("ecom-ops-hydrate")?.checked);
        const res = await apiPost(`/dataops/ecom/sync/files/${encodeURIComponent(fid)}/retry`, {
          ingest_mode: "upsert",
          hydrate_parent_entities: hydrate,
        });
        st.notice = res.ok
          ? { kind: "info", title: "Sync File Retried", text: `Reprocessed sync file ${fid} (${res.data?.status || "ok"}).` }
          : { kind: "error", text: res.message };
        await rerender?.();
      } else if (action === "activate-snapshot") {
        const sid = btn.dataset.snapshotId;
        const tokInput = document.getElementById(`fr-tok-${sid}`);
        const tok = tokInput?.value?.trim() || "";
        if (!tok) {
          st.notice = { kind: "error", text: `Enter confirmation token for snapshot ${sid}.` };
          await rerender?.();
          return;
        }
        const res = await apiPost(`/dataops/ecom/full-refresh/${encodeURIComponent(sid)}/activate`, {
          confirmation_token: tok,
        });
        st.notice = res.ok
          ? { kind: "info", title: "Snapshot Activated", text: `Canonical tables replaced atomically by ${sid}.` }
          : { kind: "error", text: res.message };
        await rerender?.();
      } else if (action === "rollback-snapshot") {
        const sid = btn.dataset.snapshotId;
        const res = await apiPost(`/dataops/ecom/full-refresh/${encodeURIComponent(sid)}/rollback`, {});
        st.notice = res.ok
          ? { kind: "info", title: "Snapshot Rolled Back", text: `Canonical tables restored from backup manifest for ${sid}.` }
          : { kind: "error", text: res.message };
        await rerender?.();
      }
    });
  });
}
