import { escapeHtml } from "./apiClient.js";

export function renderEmptyChart(message = "No data available for the current filters.") {
  return `<div class="state-box">${escapeHtml(message)}</div>`;
}

export function renderLineTrendChart(points, options = {}) {
  const {
    xKey = "period",
    yKey = "average_quality_score",
    ySuffix = "%",
    yMin = 0,
    yMax = 100,
    autoScale = false,
    stroke = "#2563eb",
    fill = "rgba(37, 99, 235, 0.12)",
    emptyMessage = "No quality trend runs recorded yet.",
    countKey = "run_count",
  } = options;

  const validPoints = Array.isArray(points)
    ? points.filter((pt) => pt && pt[yKey] !== null && pt[yKey] !== undefined && Number.isFinite(Number(pt[yKey])))
    : [];

  if (validPoints.length === 0) {
    return renderEmptyChart(emptyMessage);
  }

  let effectiveMax = yMax;
  if (autoScale) {
    const rawMax = Math.max(...validPoints.map((pt) => Number(pt[yKey])));
    effectiveMax = rawMax > 0 ? Math.ceil(rawMax * 1.15) : 10;
  }

  const w = 540;
  const h = 210;
  const pad = { top: 18, right: 20, bottom: 34, left: 52 };
  const plotW = w - pad.left - pad.right;
  const plotH = h - pad.top - pad.bottom;

  const span = Math.max(1e-6, effectiveMax - yMin);
  const coords = validPoints.map((pt, idx) => {
    const rawVal = Number(pt[yKey]);
    const val = Math.max(yMin, Math.min(effectiveMax, rawVal));
    const x =
      validPoints.length === 1
        ? pad.left + plotW / 2
        : pad.left + (idx / (validPoints.length - 1)) * plotW;
    const y = pad.top + plotH - ((val - yMin) / span) * plotH;
    return { x, y, val: rawVal, pt };
  });

  const linePoints = coords.map((c) => `${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(" ");
  const areaPoints =
    coords.length > 1
      ? `${coords[0].x.toFixed(1)},${(pad.top + plotH).toFixed(1)} ${linePoints} ${coords[coords.length - 1].x.toFixed(1)},${(pad.top + plotH).toFixed(1)}`
      : "";

  const ticks = autoScale
    ? [0, 0.25, 0.5, 0.75, 1].map((f) => Math.round(yMin + span * f))
    : [0, 25, 50, 75, 100];
  const gridLines = ticks
    .map((t) => {
      const y = pad.top + plotH - ((t - yMin) / span) * plotH;
      return `
        <line x1="${pad.left}" y1="${y.toFixed(1)}" x2="${w - pad.right}" y2="${y.toFixed(1)}" stroke="#e2e8f0" stroke-dasharray="3 3" />
        <text x="${pad.left - 8}" y="${(y + 4).toFixed(1)}" text-anchor="end" font-size="10.5" fill="#64748b">${t}${escapeHtml(ySuffix)}</text>
      `;
    })
    .join("");

  const labelStep = Math.max(1, Math.ceil(coords.length / 6));
  const xLabels = coords
    .filter((_, idx) => idx % labelStep === 0 || idx === coords.length - 1)
    .map(
      (c) =>
        `<text x="${c.x.toFixed(1)}" y="${h - 10}" text-anchor="middle" font-size="10.5" fill="#64748b">${escapeHtml(String(c.pt[xKey] ?? "").slice(0, 12))}</text>`
    )
    .join("");

  const dots = coords
    .map((c) => {
      const countText = c.pt[countKey] !== undefined ? ` (${c.pt[countKey]} run(s))` : "";
      const roundedVal = Math.round(Number(c.val) * 100) / 100;
      const tip = `${c.pt[xKey]}: ${roundedVal}${ySuffix}${countText}`;
      return `<circle cx="${c.x.toFixed(1)}" cy="${c.y.toFixed(1)}" r="4.5" fill="#ffffff" stroke="${stroke}" stroke-width="2.2" data-tooltip="${escapeHtml(tip)}" />`;
    })
    .join("");

  return `
    <div class="chart-container">
      <svg class="chart-svg" viewBox="0 0 ${w} ${h}" role="img" aria-label="Trend line chart">
        ${gridLines}
        ${areaPoints ? `<polygon points="${areaPoints}" fill="${fill}" />` : ""}
        ${coords.length > 1 ? `<polyline fill="none" stroke="${stroke}" stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round" points="${linePoints}" />` : ""}
        ${xLabels}
        ${dots}
      </svg>
    </div>
  `;
}

export function renderStackedBarChart(rows, seriesSpecs) {
  if (!Array.isArray(rows) || rows.length === 0) {
    return renderEmptyChart("No pipeline execution history available.");
  }

  const w = 540;
  const h = 210;
  const pad = { top: 18, right: 16, bottom: 34, left: 38 };
  const plotW = w - pad.left - pad.right;
  const plotH = h - pad.top - pad.bottom;

  const maxTotal = Math.max(
    1,
    ...rows.map((r) => seriesSpecs.reduce((acc, s) => acc + Number(r[s.key] || 0), 0))
  );

  const slotW = plotW / rows.length;
  const barW = Math.min(34, Math.max(10, slotW * 0.58));

  const grid = [0, 0.5, 1]
    .map((frac) => {
      const val = Math.round(maxTotal * frac);
      const y = pad.top + plotH - frac * plotH;
      return `
        <line x1="${pad.left}" y1="${y.toFixed(1)}" x2="${w - pad.right}" y2="${y.toFixed(1)}" stroke="#e2e8f0" stroke-dasharray="3 3" />
        <text x="${pad.left - 6}" y="${(y + 4).toFixed(1)}" text-anchor="end" font-size="10.5" fill="#64748b">${val}</text>
      `;
    })
    .join("");

  const labelStep = Math.max(1, Math.ceil(rows.length / 6));
  const bars = rows
    .map((row, idx) => {
      const cx = pad.left + idx * slotW + slotW / 2;
      const x = cx - barW / 2;
      let yCursor = pad.top + plotH;

      const segments = seriesSpecs
        .map((spec) => {
          const val = Number(row[spec.key] || 0);
          if (val <= 0) return "";
          const segH = (val / maxTotal) * plotH;
          yCursor -= segH;
          const tip = `${row.period} · ${spec.label}: ${val}`;
          return `<rect x="${x.toFixed(1)}" y="${yCursor.toFixed(1)}" width="${barW.toFixed(1)}" height="${segH.toFixed(1)}" rx="2" fill="${spec.color}" data-tooltip="${escapeHtml(tip)}" />`;
        })
        .join("");

      const lbl =
        idx % labelStep === 0 || idx === rows.length - 1
          ? `<text x="${cx.toFixed(1)}" y="${h - 10}" text-anchor="middle" font-size="10.5" fill="#64748b">${escapeHtml(row.period)}</text>`
          : "";

      return `${segments}${lbl}`;
    })
    .join("");

  const legend = seriesSpecs
    .map(
      (s) =>
        `<span class="legend-item"><span class="legend-swatch" style="background:${s.color}"></span>${escapeHtml(s.label)}</span>`
    )
    .join("");

  return `
    <div class="chart-container">
      <svg class="chart-svg" viewBox="0 0 ${w} ${h}" role="img" aria-label="Execution stacked bar chart">
        ${grid}
        ${bars}
      </svg>
      <div class="chart-legend">${legend}</div>
    </div>
  `;
}

export function renderDonutChart(segments, centerLabel = "Total") {
  const valid = (segments || []).filter((s) => Number(s.value || 0) > 0);
  const total = valid.reduce((sum, s) => sum + Number(s.value), 0);

  if (total === 0) {
    return renderEmptyChart("Zero items recorded in this breakdown.");
  }

  const size = 180;
  const cx = 90;
  const cy = 90;
  const r = 64;
  const circ = 2 * Math.PI * r;
  let offset = 0;

  const arcs = valid
    .map((seg) => {
      const pct = Number(seg.value) / total;
      const dash = pct * circ;
      const tip = `${seg.label}: ${seg.value} (${(pct * 100).toFixed(1)}%)`;
      const circle = `<circle cx="${cx}" cy="${cy}" r="${r}" fill="transparent" stroke="${seg.color}" stroke-width="22" stroke-dasharray="${dash.toFixed(2)} ${circ.toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 ${cx} ${cy})" data-tooltip="${escapeHtml(tip)}" />`;
      offset += dash;
      return circle;
    })
    .join("");

  const legend = segments
    .map(
      (s) =>
        `<div class="health-row" style="padding:6px 10px;">
          <span class="legend-item"><span class="legend-swatch" style="background:${s.color}"></span>${escapeHtml(s.label)}</span>
          <strong class="mono">${Number(s.value || 0)}</strong>
        </div>`
    )
    .join("");

  return `
    <div style="display:flex;align-items:center;gap:18px;flex-wrap:wrap;">
      <svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}" role="img" aria-label="Distribution donut chart" style="flex-shrink:0;">
        ${arcs}
        <text x="${cx}" y="${cy - 2}" text-anchor="middle" font-size="22" font-weight="700" fill="#0f172a">${total}</text>
        <text x="${cx}" y="${cy + 16}" text-anchor="middle" font-size="11" fill="#64748b">${escapeHtml(centerLabel)}</text>
      </svg>
      <div style="flex:1;min-width:160px;display:flex;flex-direction:column;gap:6px;">
        ${legend}
      </div>
    </div>
  `;
}

export function renderHorizontalBarChart(items, options = {}) {
  const {
    labelKey = "rule_name",
    valueKey = "finding_count",
    secondaryKey = "total_affected_records",
    secondaryLabel = "affected rows",
    color = "#2563eb",
    emptyMessage = "No ranked items available.",
  } = options;

  if (!Array.isArray(items) || items.length === 0) {
    return renderEmptyChart(emptyMessage);
  }

  const maxVal = Math.max(1, ...items.map((i) => Number(i[valueKey] || 0)));

  const rowsHtml = items
    .slice(0, 8)
    .map((item) => {
      const val = Number(item[valueKey] || 0);
      const pct = Math.max(2, (val / maxVal) * 100);
      const sec = secondaryKey && item[secondaryKey] !== undefined ? ` · ${item[secondaryKey]} ${secondaryLabel}` : "";
      const tip = `${item[labelKey]}: ${val}${sec}`;
      return `
        <div style="display:flex;flex-direction:column;gap:4px;" data-tooltip="${escapeHtml(tip)}">
          <div style="display:flex;justify-content:space-between;font-size:12.5px;gap:8px;">
            <span class="mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(item[labelKey])}</span>
            <span style="color:#475569;font-variant-numeric:tabular-nums;white-space:nowrap;"><strong>${val}</strong>${escapeHtml(sec)}</span>
          </div>
          <div style="height:8px;background:#f1f5f9;border-radius:999px;overflow:hidden;">
            <div style="height:100%;width:${pct.toFixed(1)}%;background:${color};border-radius:999px;"></div>
          </div>
        </div>
      `;
    })
    .join("");

  return `<div style="display:flex;flex-direction:column;gap:10px;">${rowsHtml}</div>`;
}

const BI_PALETTE = [
  "#0284c7",
  "#0d9488",
  "#6366f1",
  "#d97706",
  "#e11d48",
  "#059669",
  "#7c3aed",
  "#0891b2",
];

function _fmtNum(n) {
  const num = Number(n);
  if (!Number.isFinite(num)) return "0";
  if (Math.abs(num) >= 1000) return num.toLocaleString(undefined, { maximumFractionDigits: 2 });
  return Number.isInteger(num) ? String(num) : num.toFixed(2);
}

export function renderBiAreaOrLineChart(series, options = {}) {
  const { isArea = false, height = 220, yLabel = "Value" } = options;
  if (!Array.isArray(series) || series.length === 0) {
    return renderEmptyChart("No series points matched for the selected axes and filters.");
  }
  const sliced = series.slice(0, 60);
  const w = 640;
  const h = height;
  const padL = 48;
  const padR = 16;
  const padT = 18;
  const padB = 34;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;
  const vals = sliced.map((p) => Number(p.y || 0));
  const minY = Math.min(0, ...vals);
  const maxY = Math.max(1, ...vals);
  const spanY = maxY - minY || 1;
  const xStep = sliced.length > 1 ? plotW / (sliced.length - 1) : 0;

  const coords = sliced.map((p, idx) => {
    const cx = sliced.length === 1 ? padL + plotW / 2 : padL + idx * xStep;
    const cy = padT + plotH - ((Number(p.y || 0) - minY) / spanY) * plotH;
    return { x: cx, y: cy, raw: p };
  });

  const linePath = coords
    .map((c, idx) => `${idx === 0 ? "M" : "L"}${c.x.toFixed(1)},${c.y.toFixed(1)}`)
    .join(" ");
  const baselineY = padT + plotH;
  const areaPath = isArea
    ? `<path d="${linePath} L${coords[coords.length - 1].x.toFixed(1)},${baselineY.toFixed(1)} L${coords[0].x.toFixed(1)},${baselineY.toFixed(1)} Z" fill="rgba(2,132,199,0.16)" />`
    : "";

  const gridLines = [0, 0.25, 0.5, 0.75, 1]
    .map((frac) => {
      const y = padT + plotH - frac * plotH;
      const v = minY + frac * spanY;
      return `
        <line x1="${padL}" y1="${y.toFixed(1)}" x2="${w - padR}" y2="${y.toFixed(1)}" stroke="#e2e8f0" stroke-width="1" />
        <text x="${padL - 6}" y="${(y + 4).toFixed(1)}" text-anchor="end" font-size="10" fill="#64748b">${escapeHtml(_fmtNum(v))}</text>
      `;
    })
    .join("");

  const labelIndices = new Set([0, Math.floor((coords.length - 1) / 2), coords.length - 1]);
  const xLabels = coords
    .map((c, idx) =>
      labelIndices.has(idx)
        ? `<text x="${c.x.toFixed(1)}" y="${h - 10}" text-anchor="middle" font-size="10" fill="#64748b">${escapeHtml(String(c.raw.x).slice(0, 14))}</text>`
        : ""
    )
    .join("");

  const dots = coords
    .map((c) => {
      const tip = `${c.raw.x} (${c.raw.group || "all"}): ${_fmtNum(c.raw.y)} [rows=${c.raw.count ?? 0}]`;
      return `<circle cx="${c.x.toFixed(1)}" cy="${c.y.toFixed(1)}" r="4" fill="#0284c7" stroke="#ffffff" stroke-width="1.5"><title>${escapeHtml(tip)}</title></circle>`;
    })
    .join("");

  return `
    <div class="chart-wrap">
      <svg class="svg-chart" viewBox="0 0 ${w} ${h}" role="img" aria-label="${escapeHtml(yLabel)}">
        ${gridLines}
        ${areaPath}
        <path d="${linePath}" fill="none" stroke="#0284c7" stroke-width="2.4" stroke-linejoin="round" stroke-linecap="round" />
        ${dots}
        ${xLabels}
      </svg>
    </div>
  `;
}

export function renderBiScatterChart(points, options = {}) {
  const { xLabel = "X", yLabel = "Y", height = 220 } = options;
  if (!Array.isArray(points) || points.length === 0) {
    return renderEmptyChart("No numeric scatter points available for selected fields.");
  }
  const w = 640;
  const h = height;
  const padL = 52;
  const padR = 16;
  const padT = 18;
  const padB = 34;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;
  const xs = points.map((p) => Number(p.x));
  const ys = points.map((p) => Number(p.y));
  const minX = Math.min(...xs);
  const maxX = Math.max(...xs);
  const minY = Math.min(...ys);
  const maxY = Math.max(...ys);
  const spanX = maxX - minX || 1;
  const spanY = maxY - minY || 1;
  const groups = Array.from(new Set(points.map((p) => String(p.group || "all"))));

  const dots = points
    .slice(0, 120)
    .map((p) => {
      const gx = padL + ((Number(p.x) - minX) / spanX) * plotW;
      const gy = padT + plotH - ((Number(p.y) - minY) / spanY) * plotH;
      const gIdx = Math.max(0, groups.indexOf(String(p.group || "all")));
      const color = BI_PALETTE[gIdx % BI_PALETTE.length];
      const tip = `${xLabel}=${_fmtNum(p.x)}, ${yLabel}=${_fmtNum(p.y)} (${p.group || "all"})`;
      return `<circle cx="${gx.toFixed(1)}" cy="${gy.toFixed(1)}" r="4.5" fill="${color}" fill-opacity="0.82" stroke="#ffffff" stroke-width="1"><title>${escapeHtml(tip)}</title></circle>`;
    })
    .join("");

  return `
    <div class="chart-wrap">
      <svg class="svg-chart" viewBox="0 0 ${w} ${h}" role="img" aria-label="Scatter plot">
        <line x1="${padL}" y1="${padT + plotH}" x2="${w - padR}" y2="${padT + plotH}" stroke="#cbd5e1" stroke-width="1.2" />
        <line x1="${padL}" y1="${padT}" x2="${padL}" y2="${padT + plotH}" stroke="#cbd5e1" stroke-width="1.2" />
        <text x="${padL}" y="${h - 10}" font-size="10" fill="#64748b">${escapeHtml(_fmtNum(minX))}</text>
        <text x="${w - padR}" y="${h - 10}" text-anchor="end" font-size="10" fill="#64748b">${escapeHtml(_fmtNum(maxX))}</text>
        <text x="${padL - 6}" y="${padT + 8}" text-anchor="end" font-size="10" fill="#64748b">${escapeHtml(_fmtNum(maxY))}</text>
        <text x="${padL - 6}" y="${padT + plotH}" text-anchor="end" font-size="10" fill="#64748b">${escapeHtml(_fmtNum(minY))}</text>
        ${dots}
      </svg>
    </div>
  `;
}

export function renderBiPieOrDonut(series, chartType = "donut") {
  const valid = (series || []).slice(0, 8).map((item, idx) => ({
    label: item.x || "Other",
    value: Math.max(0, Number(item.y || 0)),
    color: BI_PALETTE[idx % BI_PALETTE.length],
  }));
  const nonZero = valid.filter((s) => s.value > 0);
  if (nonZero.length === 0) {
    return renderEmptyChart("No positive distribution values available.");
  }
  if (chartType === "donut") {
    return renderDonutChart(nonZero, "Total");
  }
  const total = nonZero.reduce((sum, s) => sum + s.value, 0) || 1;
  let angle = -Math.PI / 2;
  const cx = 60;
  const cy = 60;
  const r = 52;
  const slices = nonZero
    .map((s) => {
      const frac = s.value / total;
      const nextAngle = angle + frac * Math.PI * 2;
      if (frac >= 0.999) {
        angle = nextAngle;
        return `<circle cx="${cx}" cy="${cy}" r="${r}" fill="${s.color}"><title>${escapeHtml(s.label)}: ${_fmtNum(s.value)}</title></circle>`;
      }
      const x1 = cx + r * Math.cos(angle);
      const y1 = cy + r * Math.sin(angle);
      const x2 = cx + r * Math.cos(nextAngle);
      const y2 = cy + r * Math.sin(nextAngle);
      const large = frac > 0.5 ? 1 : 0;
      angle = nextAngle;
      return `<path d="M ${cx} ${cy} L ${x1.toFixed(2)} ${y1.toFixed(2)} A ${r} ${r} 0 ${large} 1 ${x2.toFixed(2)} ${y2.toFixed(2)} Z" fill="${s.color}"><title>${escapeHtml(s.label)}: ${_fmtNum(s.value)}</title></path>`;
    })
    .join("");
  const legend = nonZero
    .map(
      (s) => `
      <div class="donut-legend-row">
        <span class="legend-item"><span class="legend-swatch" style="background:${s.color}"></span>${escapeHtml(s.label)}</span>
        <span class="mono">${escapeHtml(_fmtNum(s.value))}</span>
      </div>`
    )
    .join("");
  return `
    <div class="donut-wrap">
      <svg class="donut-svg" viewBox="0 0 120 120" role="img" aria-label="Pie distribution">
        ${slices}
      </svg>
      <div class="donut-legend">${legend}</div>
    </div>
  `;
}

export function renderBIChart(payload, height = 220) {
  if (!payload || payload.error) {
    return renderEmptyChart(payload?.error || "Unable to render chart.");
  }
  const ctype = String(payload.chart_type || "bar").toLowerCase();
  if (ctype === "kpi") {
    const kpi = payload.kpi_card || { label: payload.y_field || payload.x_field || "Metric", value: 0, matched_rows: 0 };
    return `
      <div class="bi-kpi-hero">
        <div class="kpi-label">${escapeHtml(kpi.label)}</div>
        <div class="kpi-value">${escapeHtml(_fmtNum(kpi.value))}</div>
        <div class="kpi-sub">Matched records: ${Number(kpi.matched_rows || 0)}</div>
      </div>
    `;
  }
  if (ctype === "table") {
    const cols = Array.isArray(payload.columns) ? payload.columns : [];
    const rows = Array.isArray(payload.rows) ? payload.rows : [];
    if (cols.length === 0 || rows.length === 0) {
      return renderEmptyChart("No table rows matched for the selected filters.");
    }
    const ths = cols.map((c) => `<th>${escapeHtml(c)}</th>`).join("");
    const trs = rows
      .slice(0, 25)
      .map((row) => {
        const tds = cols.map((c) => `<td>${escapeHtml(row[c] ?? "")}</td>`).join("");
        return `<tr>${tds}</tr>`;
      })
      .join("");
    return `
      <div class="table-wrap">
        <table class="data-table">
          <thead><tr>${ths}</tr></thead>
          <tbody>${trs}</tbody>
        </table>
      </div>
    `;
  }
  if (ctype === "scatter") {
    return renderBiScatterChart(payload.points || [], {
      xLabel: payload.x_field || "X",
      yLabel: payload.y_field || "Y",
      height,
    });
  }
  if (ctype === "line" || ctype === "area") {
    return renderBiAreaOrLineChart(payload.series || [], {
      isArea: ctype === "area",
      height,
      yLabel: payload.y_field || "Value",
    });
  }
  if (ctype === "pie" || ctype === "donut") {
    return renderBiPieOrDonut(payload.series || [], ctype);
  }
  // Default: bar or histogram
  const series = (payload.series || []).map((s) => ({
    label: s.group && s.group !== "all" ? `${s.x} (${s.group})` : s.x,
    value: Number(s.y || 0),
    rows: s.count ?? 0,
  }));
  if (series.length === 0) {
    return renderEmptyChart("No records matched the selected grouping.");
  }
  return renderHorizontalBarChart(series, {
    labelKey: "label",
    valueKey: "value",
    secondaryKey: "rows",
    secondaryLabel: "rows",
    color: ctype === "histogram" ? "#6366f1" : "#0284c7",
  });
}
