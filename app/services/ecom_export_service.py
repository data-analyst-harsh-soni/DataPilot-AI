from __future__ import annotations

import html
import importlib.util
import io
import math
from decimal import Decimal
from typing import Any

import openpyxl
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter


class EcomExportError(ValueError):
    """Raised when report export rendering inputs are invalid."""


class EcomExportUnavailableError(RuntimeError):
    """Raised when no supported PDF rendering library (PyMuPDF or ReportLab) is available."""


_FORMULA_TRIGGER_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_HEADER_FILL = PatternFill(start_color="1B365D", end_color="1B365D", fill_type="solid")
_HEADER_FONT = Font(color="FFFFFF", bold=True, size=10)
_TITLE_FONT = Font(bold=True, size=12, color="1B365D")


def is_pdf_available() -> bool:
    """Return True when an approved PDF generation dependency (pymupdf or reportlab) is importable."""
    return (
        importlib.util.find_spec("pymupdf") is not None
        or importlib.util.find_spec("reportlab") is not None
    )


def _safe_xlsx_cell(value: Any) -> Any:
    """Convert value safely for Excel cells, escaping formula prefixes while preserving genuine numbers."""
    if value is None:
        return "N/A"
    if isinstance(value, bool):
        return "YES" if value else "NO"
    if isinstance(value, Decimal):
        if not value.is_finite():
            return "N/A"
        return float(value)
    if isinstance(value, (int, float)):
        fval = float(value)
        return "N/A" if not math.isfinite(fval) else value
    text_val = str(value)
    stripped = text_val.lstrip()
    if text_val.startswith(_FORMULA_TRIGGER_PREFIXES) or stripped.startswith(_FORMULA_TRIGGER_PREFIXES):
        return f"'{text_val}"
    return text_val


def _fmt_pdf_cell(value: Any) -> str:
    """Format any cell cleanly for PDF text/HTML rendering, preserving N/A and signed values safely."""
    if value is None:
        return "N/A"
    if isinstance(value, bool):
        return "YES" if value else "NO"
    if isinstance(value, Decimal):
        return "N/A" if not value.is_finite() else f"{value:.2f}"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return "N/A" if not math.isfinite(value) else f"{value:.2f}"
    s = str(value)
    return s if s != "" else "N/A"


def _append_table_sheet(
    wb: openpyxl.Workbook,
    *,
    title: str,
    headers: list[str],
    rows: list[list[Any]],
    numeric_cols: set[int] | None = None,
) -> None:
    ws = wb.create_sheet(title=title[:31])
    ws.freeze_panes = "A2"
    num_cols = numeric_cols or set()

    for col_idx, header in enumerate(headers, start=1):
        cell = ws.cell(row=1, column=col_idx, value=_safe_xlsx_cell(header))
        cell.fill = _HEADER_FILL
        cell.font = _HEADER_FONT
        cell.alignment = Alignment(horizontal="left", vertical="center")

    for r_idx, row in enumerate(rows, start=2):
        for c_idx, raw_val in enumerate(row, start=1):
            val_to_write = raw_val
            if (c_idx - 1) in num_cols and isinstance(raw_val, str):
                s_num = raw_val.strip()
                try:
                    d_val = Decimal(s_num)
                    if d_val.is_finite():
                        val_to_write = float(d_val)
                except Exception:
                    val_to_write = raw_val
            safe_val = _safe_xlsx_cell(val_to_write)
            cell = ws.cell(row=r_idx, column=c_idx, value=safe_val)
            if (c_idx - 1) in num_cols and isinstance(safe_val, (int, float)):
                cell.number_format = "#,##0.00" if isinstance(safe_val, float) else "#,##0"

    for col_idx in range(1, len(headers) + 1):
        max_len = len(str(headers[col_idx - 1]))
        for r_idx in range(2, len(rows) + 2):
            v = ws.cell(row=r_idx, column=col_idx).value
            if v is not None:
                max_len = max(max_len, len(str(v)))
        ws.column_dimensions[get_column_letter(col_idx)].width = max(12, min(48, max_len + 4))


def _build_report_sections(
    *,
    report_meta: dict[str, Any],
    kpi_snapshot: dict[str, Any],
    comparison_snapshot: dict[str, Any] | None = None,
    insights_snapshot: list[dict[str, Any]] | None = None,
    analytics_bundle: dict[str, Any] | None = None,
    can_view_sensitive: bool = False,
) -> list[tuple[str, list[str], list[list[Any]], set[int]]]:
    """Build all 9 canonical report sections once for uniform XLSX and PDF export."""
    comp = comparison_snapshot or {}
    insights = insights_snapshot or []
    bundle = analytics_bundle or {}
    cur = str(report_meta.get("currency") or kpi_snapshot.get("currency") or "INR")
    p5_label = "Qualifying Orders (Phase 5 Non-Cancelled)"
    p6_label = "Qualifying Purchases (Confirmed Order Base)"

    # 1. Executive Summary
    summary_rows = [
        ["Report ID", report_meta.get("report_id")],
        ["Report Type", report_meta.get("report_type")],
        ["Period Key", report_meta.get("period_key")],
        ["Period Start (IST)", report_meta.get("period_start")],
        ["Period End (IST)", report_meta.get("period_end")],
        ["Currency (Isolated)", cur],
        ["Timezone", report_meta.get("timezone_name") or "Asia/Kolkata"],
        ["Version", report_meta.get("version_number")],
        ["Status", report_meta.get("status")],
        ["Generation Trigger", report_meta.get("generation_trigger")],
        ["Generated At (UTC)", report_meta.get("generated_at")],
        ["Phase 5 KPI Population", p5_label],
        ["Phase 6 Analytics Population", p6_label],
        ["Data Completeness Status", kpi_snapshot.get("data_completeness_status")],
        ["Returns Coverage Status", kpi_snapshot.get("returns_coverage_status")],
        ["PII Mode", "Authorized Admin Unmasked" if can_view_sensitive else "Masked / Excluded"],
    ]

    # 2. Financial KPIs
    exec_kpis = ((bundle.get("executive") or {}).get("kpis")) or {}
    fin_rows: list[list[Any]] = []
    kpi_pairs = [
        ("Total Orders (All)", kpi_snapshot.get("total_orders"), p5_label, "Count"),
        ("Qualifying Orders (Phase 5)", kpi_snapshot.get("qualifying_orders"), p5_label, "Count"),
        ("Qualifying Purchases (Phase 6)", exec_kpis.get("qualifying_purchases"), p6_label, "Count"),
        ("Cancelled Orders", kpi_snapshot.get("cancelled_orders"), "All Orders", "Count"),
        ("Unique Customers", kpi_snapshot.get("unique_customers"), p5_label, "Count"),
        ("Total Units Sold", kpi_snapshot.get("total_units_sold"), p5_label, "Units"),
        ("Gross Revenue", kpi_snapshot.get("gross_revenue"), p5_label, cur),
        ("Total Discounts", kpi_snapshot.get("total_discounts"), p5_label, cur),
        ("Net Revenue", kpi_snapshot.get("net_revenue"), p5_label, cur),
        ("Tax Amount", kpi_snapshot.get("tax_amount"), p5_label, cur),
        ("Shipping Amount", kpi_snapshot.get("shipping_amount"), p5_label, cur),
        ("Settled Refunds", kpi_snapshot.get("refund_amount"), "Covered Settled Returns", cur),
        ("Net Revenue After Refunds", kpi_snapshot.get("net_revenue_after_refunds"), p5_label, cur),
        ("Total Cost (COGS)", kpi_snapshot.get("total_cost"), p5_label, cur),
        ("Gross Profit", kpi_snapshot.get("gross_profit"), p5_label, cur),
        ("Net Profit", kpi_snapshot.get("net_profit"), p5_label, cur),
        ("Average Order Value", kpi_snapshot.get("avg_order_value"), p5_label, cur),
        ("Cancellation Rate", kpi_snapshot.get("cancellation_rate"), "All Orders", "Ratio"),
    ]
    for metric_name, val, pop_label, unit in kpi_pairs:
        fin_rows.append([metric_name, val, unit, pop_label])

    for cmp_name, cmp_obj in (comp.get("deltas") or comp).items():
        if isinstance(cmp_obj, dict) and "current" in cmp_obj:
            fin_rows.append(
                [
                    f"Delta: {cmp_name} (%)",
                    cmp_obj.get("pct_delta"),
                    "PctChange",
                    f"Prior={cmp_obj.get('previous') if cmp_obj.get('previous') is not None else 'N/A'}",
                ]
            )

    # 3. Revenue Breakdown (Categories, Regions, Payment Methods)
    rev_rows: list[list[Any]] = []
    for cat in (kpi_snapshot.get("category_breakdown") or ((bundle.get("categories") or {}).get("categories")) or []):
        if isinstance(cat, dict):
            rev_rows.append(
                [
                    "Category",
                    cat.get("category_name") or cat.get("category_id"),
                    cat.get("orders_count"),
                    cat.get("units_sold"),
                    cat.get("net_revenue") if cat.get("net_revenue") is not None else cat.get("net_sales"),
                    cur,
                ]
            )
    for reg in (((bundle.get("geography") or {}).get("regions")) or []):
        if isinstance(reg, dict):
            rev_rows.append(
                [
                    "Region",
                    reg.get("region"),
                    reg.get("qualifying_purchases"),
                    reg.get("units_sold"),
                    reg.get("net_revenue"),
                    cur,
                ]
            )
    for pay in (kpi_snapshot.get("payment_breakdown") or ((bundle.get("payments") or {}).get("method_breakdown")) or []):
        if isinstance(pay, dict):
            rev_rows.append(
                [
                    "Payment Method",
                    pay.get("payment_method"),
                    pay.get("attempts"),
                    pay.get("succeeded"),
                    pay.get("captured_amount"),
                    cur,
                ]
            )

    # 4. Customers
    cust_bundle = bundle.get("customers") or {}
    cust_rows: list[list[Any]] = [
        ["Active Customers in Window", cust_bundle.get("active_customers"), p6_label],
        ["New Customers", cust_bundle.get("new_customers"), p6_label],
        ["Returning Customers", cust_bundle.get("returning_customers"), p6_label],
        [
            "Period Repeat Buyer Rate",
            cust_bundle.get("period_repeat_buyer_rate")
            if cust_bundle.get("period_repeat_buyer_rate") is not None
            else cust_bundle.get("repeat_purchase_rate"),
            p6_label,
        ],
        [
            "Gross Customer LTV",
            cust_bundle.get("gross_customer_ltv")
            if cust_bundle.get("gross_customer_ltv") is not None
            else cust_bundle.get("gross_ltv"),
            cur,
        ],
        ["Refund-Adjusted LTV", cust_bundle.get("refund_adjusted_ltv"), cur],
    ]
    for coh in (cust_bundle.get("monthly_cohort_retention") or []):
        ret_list = coh.get("retention") or []
        m1 = ret_list[1].get("retention_pct") if len(ret_list) > 1 else None
        cust_rows.append(
            [
                f"Cohort {coh.get('cohort_month')} (size={coh.get('cohort_size')})",
                m1,
                "Month+1 Retention %",
            ]
        )
    if can_view_sensitive:
        for tc in (cust_bundle.get("top_customers") or [])[:15]:
            cust_rows.append(
                [
                    f"Customer {tc.get('customer_id')} ({tc.get('customer_email') or 'no-email'})",
                    tc.get("gross_net_revenue") if tc.get("gross_net_revenue") is not None else tc.get("net_revenue"),
                    f"Orders={tc.get('orders_count') if tc.get('orders_count') is not None else tc.get('qualifying_purchases')}",
                ]
            )
    else:
        for tc in (cust_bundle.get("top_customers") or [])[:10]:
            cust_rows.append(
                [
                    f"Customer {tc.get('customer_id')} ([MASKED])",
                    tc.get("gross_net_revenue") if tc.get("gross_net_revenue") is not None else tc.get("net_revenue"),
                    f"Orders={tc.get('orders_count') if tc.get('orders_count') is not None else tc.get('qualifying_purchases')}",
                ]
            )

    # 5. Products
    prod_items = ((bundle.get("products") or {}).get("items")) or []
    prod_rows: list[list[Any]] = []
    for item in prod_items:
        if isinstance(item, dict):
            prod_rows.append(
                [
                    item.get("product_id"),
                    item.get("sku"),
                    item.get("product_name"),
                    item.get("units_sold"),
                    item.get("net_revenue") if item.get("net_revenue") is not None else item.get("net_sales"),
                    item.get("return_rate"),
                    item.get("return_attribution_status"),
                    item.get("available_to_promise"),
                ]
            )

    # 6. Returns & Quality
    rec = (bundle.get("executive") or {}).get("order_reconciliation") or {}
    rq_rows: list[list[Any]] = [
        ["Returns Coverage Status", kpi_snapshot.get("returns_coverage_status")],
        ["Data Completeness Status", kpi_snapshot.get("data_completeness_status")],
        ["Discrepancy Count", kpi_snapshot.get("discrepancy_count")],
        ["Unattributed Return Count", (bundle.get("products") or {}).get("unattributed_return_count")],
        ["Unattributed Refund Amount", (bundle.get("products") or {}).get("unattributed_refund_amount")],
    ]
    for rk, rv in rec.items():
        rq_rows.append([f"Reconciliation: {rk}", rv])

    # 7. Operations & SLA
    sla_rows: list[list[Any]] = []
    sla_b = bundle.get("operations") or {}
    inv_atp = kpi_snapshot.get("inventory_atp") or {}
    for pop_key, label in (
        ("order_sla_phase6_qualifying_purchases", p6_label),
        ("order_sla_phase5_qualifying_orders", p5_label),
        ("shipment_sla_phase6_qualifying_purchases", f"Shipments ({p6_label})"),
    ):
        obj = sla_b.get(pop_key) or {}
        for bname, bval in (obj.get("buckets") or {}).items():
            sla_rows.append([label, bname, bval])
    for ov in (inv_atp.get("oversell_risks") or []):
        sla_rows.append(["Oversell ATP Alert", ov.get("product_id"), ov.get("available_to_promise")])
    for ls in (inv_atp.get("low_stock_items") or []):
        sla_rows.append(["Low Stock Alert", ls.get("product_id"), ls.get("available_to_promise")])

    # 8. Daily Trends
    trend_rows: list[list[Any]] = []
    for dt_row in ((bundle.get("executive") or {}).get("daily_trend") or []):
        if isinstance(dt_row, dict):
            trend_rows.append(
                [
                    dt_row.get("date"),
                    dt_row.get("total_orders"),
                    dt_row.get("qualifying_purchases"),
                    dt_row.get("cancelled_orders"),
                    dt_row.get("net_revenue"),
                    dt_row.get("refund_amount"),
                    dt_row.get("net_profit"),
                ]
            )

    # 9. Insights & Anomalies
    ins_rows: list[list[Any]] = []
    for ins in insights:
        if isinstance(ins, dict):
            ins_rows.append(
                [
                    ins.get("insight_id"),
                    ins.get("severity"),
                    ins.get("category") or ins.get("insight_type"),
                    ins.get("title"),
                    ins.get("explanation") or ins.get("summary"),
                    ins.get("metric_name") or ins.get("supporting_metric"),
                    ins.get("metric_value"),
                ]
            )

    return [
        ("Executive Summary", ["Field", "Value"], summary_rows, set()),
        ("Financial KPIs", ["Metric", "Value", "Unit / Currency", "Population / Context"], fin_rows, {1}),
        (
            "Revenue Breakdown",
            ["Dimension Type", "Dimension Key", "Orders / Attempts", "Units / Succeeded", "Net Revenue / Captured", "Currency"],
            rev_rows,
            {2, 3, 4},
        ),
        ("Customers", ["Customer Metric / Cohort", "Value", "Population / Unit"], cust_rows, {1}),
        (
            "Products",
            ["Product ID", "SKU", "Product Name", "Units Sold", "Net Revenue", "Return Rate", "Return Attribution", "Available To Promise"],
            prod_rows,
            {3, 4, 5, 7},
        ),
        ("Returns & Quality", ["Quality / Reconciliation Field", "Value"], rq_rows, {1}),
        ("Operations & SLA", ["Population / Domain", "SLA Bucket / Alert", "Count / ATP"], sla_rows, {2}),
        (
            "Daily Trends",
            ["Date (IST)", "Total Orders", "Qualifying Purchases", "Cancelled Orders", "Net Revenue", "Refund Amount", "Net Profit"],
            trend_rows,
            {1, 2, 3, 4, 5, 6},
        ),
        ("Insights & Anomalies", ["Insight ID", "Severity", "Category", "Title", "Summary", "Metric", "Value"], ins_rows, set()),
    ]


def render_report_xlsx_bytes(
    *,
    report_meta: dict[str, Any],
    kpi_snapshot: dict[str, Any],
    comparison_snapshot: dict[str, Any] | None = None,
    insights_snapshot: list[dict[str, Any]] | None = None,
    analytics_bundle: dict[str, Any] | None = None,
    can_view_sensitive: bool = False,
) -> bytes:
    """Render a multi-sheet executive & operational Excel workbook with NULL='N/A' & formula safety."""
    wb = openpyxl.Workbook()
    default_ws = wb.active
    wb.remove(default_ws)

    sections = _build_report_sections(
        report_meta=report_meta,
        kpi_snapshot=kpi_snapshot,
        comparison_snapshot=comparison_snapshot,
        insights_snapshot=insights_snapshot,
        analytics_bundle=analytics_bundle,
        can_view_sensitive=can_view_sensitive,
    )
    for title, headers, rows, num_cols in sections:
        _append_table_sheet(wb, title=title, headers=headers, rows=rows, numeric_cols=num_cols)

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _render_pdf_with_pymupdf(
    *,
    report_meta: dict[str, Any],
    sections: list[tuple[str, list[str], list[list[Any]], set[int]]],
) -> bytes:
    import pymupdf

    cur = html.escape(str(report_meta.get("currency") or "INR"))
    rep_id = html.escape(str(report_meta.get("report_id") or "-"))
    rtype = html.escape(str(report_meta.get("report_type") or "").upper())
    pkey = html.escape(str(report_meta.get("period_key") or "-"))

    sec_blocks: list[str] = []
    for title, headers, rows, _ in sections:
        ths = "".join(f"<th>{html.escape(str(h))}</th>" for h in headers)
        if rows:
            trs = "".join(
                "<tr>" + "".join(f"<td>{html.escape(_fmt_pdf_cell(cell))}</td>" for cell in r) + "</tr>"
                for r in rows[:200]
            )
        else:
            trs = f'<tr><td colspan="{len(headers)}">No records in this section for the selected window.</td></tr>'
        sec_blocks.append(
            f"<h2>{html.escape(title)}</h2>"
            f"<table><thead><tr>{ths}</tr></thead><tbody>{trs}</tbody></table>"
        )

    full_html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8"/>
<style>
  body {{ font-family: sans-serif; font-size: 8.5pt; color: #0f172a; margin: 0; }}
  .hdr {{ background-color: #1b365d; color: #ffffff; padding: 10px 14px; margin-bottom: 10px; }}
  .hdr h1 {{ margin: 0 0 3px 0; font-size: 13pt; color: #ffffff; }}
  .hdr p {{ margin: 0; font-size: 8.5pt; color: #dbeafe; }}
  h2 {{ color: #1b365d; font-size: 10.5pt; margin: 12px 0 4px 0; border-bottom: 1px solid #cbd5e1; padding-bottom: 2px; }}
  table {{ width: 100%; border-collapse: collapse; margin-bottom: 8px; table-layout: fixed; }}
  th {{ background-color: #1b365d; color: #ffffff; text-align: left; padding: 4px 5px; font-size: 7.5pt; border: 0.5px solid #cbd5e1; }}
  td {{ padding: 3px 5px; font-size: 7.5pt; border: 0.5px solid #e2e8f0; vertical-align: top; word-wrap: break-word; }}
  tr:nth-child(even) td {{ background-color: #f8fafc; }}
</style>
</head>
<body>
  <div class="hdr">
    <h1>DataPilot AI — E-Commerce Intelligence Report ({rtype})</h1>
    <p>Report ID: {rep_id} | Period (Asia/Kolkata IST): {pkey} | Currency (Isolated): {cur}</p>
  </div>
  {''.join(sec_blocks)}
</body>
</html>"""

    story = pymupdf.Story(html=full_html)
    out_buf = io.BytesIO()
    mediabox = pymupdf.Rect(0, 0, 792, 612)  # Landscape letter for crisp multi-column tables
    where = pymupdf.Rect(28, 28, 764, 584)
    writer = pymupdf.DocumentWriter(out_buf)
    more = True
    page_guard = 0
    while more and page_guard < 120:
        page_guard += 1
        dev = writer.begin_page(mediabox)
        more, _ = story.place(where)
        story.draw(dev, None)
        writer.end_page()
    writer.close()
    return out_buf.getvalue()


def _render_pdf_with_reportlab(
    *,
    report_meta: dict[str, Any],
    sections: list[tuple[str, list[str], list[list[Any]], set[int]]],
) -> bytes:
    from reportlab.lib.pagesizes import landscape, letter
    from reportlab.pdfgen import canvas

    buf = io.BytesIO()
    pagesize = landscape(letter)
    c = canvas.Canvas(buf, pagesize=pagesize)
    _, height = pagesize
    y = height - 40
    c.setFont("Helvetica-Bold", 13)
    c.drawString(36, y, f"DataPilot AI — E-Commerce Intelligence Report ({str(report_meta.get('report_type', '')).upper()})")
    y -= 18
    c.setFont("Helvetica", 9)
    c.drawString(
        36,
        y,
        f"Report: {report_meta.get('report_id')} | Period: {report_meta.get('period_key')} | Currency: {report_meta.get('currency')}",
    )
    y -= 20

    for title, headers, rows, _ in sections:
        if y < 80:
            c.showPage()
            y = height - 40
        c.setFont("Helvetica-Bold", 10)
        c.drawString(36, y, title)
        y -= 14
        c.setFont("Helvetica-Bold", 8)
        c.drawString(36, y, " | ".join(str(h) for h in headers)[:140])
        y -= 12
        c.setFont("Helvetica", 8)
        for row in rows[:100]:
            if y < 48:
                c.showPage()
                y = height - 40
                c.setFont("Helvetica", 8)
            line = " | ".join(_fmt_pdf_cell(col) for col in row)
            c.drawString(36, y, line[:140])
            y -= 11
        y -= 10
    c.save()
    return buf.getvalue()


def render_report_pdf_bytes(
    *,
    report_meta: dict[str, Any],
    kpi_snapshot: dict[str, Any],
    comparison_snapshot: dict[str, Any] | None = None,
    insights_snapshot: list[dict[str, Any]] | None = None,
    analytics_bundle: dict[str, Any] | None = None,
    can_view_sensitive: bool = False,
) -> bytes:
    """Render complete 9-section Executive & Operations PDF report via PyMuPDF (or ReportLab fallback)."""
    if not is_pdf_available():
        raise EcomExportUnavailableError(
            "PDF export requires PyMuPDF ('pymupdf') or 'reportlab', neither of which is installed in this environment."
        )

    sections = _build_report_sections(
        report_meta=report_meta,
        kpi_snapshot=kpi_snapshot,
        comparison_snapshot=comparison_snapshot,
        insights_snapshot=insights_snapshot,
        analytics_bundle=analytics_bundle,
        can_view_sensitive=can_view_sensitive,
    )
    if importlib.util.find_spec("pymupdf") is not None:
        return _render_pdf_with_pymupdf(report_meta=report_meta, sections=sections)
    return _render_pdf_with_reportlab(report_meta=report_meta, sections=sections)
