"""PDF (ReportLab) and Excel (openpyxl) reporting for management and audit."""
import io
from datetime import date, datetime

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from reportlab.graphics.charts.barcharts import HorizontalBarChart
from reportlab.graphics.charts.piecharts import Pie
from reportlab.graphics.shapes import Drawing, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table,
                                TableStyle)

from .control_library import DOMAINS, FRAMEWORKS
from .scoring import RATING_COLOURS, TIER_LABELS, assessment_gaps, compute_inherent_risk, risk_matrix

NAVY = colors.HexColor("#0f2747")
LIGHT = colors.HexColor("#eef2f7")
LEVEL_COLOURS = {k: colors.HexColor(v) for k, v in RATING_COLOURS.items() if k}


def _styles():
    ss = getSampleStyleSheet()
    ss.add(ParagraphStyle("H1x", parent=ss["Heading1"], textColor=NAVY, fontSize=18, spaceAfter=6))
    ss.add(ParagraphStyle("H2x", parent=ss["Heading2"], textColor=NAVY, fontSize=13, spaceBefore=10, spaceAfter=4))
    ss.add(ParagraphStyle("Small", parent=ss["Normal"], fontSize=8, leading=10))
    ss.add(ParagraphStyle("Cell", parent=ss["Normal"], fontSize=8, leading=10))
    ss.add(ParagraphStyle("Big", parent=ss["Normal"], fontSize=20, leading=24, alignment=TA_CENTER, textColor=NAVY))
    ss.add(ParagraphStyle("Caption", parent=ss["Normal"], fontSize=8, alignment=TA_CENTER, textColor=colors.grey))
    return ss


def _table(data, widths, header=True, zebra=True):
    t = Table(data, colWidths=widths, repeatRows=1 if header else 0)
    style = [
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), NAVY), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                  ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold")]
    if zebra:
        for i in range(1, len(data)):
            if i % 2 == 0:
                style.append(("BACKGROUND", (0, i), (-1, i), LIGHT))
    t.setStyle(TableStyle(style))
    return t


def _level_cell(level):
    return level or "n/a"


def _colour_levels(table, data, col):
    for i, row in enumerate(data[1:], start=1):
        lvl = row[col] if isinstance(row[col], str) else None
        if lvl in LEVEL_COLOURS:
            table.setStyle(TableStyle([("BACKGROUND", (col, i), (col, i), LEVEL_COLOURS[lvl]),
                                       ("TEXTCOLOR", (col, i), (col, i), colors.white)]))


def _footer(org):
    def draw(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.grey)
        canvas.drawString(15 * mm, 10 * mm, f"{org} - Third-Party Cyber Risk Management - CONFIDENTIAL")
        canvas.drawRightString(195 * mm, 10 * mm, f"Generated {datetime.now():%d %b %Y %H:%M}  |  Page {doc.page}")
        canvas.restoreState()
    return draw


def _kpi_row(items, ss):
    cells = [[Paragraph(f"<b>{v}</b>", ss["Big"]) for _, v in items],
             [Paragraph(k, ss["Caption"]) for k, _ in items]]
    t = Table(cells, colWidths=[180 * mm / len(items)] * len(items))
    t.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                           ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#e2e8f0")),
                           ("BACKGROUND", (0, 0), (-1, -1), LIGHT)]))
    return t


def _hbar(labels, values, width=170 * mm, height=None, max_value=100):
    height = height or (18 * len(labels) + 30)
    d = Drawing(width, height)
    c = HorizontalBarChart()
    c.x, c.y = 150, 15
    c.width, c.height = width - 170, height - 25
    c.data = [values]
    c.categoryAxis.categoryNames = labels
    c.categoryAxis.labels.fontSize = 7
    c.valueAxis.valueMin, c.valueAxis.valueMax = 0, max_value
    c.valueAxis.labels.fontSize = 7
    c.bars[0].fillColor = colors.HexColor("#2563eb")
    c.barLabelFormat = "%.0f"
    c.barLabels.fontSize = 6
    c.barLabels.nudge = 8
    d.add(c)
    return d


def _pie(counts, title):
    d = Drawing(85 * mm, 55 * mm)
    labels = [k for k, v in counts.items() if v]
    vals = [counts[k] for k in labels]
    if not vals:
        d.add(String(20, 70, "No data", fontSize=9))
        return d
    p = Pie()
    p.x, p.y, p.width, p.height = 55, 22, 100, 100
    p.data = vals
    p.labels = [f"{l} ({v})" for l, v in zip(labels, vals)]
    p.simpleLabels = 1
    p.slices.fontSize = 7
    for i, l in enumerate(labels):
        p.slices[i].fillColor = LEVEL_COLOURS.get(l, colors.HexColor(["#1d4ed8", "#0891b2", "#7c3aed", "#64748b"][i % 4]))
    d.add(p)
    d.add(String(5, 140, title, fontSize=9, fillColor=NAVY))
    return d


def _matrix_table(matrix):
    data = [["Impact \\ Likelihood", "1 Rare", "2 Unlikely", "3 Possible", "4 Likely", "5 Almost certain"]]
    names = {5: "5 Severe", 4: "4 Major", 3: "3 Moderate", 2: "2 Minor", 1: "1 Negligible"}
    for imp in range(5, 0, -1):
        data.append([names[imp]] + [str(matrix[imp - 1][l - 1] or "") for l in range(1, 6)])
    t = Table(data, colWidths=[32 * mm] + [26 * mm] * 5, rowHeights=[8 * mm] + [9 * mm] * 5)
    style = [("FONTSIZE", (0, 0), (-1, -1), 8), ("ALIGN", (1, 1), (-1, -1), "CENTER"),
             ("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("GRID", (0, 0), (-1, -1), 0.5, colors.white),
             ("BACKGROUND", (0, 0), (-1, 0), NAVY), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
             ("BACKGROUND", (0, 1), (0, -1), LIGHT), ("FONTNAME", (1, 1), (-1, -1), "Helvetica-Bold")]
    from .scoring import matrix_level
    for row, imp in enumerate(range(5, 0, -1), start=1):
        for l in range(1, 6):
            style.append(("BACKGROUND", (l, row), (l, row), LEVEL_COLOURS[matrix_level(imp * l)]))
            style.append(("TEXTCOLOR", (l, row), (l, row), colors.white))
    t.setStyle(TableStyle(style))
    return t


def _eur(x):
    return f"EUR {x:,.0f}" if x is not None else "n/a"


# --------------------------------------------------------------------------- vendor report
def vendor_report_pdf(vendor, org):
    ss = _styles()
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm,
                            topMargin=15 * mm, bottomMargin=18 * mm,
                            title=f"Vendor Risk Report - {vendor.name}")
    el = []
    el.append(Paragraph(f"Vendor Cyber Risk Assessment Report", ss["H1x"]))
    el.append(Paragraph(f"<b>{vendor.name}</b> &nbsp; | &nbsp; {vendor.service_type or ''} &nbsp; | &nbsp; "
                        f"Prepared for {org} on {date.today():%d %B %Y}", ss["Normal"]))
    el.append(Spacer(1, 6))
    el.append(_kpi_row([
        ("Residual risk", f"{vendor.residual_risk:.0f}" if vendor.residual_risk is not None else "n/a"),
        ("Risk rating", vendor.risk_rating or "Unrated"),
        ("Vendor tier", f"Tier {vendor.tier}" if vendor.tier else "n/a"),
        ("Control effectiveness", f"{vendor.control_effectiveness:.0f}%" if vendor.control_effectiveness is not None else "n/a"),
        ("Open risks", str(len(vendor.open_risks))),
    ], ss))

    # Executive summary
    el.append(Paragraph("1. Executive summary", ss["H2x"]))
    open_r = vendor.open_risks
    crit = sum(1 for r in open_r if r.level in ("Critical", "High"))
    rec = {"Critical": "Do not proceed / escalate to the Risk Committee. Remediation of critical gaps is required before (continued) use of the service.",
           "High": "Proceed only with formal risk acceptance by the business owner and a time-bound remediation plan.",
           "Medium": "Acceptable with monitoring. Track remediation of identified gaps through the risk register.",
           "Low": "Acceptable. Continue standard monitoring and periodic reassessment."}.get(vendor.risk_rating,
                                                                                         "Complete the business impact and security assessments to obtain a rating.")
    el.append(Paragraph(
        f"{vendor.name} provides <i>{(vendor.service_description or vendor.service_type or 'services').rstrip('.')}</i>. "
        f"Based on the business impact assessment the vendor is classified as <b>{TIER_LABELS.get(vendor.tier, 'unclassified')}</b> "
        f"with an inherent risk score of <b>{vendor.inherent_risk or 0:.0f}/100</b>. "
        f"The latest security assessment indicates control effectiveness of "
        f"<b>{(vendor.control_effectiveness or 0):.0f}%</b>, giving a residual risk of "
        f"<b>{(vendor.residual_risk or 0):.0f}/100 ({vendor.risk_rating or 'unrated'})</b>. "
        f"There are {len(open_r)} open risks, of which {crit} are rated High or Critical.", ss["Normal"]))
    el.append(Spacer(1, 4))
    el.append(Paragraph(f"<b>Recommendation:</b> {rec}", ss["Normal"]))

    # Vendor profile
    el.append(Paragraph("2. Vendor profile", ss["H2x"]))
    prof = [["Legal name", vendor.legal_name or vendor.name, "Country", vendor.country or ""],
            ["Business owner", vendor.business_owner or "", "Vendor contact", f"{vendor.contact_name or ''} {vendor.contact_email or ''}"],
            ["Status", vendor.status, "Annual spend", _eur(vendor.annual_spend)],
            ["Contract", f"{vendor.contract_start or '?'} to {vendor.contract_end or '?'}", "Next review", str(vendor.next_review_date or "")]]
    el.append(_table(prof, [30 * mm, 60 * mm, 30 * mm, 60 * mm], header=False))

    # BIA
    bia = vendor.bia
    el.append(Paragraph("3. Business impact assessment", ss["H2x"]))
    if bia:
        score, parts = compute_inherent_risk(bia)
        from ..models import BusinessImpact
        dt = dict((k, l) for k, l, _ in BusinessImpact.DATA_TYPES)
        rows = [["Factor", "Assessment"],
                ["Data processed", Paragraph(", ".join(dt.get(t, t) for t in (bia.data_types or [])) or "None", ss["Cell"])],
                ["Data volume", dict(BusinessImpact.VOLUME_BANDS).get(bia.data_volume, "")],
                ["Access to environment", dict(BusinessImpact.ACCESS_LEVELS).get(bia.access_level, "")],
                ["CIA impact (1-5)", f"C {bia.confidentiality_impact} / I {bia.integrity_impact} / A {bia.availability_impact}"],
                ["Business impact (1-5)", f"Financial {bia.financial_impact}, Operational {bia.operational_impact}, "
                                          f"Regulatory {bia.regulatory_impact}, Reputational {bia.reputational_impact}"],
                ["Critical business function", "Yes" if bia.supports_critical_function else "No"],
                ["Recovery time objective", f"{bia.rto_hours} hours"],
                ["Outage cost per day", _eur(bia.estimated_outage_cost_per_day)]]
        el.append(_table(rows, [55 * mm, 125 * mm]))
        el.append(Spacer(1, 4))
        el.append(_hbar(list(parts.keys()), list(parts.values()), height=100))
        el.append(Paragraph("Inherent risk drivers (0-100)", ss["Caption"]))
    else:
        el.append(Paragraph("No business impact assessment recorded.", ss["Normal"]))

    # Assessment
    a = vendor.latest_assessment
    el.append(Paragraph("4. Security control assessment", ss["H2x"]))
    if a:
        el.append(Paragraph(f"Assessment <b>{a.title}</b> submitted {a.submitted_at:%d %b %Y} "
                            f"({a.answered} controls answered). Domain scores:", ss["Normal"]))
        ds = a.domain_scores or {}
        labels = [DOMAINS[d] for d in ds]
        el.append(_hbar(labels, list(ds.values())))
        fs = a.framework_scores or {}
        fw_rows = [["Framework", "Alignment"]] + [[FRAMEWORKS[f]["name"], f"{v:.0f}%"] for f, v in fs.items()]
        el.append(KeepTogether([Paragraph("Framework alignment", ss["H2x"]), _table(fw_rows, [90 * mm, 40 * mm])]))
        gaps = assessment_gaps(a)
        if gaps:
            rows = [["Control", "Gap", "Status", "Recommendation"]]
            for c, r in gaps:
                rows.append([c["id"], Paragraph(c["risk_title"], ss["Cell"]), r.answer.title(),
                             Paragraph(c["recommendation"], ss["Cell"])])
            el.append(Paragraph("Control gaps", ss["H2x"]))
            el.append(_table(rows, [16 * mm, 55 * mm, 16 * mm, 93 * mm]))
    else:
        el.append(Paragraph("No completed security assessment.", ss["Normal"]))

    # Risk register
    el.append(PageBreak())
    el.append(Paragraph("5. Risk register", ss["H2x"]))
    risks = sorted(vendor.risks, key=lambda r: -r.score)
    if risks:
        el.append(_matrix_table(risk_matrix(open_r)))
        el.append(Paragraph("Open risks plotted by inherent likelihood and impact", ss["Caption"]))
        el.append(Spacer(1, 6))
        rows = [["ID", "Risk", "L x I", "Level", "Treatment", "Status", "Owner", "Due"]]
        for r in risks:
            rows.append([f"R-{r.id}", Paragraph(r.title, ss["Cell"]), f"{r.likelihood}x{r.impact}={r.score}", r.level,
                         r.treatment, r.status, Paragraph(r.owner or "", ss["Cell"]), str(r.due_date or "")])
        t = _table(rows, [12 * mm, 52 * mm, 18 * mm, 16 * mm, 18 * mm, 20 * mm, 26 * mm, 18 * mm])
        _colour_levels(t, rows, 3)
        el.append(t)
    else:
        el.append(Paragraph("No risks recorded.", ss["Normal"]))

    # Mitigation plan
    actions = [(r, act) for r in risks for act in r.actions if act.status != "Completed"]
    el.append(Paragraph("6. Mitigation plan (open actions)", ss["H2x"]))
    if actions:
        rows = [["Risk", "Action", "Owner", "Due", "Status"]]
        for r, act in sorted(actions, key=lambda x: x[1].due_date or date.max):
            rows.append([f"R-{r.id}", Paragraph(act.title, ss["Cell"]), Paragraph(act.owner or "", ss["Cell"]),
                         str(act.due_date or ""), ("OVERDUE " if act.overdue else "") + act.status])
        el.append(_table(rows, [14 * mm, 90 * mm, 30 * mm, 20 * mm, 26 * mm]))
    else:
        el.append(Paragraph("No open mitigation actions.", ss["Normal"]))

    # Quant
    q = vendor.quant_analyses[0] if vendor.quant_analyses else None
    el.append(Paragraph("7. Quantitative risk (FAIR Monte Carlo)", ss["H2x"]))
    if q:
        s = q.results["summary"]
        rows = [["Scenario", q.scenario], ["Mean annualised loss exposure", _eur(s["mean"])],
                ["Median (P50)", _eur(s["p50"])], ["P90", _eur(s["p90"])], ["P95 (1-in-20 year)", _eur(s["p95"])],
                ["Probability of any loss in a year", f"{s['prob_any_loss'] * 100:.1f}%"]]
        if "prob_exceed_appetite" in q.results:
            rows.append(["Probability of exceeding risk appetite", f"{q.results['prob_exceed_appetite'] * 100:.1f}%"])
        wc = q.results.get("with_control")
        if wc:
            rows.append(["Mean ALE with proposed control", _eur(wc["summary"]["mean"])])
            rows.append(["Annual risk reduction", _eur(wc["risk_reduction"])])
            if wc.get("rosi") is not None:
                rows.append(["Return on security investment (ROSI)", f"{wc['rosi'] * 100:.0f}%"])
        el.append(_table(rows, [80 * mm, 100 * mm], header=False))
    else:
        el.append(Paragraph("No quantitative analysis performed.", ss["Normal"]))

    # Monitoring
    el.append(Paragraph("8. Continuous monitoring", ss["H2x"]))
    rows = [["Certification", "Expires", "State"]] + [[c.name, str(c.expires_on or ""), c.state] for c in vendor.certifications]
    if len(rows) > 1:
        el.append(_table(rows, [80 * mm, 40 * mm, 30 * mm]))
        el.append(Spacer(1, 4))
    el.append(Paragraph(f"Current outside-in security rating: <b>{vendor.external_rating if vendor.external_rating is not None else 'n/a'}</b>/100", ss["Normal"]))
    evs = [e for e in vendor.events][:12]
    if evs:
        rows = [["Date", "Type", "Severity", "Alert", "Ack"]]
        for e in evs:
            rows.append([f"{e.detected_at:%d %b %Y}", e.event_type, e.severity, Paragraph(e.title, ss["Cell"]),
                         "Yes" if e.acknowledged else "No"])
        t = _table(rows, [20 * mm, 36 * mm, 18 * mm, 94 * mm, 12 * mm])
        _colour_levels(t, rows, 2)
        el.append(t)

    doc.build(el, onFirstPage=_footer(org), onLaterPages=_footer(org))
    return buf.getvalue()


# --------------------------------------------------------------------------- portfolio report
def portfolio_report_pdf(vendors, risks, events, org):
    ss = _styles()
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm,
                            topMargin=15 * mm, bottomMargin=18 * mm, title="Third-Party Risk Portfolio Report")
    el = [Paragraph("Third-Party Cyber Risk - Board Portfolio Report", ss["H1x"]),
          Paragraph(f"{org} &nbsp;|&nbsp; Reporting date {date.today():%d %B %Y}", ss["Normal"]), Spacer(1, 6)]

    active = [v for v in vendors if v.status != "Offboarded"]
    open_r = [r for r in risks if r.status != "Closed"]
    rated = [v for v in active if v.residual_risk is not None]
    avg = sum(v.residual_risk for v in rated) / len(rated) if rated else 0
    overdue_reviews = sum(1 for v in active if v.review_overdue)
    el.append(_kpi_row([("Active vendors", len(active)),
                        ("High / critical vendors", sum(1 for v in active if v.risk_rating in ("High", "Critical"))),
                        ("Open risks", len(open_r)),
                        ("Avg residual risk", f"{avg:.0f}"),
                        ("Reviews overdue", overdue_reviews)], ss))

    el.append(Paragraph("1. Portfolio risk profile", ss["H2x"]))
    rating_counts = {k: sum(1 for v in active if v.risk_rating == k) for k in ("Critical", "High", "Medium", "Low")}
    tier_counts = {f"Tier {t}": sum(1 for v in active if v.tier == t) for t in (1, 2, 3, 4)}
    pies = Table([[_pie(rating_counts, "Vendors by residual risk rating"), _pie(tier_counts, "Vendors by criticality tier")]],
                 colWidths=[90 * mm, 90 * mm])
    el.append(pies)

    el.append(Paragraph("2. Vendor risk ranking", ss["H2x"]))
    rows = [["Vendor", "Tier", "Inherent", "Controls", "Residual", "Rating", "Open risks", "Next review"]]
    for v in sorted(active, key=lambda v: -(v.residual_risk or 0)):
        rows.append([Paragraph(v.name, ss["Cell"]), v.tier or "-",
                     f"{v.inherent_risk:.0f}" if v.inherent_risk is not None else "-",
                     f"{v.control_effectiveness:.0f}%" if v.control_effectiveness is not None else "-",
                     f"{v.residual_risk:.0f}" if v.residual_risk is not None else "-",
                     _level_cell(v.risk_rating), len(v.open_risks),
                     ("OVERDUE " if v.review_overdue else "") + str(v.next_review_date or "")])
    t = _table(rows, [44 * mm, 12 * mm, 18 * mm, 18 * mm, 18 * mm, 20 * mm, 18 * mm, 32 * mm])
    _colour_levels(t, rows, 5)
    el.append(t)

    el.append(PageBreak())
    el.append(Paragraph("3. Aggregate risk heat map (open risks)", ss["H2x"]))
    el.append(_matrix_table(risk_matrix(open_r)))

    el.append(Paragraph("4. Top 10 open risks", ss["H2x"]))
    rows = [["ID", "Vendor", "Risk", "Score", "Level", "Status", "Due"]]
    for r in sorted(open_r, key=lambda r: -r.score)[:10]:
        rows.append([f"R-{r.id}", Paragraph(r.vendor.name, ss["Cell"]), Paragraph(r.title, ss["Cell"]), r.score,
                     r.level, r.status, ("OVERDUE " if r.overdue else "") + str(r.due_date or "")])
    t = _table(rows, [12 * mm, 32 * mm, 64 * mm, 12 * mm, 16 * mm, 20 * mm, 24 * mm])
    _colour_levels(t, rows, 4)
    el.append(t)

    cats = {}
    for r in open_r:
        cats[r.category or "Other"] = cats.get(r.category or "Other", 0) + 1
    if cats:
        el.append(Paragraph("5. Open risks by category", ss["H2x"]))
        items = sorted(cats.items(), key=lambda kv: -kv[1])
        el.append(_hbar([k for k, _ in items], [v for _, v in items], max_value=max(cats.values()) + 1))

    el.append(Paragraph("6. Unacknowledged monitoring alerts", ss["H2x"]))
    pending = [e for e in events if not e.acknowledged][:15]
    if pending:
        rows = [["Date", "Vendor", "Severity", "Alert"]]
        for e in pending:
            rows.append([f"{e.detected_at:%d %b}", Paragraph(e.vendor.name, ss["Cell"]), e.severity, Paragraph(e.title, ss["Cell"])])
        t = _table(rows, [18 * mm, 40 * mm, 18 * mm, 104 * mm])
        _colour_levels(t, rows, 2)
        el.append(t)
    else:
        el.append(Paragraph("No unacknowledged alerts.", ss["Normal"]))

    doc.build(el, onFirstPage=_footer(org), onLaterPages=_footer(org))
    return buf.getvalue()


# --------------------------------------------------------------------------- excel
def _write_sheet(ws, headers, rows):
    ws.append(headers)
    for c in ws[1]:
        c.font = Font(bold=True, color="FFFFFF")
        c.fill = PatternFill("solid", fgColor="0F2747")
        c.alignment = Alignment(vertical="center")
    for r in rows:
        ws.append(r)
    for i, h in enumerate(headers, start=1):
        width = max([len(str(h))] + [len(str(r[i - 1])) for r in rows if r[i - 1] is not None] or [10])
        ws.column_dimensions[get_column_letter(i)].width = min(max(width + 2, 10), 60)
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions


def register_xlsx(vendors, risks):
    wb = Workbook()
    ws = wb.active
    ws.title = "Risk Register"
    _write_sheet(ws, ["Risk ID", "Vendor", "Title", "Category", "Control", "Likelihood", "Impact", "Inherent score",
                      "Level", "Residual L", "Residual I", "Residual score", "Treatment", "Status", "Owner",
                      "Due date", "Overdue", "Source", "Actions", "Progress %", "Created"],
                 [[f"R-{r.id}", r.vendor.name, r.title, r.category, r.control_id, r.likelihood, r.impact, r.score,
                   r.level, r.residual_likelihood, r.residual_impact, r.residual_score, r.treatment, r.status, r.owner,
                   r.due_date, "Yes" if r.overdue else "No", r.source, len(r.actions), r.progress,
                   r.created_at.date() if r.created_at else None] for r in risks])
    ws2 = wb.create_sheet("Vendors")
    _write_sheet(ws2, ["Vendor", "Service type", "Status", "Tier", "Inherent risk", "Control effectiveness %",
                       "Residual risk", "Rating", "External rating", "Open risks", "Last assessed", "Next review",
                       "Business owner", "Annual spend (EUR)", "Contract end"],
                 [[v.name, v.service_type, v.status, v.tier, v.inherent_risk, v.control_effectiveness, v.residual_risk,
                   v.risk_rating, v.external_rating, len(v.open_risks), v.last_assessed, v.next_review_date,
                   v.business_owner, v.annual_spend, v.contract_end] for v in vendors])
    ws3 = wb.create_sheet("Mitigation Actions")
    _write_sheet(ws3, ["Risk ID", "Vendor", "Action", "Owner", "Due date", "Status", "Overdue", "Cost estimate"],
                 [[f"R-{r.id}", r.vendor.name, a.title, a.owner, a.due_date, a.status, "Yes" if a.overdue else "No",
                   a.cost_estimate] for r in risks for a in r.actions])
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()
