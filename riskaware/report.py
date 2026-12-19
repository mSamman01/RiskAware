"""PDF compliance report (ReportLab)."""
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

STATUS_COLORS = {
    "PASS": colors.HexColor("#1a7f37"),
    "PARTIAL": colors.HexColor("#b35900"),
    "FAIL": colors.HexColor("#c62828"),
    "MANUAL": colors.HexColor("#5b6470"),
    "ERROR": colors.HexColor("#6a1b9a"),
}
NAVY = colors.HexColor("#14213d")

styles = getSampleStyleSheet()
H1 = ParagraphStyle("h1", parent=styles["Title"], textColor=NAVY, alignment=0, fontSize=20)
H2 = ParagraphStyle("h2", parent=styles["Heading2"], textColor=NAVY, spaceBefore=14)
BODY = ParagraphStyle("body", parent=styles["BodyText"], fontSize=10, leading=14)
SMALL = ParagraphStyle("small", parent=BODY, fontSize=8, leading=10)
HEAD = ParagraphStyle("head", parent=BODY, fontSize=9, leading=11, textColor=colors.white, fontName="Helvetica-Bold")
MUTED = ParagraphStyle("muted", parent=BODY, textColor=colors.HexColor("#5b6470"))


LABELS = {"ip": "IP", "os": "OS", "ram_gb": "RAM (GB)", "cves": "CVEs", "oldest_cve": "Oldest CVE",
          "check_id": "Check ID", "cpu_cores": "CPU cores", "source_ip": "Source IP"}


def label(key):
    return LABELS.get(key, key.replace("_", " ").title())


def _p(text, style=BODY):
    return Paragraph(escape(str(text)), style)


def _status(status):
    color = STATUS_COLORS.get(status, colors.black).hexval()[2:]
    return Paragraph(f'<font color="#{color}"><b>{status}</b></font>', BODY)


def _table(rows, widths, header_bg=NAVY):
    t = Table(rows, colWidths=widths, repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), header_bg),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 9),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c9ced6")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f4f6f9")]),
    ]))
    return t


def _evidence_table(evidence, max_rows=12):
    keys = list(evidence[0].keys())
    shown = evidence[:max_rows]
    # wider columns for longer text, but never narrower than 2.5 cm
    weights = [max(len(k), *(min(len(str(e.get(k, ""))), 28) for e in shown)) for k in keys]
    min_width = min(2.5, 17.0 / len(keys))
    widths = [max(min_width, 17.0 * w / sum(weights)) for w in weights]
    widths = [w * 17.0 / sum(widths) * cm for w in widths]
    rows = [[_p(label(k), HEAD) for k in keys]]
    rows += [[_p(e.get(k, ""), SMALL) for k in keys] for e in shown]
    return _table(rows, widths, header_bg=colors.HexColor("#3d4a5c"))


def build_pdf(assessment) -> bytes:
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm,
                            topMargin=1.8 * cm, bottomMargin=1.8 * cm,
                            title="RiskAware TCC Compliance Report")
    story = [
        _p("RiskAware - NCA Telework Compliance Report", H1),
        _p(f"Generated {assessment['created_at']}  |  Data source: {assessment['source']}  |  "
           f"Period: last {assessment['lookback_hours']} hours", MUTED),
        Spacer(1, 10),
    ]

    score = assessment["score"]
    score_text = f"{score}%" if score is not None else "n/a"
    story.append(Paragraph(f"<b>Automated compliance score: {score_text} - {escape(assessment['score_label'])}</b>",
                           ParagraphStyle("score", parent=BODY, fontSize=13, leading=18, textColor=NAVY)))
    story.append(_p("PASS = 1, PARTIAL = 0.5, FAIL = 0. Controls marked MANUAL need auditor evidence and are "
                    "not part of the score.", MUTED))

    rows = [[_p("Control", HEAD), _p("Title", HEAD), _p("Status", HEAD)]]
    rows += [[_p(r["control_id"]), _p(r["title"]), _status(r["status"])] for r in assessment["results"]]
    story += [Spacer(1, 8), _table(rows, [2.6 * cm, 11.4 * cm, 3 * cm])]

    if assessment.get("ai_summary"):
        story += [_p("Executive summary (AI-generated)", H2)]
        story += [_p(par) for par in assessment["ai_summary"].split("\n") if par.strip()]

    story.append(_p("Control details", H2))
    for r in assessment["results"]:
        story.append(Paragraph(f"<b>TCC {escape(r['control_id'])} - {escape(r['title'])}</b>", BODY))
        story.append(_status(r["status"]))
        story.append(_p(r["summary"]))
        if r["evidence"]:
            story += [Spacer(1, 4), _evidence_table(r["evidence"])]
            if len(r["evidence"]) > 12:
                story.append(_p(f"... and {len(r['evidence']) - 12} more (see the web dashboard).", MUTED))
        if r["recommendation"]:
            story.append(Paragraph(f"<b>Recommendation:</b> {escape(r['recommendation'])}", BODY))
        story.append(Spacer(1, 12))

    story.append(_p("This is an automated, evidence-based self-assessment built on Wazuh data. It supports, "
                    "but does not replace, an official NCA compliance audit.", MUTED))
    doc.build(story)
    return buf.getvalue()
