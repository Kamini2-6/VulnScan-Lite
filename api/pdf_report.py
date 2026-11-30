from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (KeepTogether, Paragraph, Preformatted,
                                SimpleDocTemplate, Spacer, Table, TableStyle)

TEAL = colors.HexColor("#0F766E")
GRAY = colors.HexColor("#475569")
RED = colors.HexColor("#B42318")
GREEN = colors.HexColor("#067647")
AMBER = colors.HexColor("#B45309")


def _label(name: str) -> str:
    return name.replace("_", " ").replace("-", " ")


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(GRAY)
    canvas.drawString(18 * mm, 10 * mm,
        "VulnScan Lite - passive analysis only. Only scan websites you own.")
    canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def build_pdf(result: dict, created_at: str) -> bytes:
    buf = BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
        topMargin=16 * mm, bottomMargin=18 * mm,
        title="VulnScan Lite Security Report")

    base = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=base["Heading1"], fontSize=20,
                        textColor=TEAL, spaceAfter=2)
    h2 = ParagraphStyle("h2", parent=base["Heading2"], fontSize=13,
                        spaceBefore=14, spaceAfter=6)
    body = ParagraphStyle("body", parent=base["BodyText"], fontSize=9.5, leading=13)
    small = ParagraphStyle("small", parent=body, fontSize=8, leading=10,
                           textColor=GRAY)
    code = ParagraphStyle(
        "code", parent=base["Code"], fontName="Courier", fontSize=8, leading=10,
        textColor=colors.HexColor("#E2E8F0"),
        backColor=colors.HexColor("#0F172A"), borderPadding=6,
        leftIndent=6, rightIndent=6, spaceBefore=4, spaceAfter=12)

    score, grade = result["score"], result["grade"]
    color = GREEN if score >= 75 else AMBER if score >= 55 else RED
    when = created_at[:16].replace("T", " ") + " UTC"

    story = [
        Paragraph("VulnScan Lite - Security Report", h1),
        Paragraph(f"Target: {escape(result['target'])}<br/>Scanned: {when}", body),
        Spacer(1, 10),
    ]

    big = ParagraphStyle("big", parent=body, fontSize=34, leading=38,
                         textColor=color, alignment=1)
    summary = Table(
        [[Paragraph(f"<b>{escape(grade)}</b>", big),
          Paragraph(f"<b>Score: {score} / 100</b><br/>"
                    f"{len(result['passed'])} checks passed, "
                    f"{len(result['failed'])} need attention.", body)]],
        colWidths=[40 * mm, 120 * mm])
    summary.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), 0.8, colors.HexColor("#CBD5E1")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
    ]))
    story += [summary, Paragraph("Checks", h2)]

    rows = [[Paragraph("<b>Check</b>", body), Paragraph("<b>Module</b>", body),
             Paragraph("<b>Result</b>", body), Paragraph("<b>Points</b>", body)]]
    ordered = ([(c, False) for c in result["failed"]] +
               [(c, True) for c in result["passed"]])
    for c, ok in ordered:
        rows.append([
            Paragraph(f"<b>{escape(_label(c['name']))}</b><br/>"
                      f"<font size=8 color='#475569'>{escape(c['detail'])}</font>",
                      body),
            Paragraph(escape(c["module"]), body),
            Paragraph(f"<font color='{'#067647' if ok else '#B42318'}'>"
                      f"<b>{'Passed' if ok else 'Failed'}</b></font>", body),
            Paragraph(f"{c['points']:+d}", body),
        ])
    table = Table(rows, colWidths=[88 * mm, 26 * mm, 24 * mm, 22 * mm],
                  repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F1F5F9")),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, colors.HexColor("#E2E8F0")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(table)

    fixes = [c for c in result["failed"] if c.get("fix")]
    if fixes:
        story.append(Paragraph("How to fix", h2))
        for c in fixes:
            story.append(KeepTogether([
                Paragraph(f"<b>{escape(_label(c['name']))}</b>", body),
                Preformatted(c["fix"], code),
            ]))

    story.append(Spacer(1, 8))
    story.append(Paragraph(
        "This report comes from passive checks only (one page request and a "
        "TLS handshake). It is not a full security audit.", small))

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buf.getvalue()