"""PDF report (ReportLab). Evidence text comes from strangers' servers, so every string is
escaped before it reaches ReportLab's mini-markup parser (otherwise a banner containing
<b> or <font ...> could change the document's look or crash it)."""
import io
import textwrap
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (Flowable, KeepTogether, Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table,
                                TableStyle)

INK, MUTED = colors.HexColor("#16222B"), colors.HexColor("#5B6B77")
PASS_C, FAIL_C, UNK_C = colors.HexColor("#0F7B4F"), colors.HexColor("#B3261E"), colors.HexColor("#6B7280")
RULE = colors.HexColor("#CBD5DC")
STATUS_LABEL = {"pass": ("PASS", PASS_C), "fail": ("FAIL", FAIL_C), "unknown": ("UNKNOWN", UNK_C)}


def _t(value):
    """Plain text -> safe for ReportLab: Latin-1 only (built-in fonts), then XML-escaped."""
    return escape(str(value if value is not None else "").encode("latin-1", "replace").decode("latin-1"))


def grade_color(grade):
    if grade in ("A+", "A", "B+"):
        return PASS_C
    if grade in ("B", "C"):
        return colors.HexColor("#A15C00")
    if grade in ("D", "F"):
        return FAIL_C
    return UNK_C


class Gauge(Flowable):
    """Semicircle score gauge drawn with plain canvas calls."""

    def __init__(self, score, grade, width=70 * mm, height=40 * mm):
        super().__init__()
        self.score, self.grade, self.width, self.height = score, grade, width, height

    def draw(self):
        c, r = self.canv, 30 * mm
        cx, cy = self.width / 2, 6 * mm
        box = (cx - r, cy - r, cx + r, cy + r)
        c.setLineWidth(11)
        c.setLineCap(0)
        c.setStrokeColor(RULE)
        c.arc(*box, startAng=0, extent=180)
        if self.score:
            c.setStrokeColor(grade_color(self.grade))
            sweep = 180 * self.score / 100
            c.arc(*box, startAng=180 - sweep, extent=sweep)
        c.setFillColor(INK)
        c.setFont("Helvetica-Bold", 30)
        c.drawCentredString(cx, cy + 8 * mm, "n/a" if self.score is None else str(self.score))
        c.setFont("Helvetica", 9)
        c.setFillColor(MUTED)
        c.drawCentredString(cx, cy + 2 * mm, "out of 100")
        c.setFillColor(grade_color(self.grade))
        c.setFont("Helvetica-Bold", 14)
        c.drawCentredString(cx, cy - 6 * mm, f"Grade {self.grade}")


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(MUTED)
    canvas.drawString(18 * mm, 10 * mm, "VulnScan Lite - passive analysis only. Only scan websites you own.")
    canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def build_pdf(report):
    ss = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=ss["BodyText"], fontName="Helvetica", fontSize=9.5, leading=13, textColor=INK)
    small = ParagraphStyle("small", parent=body, fontSize=8.5, leading=11.5, textColor=MUTED)
    h1 = ParagraphStyle("h1", parent=body, fontName="Helvetica-Bold", fontSize=20, leading=24, spaceAfter=4)
    h2 = ParagraphStyle("h2", parent=body, fontName="Helvetica-Bold", fontSize=12.5, leading=16, spaceBefore=14, spaceAfter=6)
    cell = ParagraphStyle("cell", parent=body, fontSize=8.8, leading=11.5, alignment=TA_LEFT)
    code = ParagraphStyle("code", parent=body, fontName="Courier", fontSize=7.8, leading=10)

    cov, summ, titles = report["coverage"], report["summary"], report.get("titles", {})
    story = [Paragraph("Security health report", h1),
             Paragraph(f"<b>{_t(report['target'])}</b>", body)]
    if report.get("final_url") and report["final_url"] != report["target"]:
        story.append(Paragraph(f"Final address after redirects: {_t(report['final_url'])}", small))
    when = report.get("observed_at") or report["processed_at"]
    story += [Paragraph(f"Checked {_t(when)} (UTC) - scoring scheme {_t(report['scheme_version'])}", small),
              Spacer(1, 8)]

    left = Gauge(report["score"], report["grade"])
    facts = Table([
        [Paragraph("<b>Passed</b>", cell), Paragraph(str(summ["pass"]), cell)],
        [Paragraph("<b>Failed</b>", cell), Paragraph(str(summ["fail"]), cell)],
        [Paragraph("<b>Could not check</b>", cell), Paragraph(str(summ["unknown"]), cell)],
        [Paragraph("<b>Coverage</b>", cell),
         Paragraph(f"{round(cov['ratio'] * 100)}% ({cov['assessed_checks']} of {cov['total_checks']} checks)", cell)],
    ], colWidths=[35 * mm, 55 * mm])
    facts.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, -1), 0.4, RULE), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                               ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))
    top = Table([[left, facts]], colWidths=[80 * mm, 94 * mm])
    top.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))
    story += [top]
    if report["grade"] == "N/A":
        story.append(Paragraph("No grade was given: too few checks could be assessed for a fair score.", small))
    story.append(Paragraph("UNKNOWN means the check could not be assessed. Unknown checks are never counted as "
                           "passed; they lower coverage instead of changing the score.", small))

    story.append(Paragraph("Results", h2))
    rows = [[Paragraph("<b>Check</b>", cell), Paragraph("<b>Result</b>", cell), Paragraph("<b>Evidence</b>", cell)]]
    for f in report["findings"]:
        label, color = STATUS_LABEL[f["status"]]
        rows.append([Paragraph(_t(titles.get(f["check_id"], f["check_id"])), cell),
                     Paragraph(f'<font color="{color.hexval().replace("0x", "#")}"><b>{label}</b></font>', cell),
                     Paragraph(_t(f["evidence"]), cell)])
    table = Table(rows, colWidths=[50 * mm, 24 * mm, 100 * mm], repeatRows=1)
    table.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, -1), 0.4, RULE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EEF2F5")),
                               ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
    story.append(table)

    fails = [f for f in report["findings"] if f["status"] == "fail" and f.get("remediation")]
    if fails:
        story.append(Paragraph("How to fix", h2))
        for f in fails:
            snippet = "\n".join(textwrap.fill(line, 92, subsequent_indent="    ", break_on_hyphens=False, break_long_words=False)
                                for line in f["remediation"].splitlines())
            box = Table([[Preformatted(snippet.encode("latin-1", "replace").decode("latin-1"), code)]],
                        colWidths=[174 * mm])
            box.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F3F6F8")),
                                     ("BOX", (0, 0), (-1, -1), 0.4, RULE), ("LEFTPADDING", (0, 0), (-1, -1), 6),
                                     ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
            story.append(KeepTogether([Paragraph(f"<b>{_t(titles.get(f['check_id'], f['check_id']))}</b>", body),
                                       Spacer(1, 3), box, Spacer(1, 8)]))

    story.append(Spacer(1, 10))
    story.append(Paragraph(
        "This is a teaching score from a passive scan of publicly visible responses. It is not a penetration "
        "test and does not prove a site is secure or vulnerable. Version banners are unverified hints.", small))

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=18 * mm,
                            bottomMargin=18 * mm, title="Security health report", author="VulnScan Lite")
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buf.getvalue()
