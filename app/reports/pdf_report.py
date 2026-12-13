"""PDF reports for saved analyses.

Built with reportlab. Report text is escaped before it goes into the PDF,
because reportlab reads paragraph text as light markup: a scanner's title
containing tags must show as plain text, not change the layout.

build_pdf: one analysis. build_combined_pdf: several, with an overview first.
"""

from __future__ import annotations

from io import BytesIO
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, StyleSheet1, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas as rl_canvas
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

MAX_FIELD_CHARS = 2000
SEVERITY_ORDER = ("Critical", "High", "Medium", "Low", "Info")
FOOTER_NOTE = "Confidential: contains scan results. Share only with people authorized for these targets."
CLOSING_NOTE = (
    "Scores are internal prioritization values, not CVSS. "
    "Verify each finding against the scan evidence before acting on it."
)


def _safe(value: Any) -> str:
    """Escaped text for a Paragraph, cut to a sane length."""
    if value is None:
        return ""
    text = str(value)
    if len(text) > MAX_FIELD_CHARS:
        text = text[:MAX_FIELD_CHARS] + " ..."
    return escape(text)


def _severity_name(value: Any) -> str:
    if isinstance(value, dict):
        return str(value.get("name", ""))
    return str(value or "")


def _int(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}

class _NumberedCanvas(rl_canvas.Canvas):
    """Canvas that writes 'Page X of Y' and a confidentiality note on every page.

    The total page count is only known at the end, so each page is held back
    until save(), then drawn with the final count.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._held_pages: list[dict[str, Any]] = []

    def showPage(self) -> None:
        self._held_pages.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        total = len(self._held_pages)
        for state in self._held_pages:
            self.__dict__.update(state)
            self._draw_footer(total)
            super().showPage()
        super().save()

    def _draw_footer(self, total: int) -> None:
        self.saveState()
        self.setFont("Helvetica", 8)
        self.setFillGray(0.4)
        self.drawString(20 * mm, 12 * mm, FOOTER_NOTE)
        self.drawRightString(A4[0] - 20 * mm, 12 * mm, f"Page {self._pageNumber} of {total}")
        self.restoreState()


def _grid(rows: list[list[str]], widths: list[float], header: bool = False) -> Table:
    """A plain-text table (cells are not markup, so they are not escaped)."""
    table = Table(rows, colWidths=widths)
    style = [
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]
    if header:
        style.append(("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eeeeee")))
    else:
        style.append(("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eeeeee")))
    table.setStyle(TableStyle(style))
    return table


def _summary_table(summary: dict[str, Any]) -> Table:
    counts = _dict(summary.get("severity_counts"))
    rows = [
        ["Overall risk", str(summary.get("overall_risk_level", ""))],
        ["Total risk score", str(summary.get("total_risk_score", ""))],
        ["Total findings", str(summary.get("total_findings", ""))],
        ["Needs manual review", str(summary.get("needs_manual_review", ""))],
    ]
    rows += [[f"{name} findings", str(counts.get(name, 0))] for name in SEVERITY_ORDER]
    return _grid(rows, [60 * mm, 100 * mm])


def _findings_story(findings: list[Any], styles: StyleSheet1, small: ParagraphStyle) -> list[Any]:
    body = styles["BodyText"]
    story: list[Any] = []
    if not findings:
        story.append(Paragraph("No findings in this analysis.", body))
    for index, vuln in enumerate(findings, start=1):
        if not isinstance(vuln, dict):
            continue
        story.append(Paragraph(f"{index}. {_safe(vuln.get('title') or '(untitled)')}", styles["Heading3"]))
        fields = [
            ("Severity", _severity_name(vuln.get("severity"))),
            ("Asset", vuln.get("affected_asset")),
            ("Confidence", vuln.get("confidence")),
            ("Risk score", vuln.get("risk_score")),
            ("CVSS score", vuln.get("cvss_score")),
            ("CVSS vector", vuln.get("cvss_vector")),
            ("CWE", vuln.get("cwe_id")),
        ]
        for label, value in fields:
            if value not in (None, ""):
                story.append(Paragraph(f"<b>{label}:</b> {_safe(value)}", small))
        for label, key in (
            ("Description", "description"),
            ("Evidence", "evidence"),
            ("Recommendation", "recommendation"),
        ):
            if vuln.get(key):
                story.append(Paragraph(f"<b>{label}:</b> {_safe(vuln[key])}", small))
        story.append(Spacer(1, 3 * mm))
    return story


def _record_story(record: dict[str, Any], styles: StyleSheet1, small: ParagraphStyle) -> list[Any]:
    """Metadata, summary table and findings for one analysis."""
    body = styles["BodyText"]
    findings = record.get("vulnerabilities")
    return [
        Paragraph(f"<b>Analysis ID:</b> {_safe(record.get('analysis_id'))}", body),
        Paragraph(f"<b>Created (UTC):</b> {_safe(record.get('created_at'))}", body),
        Paragraph(f"<b>Source type:</b> {_safe(record.get('source_type'))}", body),
        Spacer(1, 5 * mm),
        Paragraph("Summary", styles["Heading2"]),
        _summary_table(_dict(record.get("summary"))),
        Spacer(1, 5 * mm),
        Paragraph("Findings", styles["Heading2"]),
        *_findings_story(findings if isinstance(findings, list) else [], styles, small),
    ]


def _render(story: list[Any]) -> bytes:
    buffer = BytesIO()
    document = SimpleDocTemplate(buffer, pagesize=A4, title="VulnMind AI report", author="VulnMind AI")
    document.build(story, canvasmaker=_NumberedCanvas)
    return buffer.getvalue()


def _styles() -> tuple[StyleSheet1, ParagraphStyle]:
    styles = getSampleStyleSheet()
    return styles, ParagraphStyle("Small", parent=styles["BodyText"], fontSize=9, leading=12)


def build_pdf(record: dict[str, Any]) -> bytes:
    """Render one saved analysis (as returned by AnalysisStore.get_analysis) to PDF bytes."""
    styles, small = _styles()
    story: list[Any] = [Paragraph("VulnMind AI - Vulnerability Analysis Report", styles["Title"])]
    story += _record_story(record, styles, small)
    story += [Spacer(1, 4 * mm), Paragraph(CLOSING_NOTE, small)]
    return _render(story)


def build_combined_pdf(records: list[dict[str, Any]]) -> bytes:
    """Render several saved analyses into one PDF: an overview, then one section per analysis."""
    if not records:
        raise ValueError("At least one analysis is required.")
    styles, small = _styles()

    overview = [["#", "Created (UTC)", "Source", "Risk", "Score", "Findings"]]
    total_findings = total_score = 0
    severity_totals = {name: 0 for name in SEVERITY_ORDER}
    highest = len(SEVERITY_ORDER)
    for number, record in enumerate(records, start=1):
        summary = _dict(record.get("summary"))
        level = str(summary.get("overall_risk_level", ""))
        overview.append(
            [
                str(number),
                str(record.get("created_at", "")),
                str(record.get("source_type", "")),
                level,
                str(summary.get("total_risk_score", "")),
                str(summary.get("total_findings", "")),
            ]
        )
        total_findings += _int(summary.get("total_findings"))
        total_score += _int(summary.get("total_risk_score"))
        for name in SEVERITY_ORDER:
            severity_totals[name] += _int(_dict(summary.get("severity_counts")).get(name))
        if level in SEVERITY_ORDER:
            highest = min(highest, SEVERITY_ORDER.index(level))

    totals = [
        ["Reports included", str(len(records))],
        ["Highest overall risk", SEVERITY_ORDER[highest] if highest < len(SEVERITY_ORDER) else "n/a"],
        ["Total findings", str(total_findings)],
        ["Sum of risk scores", str(total_score)],
    ]
    totals += [[f"{name} findings", str(count)] for name, count in severity_totals.items()]

    story: list[Any] = [
        Paragraph("VulnMind AI - Combined Analysis Report", styles["Title"]),
        Paragraph("Overview", styles["Heading2"]),
        _grid(overview, [10 * mm, 55 * mm, 20 * mm, 30 * mm, 20 * mm, 35 * mm], header=True),
        Spacer(1, 5 * mm),
        Paragraph("Totals across all reports", styles["Heading2"]),
        _grid(totals, [60 * mm, 100 * mm]),
        Spacer(1, 4 * mm),
        Paragraph(
            "The sum of risk scores adds each report's internal score. The same finding appearing "
            "in several reports is counted in each of them.",
            small,
        ),
    ]
    for number, record in enumerate(records, start=1):
        story.append(PageBreak())
        story.append(Paragraph(f"Report {number} of {len(records)}", styles["Heading1"]))
        story += _record_story(record, styles, small)
    story += [Spacer(1, 4 * mm), Paragraph(CLOSING_NOTE, small)]
    return _render(story)
