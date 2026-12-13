"""PDF report for one saved analysis (Phase 8, Day 22).

Built with reportlab. Report text is escaped before it goes into the PDF,
because reportlab reads paragraph text as light markup: a scanner's title
containing tags must show as plain text, not change the layout.
"""

from __future__ import annotations

from io import BytesIO
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from reportlab.pdfgen import canvas as rl_canvas
MAX_FIELD_CHARS = 2000
SEVERITY_ORDER = ("Critical", "High", "Medium", "Low", "Info")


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

FOOTER_NOTE = "Confidential: contains scan results. Share only with people authorized for these targets."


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

def build_pdf(record: dict[str, Any]) -> bytes:
    """Render one saved analysis (as returned by AnalysisStore.get_analysis) to PDF bytes."""
    styles = getSampleStyleSheet()
    body = styles["BodyText"]
    small = ParagraphStyle("Small", parent=body, fontSize=9, leading=12)
    summary = record.get("summary") or {}
    counts = summary.get("severity_counts") or {}

    story: list[Any] = [
        Paragraph("VulnMind AI - Vulnerability Analysis Report", styles["Title"]),
        Paragraph(f"<b>Analysis ID:</b> {_safe(record.get('analysis_id'))}", body),
        Paragraph(f"<b>Created (UTC):</b> {_safe(record.get('created_at'))}", body),
        Paragraph(f"<b>Source type:</b> {_safe(record.get('source_type'))}", body),
        Spacer(1, 5 * mm),
        Paragraph("Summary", styles["Heading2"]),
    ]

    # Table cells are plain text, not markup, so they are not escaped.
    rows = [
        ["Overall risk", str(summary.get("overall_risk_level", ""))],
        ["Total risk score", str(summary.get("total_risk_score", ""))],
        ["Total findings", str(summary.get("total_findings", ""))],
        ["Needs manual review", str(summary.get("needs_manual_review", ""))],
    ]
    rows += [[f"{name} findings", str(counts.get(name, 0))] for name in SEVERITY_ORDER]
    table = Table(rows, colWidths=[60 * mm, 100 * mm])
    table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eeeeee")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story += [table, Spacer(1, 5 * mm), Paragraph("Findings", styles["Heading2"])]

    findings = record.get("vulnerabilities") or []
    if not findings:
        story.append(Paragraph("No findings in this analysis.", body))
    for index, vuln in enumerate(findings, start=1):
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

    story.append(Spacer(1, 4 * mm))
    story.append(
        Paragraph(
            "Scores are internal prioritization values, not CVSS. "
            "Verify each finding against the scan evidence before acting on it.",
            small,
        )
    )

    buffer = BytesIO()
    document = SimpleDocTemplate(buffer, pagesize=A4, title="VulnMind AI report", author="VulnMind AI")
    document.build(story, canvasmaker=_NumberedCanvas)
    return buffer.getvalue()
