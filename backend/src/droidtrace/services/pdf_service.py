"""The safe PDF renderer (Phase 13, Slice C).

PDFs are rendered *exclusively* from a validated
:class:`droidtrace.services.report_schema.Report` — never directly from ORM
objects, from user-supplied HTML, or from unchecked Markdown. ReportLab
``Paragraph`` escapes markup, so analyst-controlled strings (APK strings,
manifest text, resource names, trace payloads) can never become a script,
a template injection, or an external resource request.

Nothing active is ever embedded: no JavaScript, no remote images, no remote
stylesheets, no arbitrary URL loading, no user-supplied fonts. The output is
a static document whose bytes are digest-addressed and whose digest is
bound to the saved report snapshot.

A successful render does not mean the underlying analysis is complete:
coverage, opacity and limitation information is rendered prominently so an
analyst cannot mistake a partial or failed analysis for a clean result.
"""

from __future__ import annotations

import hashlib
from html import escape
from io import BytesIO
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.flowables import Flowable

from droidtrace.core.logging import get_logger
from droidtrace.services.report_schema import Report, ReportFinding

logger = get_logger(__name__)

# ── Hard limits ────────────────────────────────────────────────────────

MAX_PAGES = 50
MAX_TABLE_ROWS = 200
MAX_FINDINGS_SHOWN = 200
MAX_STRING_LEN = 220
MAX_OUTPUT_BYTES = 50 * 1024 * 1024  # 50 MiB cap on the produced PDF


class PdfRenderError(Exception):
    """The PDF could not be produced safely."""


# ── Styles ─────────────────────────────────────────────────────────────


_BASE_STYLE = ParagraphStyle(
    "base",
    fontName="Helvetica",
    fontSize=9,
    leading=12,
    textColor=colors.HexColor("#1a1a1a"),
)

_TITLE_STYLE = ParagraphStyle(
    "title",
    parent=_BASE_STYLE,
    fontName="Helvetica-Bold",
    fontSize=17,
    leading=21,
    textColor=colors.HexColor("#0f172a"),
    spaceAfter=6,
)

_SECTION_STYLE = ParagraphStyle(
    "section",
    parent=_BASE_STYLE,
    fontName="Helvetica-Bold",
    fontSize=11.5,
    leading=15,
    textColor=colors.HexColor("#0f172a"),
    spaceBefore=14,
    spaceAfter=5,
)

_BODY_STYLE = ParagraphStyle(
    "body",
    parent=_BASE_STYLE,
    spaceAfter=4,
)

_SMALL_STYLE = ParagraphStyle(
    "small",
    parent=_BASE_STYLE,
    fontSize=7.5,
    leading=9.5,
    textColor=colors.HexColor("#475569"),
)

_CELL_STYLE = ParagraphStyle(
    "cell",
    parent=_BASE_STYLE,
    fontSize=7.5,
    leading=9.5,
    splitLongWords=1,
)

_CELL_BOLD_STYLE = ParagraphStyle(
    "cell_bold",
    parent=_CELL_STYLE,
    fontName="Helvetica-Bold",
)

_HEADER_CELL_STYLE = ParagraphStyle(
    "header_cell",
    parent=_CELL_BOLD_STYLE,
    textColor=colors.white,
)

_WARNING_STYLE = ParagraphStyle(
    "warning",
    parent=_BASE_STYLE,
    fontSize=8.5,
    leading=11,
    textColor=colors.HexColor("#7c2d12"),
    backColor=colors.HexColor("#fef3f2"),
    borderColor=colors.HexColor("#fca5a5"),
    borderWidth=0.5,
    borderPadding=6,
    spaceBefore=6,
    spaceAfter=6,
)


def _break_long_token(token: str, width: int = 200) -> str:
    """Insert break opportunities into a long run of non-space characters.

    A token with no spaces cannot wrap in a table cell, so a hostile or
    oversized value would overflow the page. Breaking it keeps the document
    bounded; the break points are zero-width spaces that render as nothing.
    """
    if len(token) <= width:
        return token
    return "\u200b".join(token[i : i + width] for i in range(0, len(token), width))


def _text(value: Any) -> str:
    """Render any value as a short, safe string for the page.

    Long values are truncated so a malicious or oversized field cannot
    inflate the document; the truncation is noted so nothing is silently
    dropped. Long runs without spaces are broken so they wrap in a cell.
    """
    if value is None:
        return ""
    if isinstance(value, list | tuple | dict | set):
        rendered = json_value(value)
    else:
        rendered = str(value)
    rendered = " ".join(_break_long_token(token) for token in rendered.split(" "))
    if len(rendered) > MAX_STRING_LEN:
        rendered = rendered[:MAX_STRING_LEN] + f" … ({len(rendered)} chars total)"
    return rendered


def json_value(value: Any) -> str:
    import json

    return json.dumps(value, ensure_ascii=True, sort_keys=True)


def _paragraph(text: str, style: ParagraphStyle = _BODY_STYLE) -> Paragraph:
    """A paragraph whose content is fully escaped."""
    return Paragraph(escape(_text(text)), style)


# ── Header / footer ──────────────────────────────────────────────────


def _header_footer(canvas: Flowable, doc: Any) -> None:
    """A fixed header and footer; the canvas is ours, never user input."""
    canvas.saveState()
    width, height = A4
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(colors.HexColor("#64748b"))
    canvas.drawString(16 * mm, height - 12 * mm, "DroidTrace — forensic analysis report")
    canvas.drawRightString(width - 16 * mm, height - 12 * mm, "Confidential — evidence summary")
    canvas.setStrokeColor(colors.HexColor("#cbd5e1"))
    canvas.setLineWidth(0.5)
    canvas.line(16 * mm, height - 14 * mm, width - 16 * mm, height - 14 * mm)
    canvas.line(16 * mm, 16 * mm, width - 16 * mm, 16 * mm)
    canvas.drawString(16 * mm, 10 * mm, "Page %d" % doc.page)
    canvas.drawRightString(
        width - 16 * mm,
        10 * mm,
        "sha256-bound to the saved report snapshot — not a proof of authenticity",
    )
    canvas.restoreState()


# ── Section builders ─────────────────────────────────────────────────


def _kv_table(rows: list[tuple[str, str]]) -> Table:
    data = [[_paragraph(k, _HEADER_CELL_STYLE), _paragraph(v)] for k, v in rows]
    table = Table(data, colWidths=[42 * mm, 118 * mm])
    table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    return table


def _findings_table(findings: list[ReportFinding]) -> Table:
    header = [
        _paragraph("Finding ID", _HEADER_CELL_STYLE),
        _paragraph("Title", _HEADER_CELL_STYLE),
        _paragraph("Rule", _HEADER_CELL_STYLE),
        _paragraph("Severity", _HEADER_CELL_STYLE),
        _paragraph("Engine", _HEADER_CELL_STYLE),
        _paragraph("Classification", _HEADER_CELL_STYLE),
    ]
    rows = [header]
    for f in findings[:MAX_FINDINGS_SHOWN]:
        rows.append(
            [
                _paragraph(f.finding_id),
                _paragraph(f.title),
                _paragraph(f.rule_id),
                _paragraph(f.severity),
                _paragraph(f"{f.engine} {f.engine_version or ''}".strip()),
                _paragraph(f.evidence_classification),
            ]
        )
    if len(findings) > MAX_FINDINGS_SHOWN:
        rows.append(
            [
                _paragraph(""),
                _paragraph(
                    f"{len(findings) - MAX_FINDINGS_SHOWN} more finding(s) omitted from the PDF; "
                    "the complete list is in the JSON report.",
                    _SMALL_STYLE,
                ),
                _paragraph(""),
                _paragraph(""),
                _paragraph(""),
                _paragraph(""),
            ]
        )
    table = Table(
        rows, colWidths=[22 * mm, 34 * mm, 26 * mm, 16 * mm, 24 * mm, 22 * mm], repeatRows=1
    )
    table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 3),
                ("RIGHTPADDING", (0, 0), (-1, -1), 3),
                ("TOPPADDING", (0, 0), (-1, -1), 2.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
            ]
        )
    )
    return table


def _generic_table(title: str, rows: list[list[str]], widths: list[float]) -> Table:
    data = [[_paragraph(title, _HEADER_CELL_STYLE)] + [_paragraph("") for _ in widths[1:]]]
    data += rows
    table = Table(data, colWidths=widths, repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 3),
                ("RIGHTPADDING", (0, 0), (-1, -1), 3),
                ("TOPPADDING", (0, 0), (-1, -1), 2.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
            ]
        )
    )
    return table


# ── The renderer ─────────────────────────────────────────────────────


def render_pdf(report: Report) -> bytes:
    """Render one validated report to a PDF byte string.

    The report must already be a validated :class:`Report`; this function
    does not re-validate, so callers must construct it through the report
    service. Every analyst-controlled string is escaped. No external
    resource is fetched and no active content is embedded.
    """
    try:
        return _render_pdf(report)
    except PdfRenderError:
        raise
    except Exception as exc:  # noqa: BLE001 - a render failure is a safe error
        logger.warning("pdf_render_failed", error=str(exc)[:200])
        raise PdfRenderError(f"the report could not be rendered to PDF: {exc}") from None


def _render_pdf(report: Report) -> bytes:
    from reportlab.platypus import SimpleDocTemplate

    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=20 * mm,
        bottomMargin=22 * mm,
        title=f"DroidTrace report {report.report_id[:12]}",
        author="DroidTrace API",
        subject="Forensic analysis report",
        creator="DroidTrace",
    )

    story: list[Flowable] = []

    # ── Identity ───────────────────────────────────────────────────
    story.append(_paragraph("DroidTrace Forensic Report", _TITLE_STYLE))
    story.append(
        _kv_table(
            [
                ("Report ID", report.report_id),
                ("Schema version", report.schema_version),
                ("Case", f"{report.case.name} ({report.case.case_id})"),
                ("Analysis run", report.analysis_run_id),
                (
                    "Artifact",
                    f"{report.artifact.original_filename} ({report.artifact.sha256[:16]}…)",
                ),
                ("Created at", report.created_at),
                ("Created by", report.created_by),
                ("Report digest", report.digest),
                (
                    "Integrity",
                    "sha256 over the canonical JSON payload. Detects changed or truncated bytes; "
                    "does not prove acquisition authenticity or chain of custody.",
                ),
            ]
        )
    )
    story.append(Spacer(1, 6))

    # ── Honest state banner ────────────────────────────────────────
    missing = []
    if report.triage_score is None:
        missing.append("triage priority not computed")
    if report.opacity is None:
        missing.append("opacity not computed")
    if report.coverage is None:
        missing.append("coverage not computed")
    if missing:
        story.append(
            Paragraph(
                '<font color="#7c2d12"><b>Analysis incomplete.</b> '
                + "; ".join(missing)
                + ". The absence of a value is not a clean result.</font>",
                _WARNING_STYLE,
            )
        )
    story.append(Spacer(1, 4))

    # ── Engine runs ────────────────────────────────────────────────
    story.append(_paragraph("Engine runs", _SECTION_STYLE))
    if report.engine_runs:
        rows = [
            [
                _paragraph(r.engine, _CELL_BOLD_STYLE),
                _paragraph(f"{r.engine_version} / {r.ruleset_version or '-'}"),
                _paragraph(r.outcome),
                _paragraph(r.status),
                _paragraph(str(r.findings_count)),
                _paragraph(r.reason or "-", _SMALL_STYLE),
            ]
            for r in report.engine_runs[:MAX_TABLE_ROWS]
        ]
        story.append(
            _generic_table(
                "",
                rows,
                [30 * mm, 30 * mm, 26 * mm, 18 * mm, 14 * mm, 26 * mm],
            )
        )
    else:
        story.append(_paragraph("No engine runs recorded for this analysis run."))
    story.append(Spacer(1, 4))

    # ── Findings ───────────────────────────────────────────────────
    story.append(_paragraph("Findings", _SECTION_STYLE))
    if report.findings:
        story.append(_findings_table(report.findings[:MAX_FINDINGS_SHOWN]))
        story.append(Spacer(1, 4))
        story.append(
            _paragraph(
                f"{len(report.findings)} finding(s) recorded. "
                + (
                    f"Only the first {MAX_FINDINGS_SHOWN} are shown here; "
                    "the complete list with evidence references is in the JSON report."
                    if len(report.findings) > MAX_FINDINGS_SHOWN
                    else ""
                ),
                _SMALL_STYLE,
            )
        )
    else:
        story.append(_paragraph("No findings were recorded."))
    story.append(Spacer(1, 4))

    # ── The three separate outputs ─────────────────────────────────
    story.append(_paragraph("Analysis surface — priority, opacity, coverage", _SECTION_STYLE))
    story.append(
        _paragraph(
            "These are three separate values that answer three separate questions. "
            "They are never summed, and none of them is a probability of malware.",
            _SMALL_STYLE,
        )
    )
    if report.triage_score is not None:
        ts = report.triage_score
        story.append(
            _paragraph(
                "Triage priority",
                ParagraphStyle("t", parent=_BASE_STYLE, fontName="Helvetica-Bold", fontSize=9.5),
            )
        )
        story.append(
            _kv_table(
                [
                    ("Score", f"{ts.score} ({ts.band})"),
                    ("Band meaning", ts.band_meaning),
                    ("Interpretation", ts.interpretation),
                    ("Limitations", ts.limitations),
                    ("Policy", f"{ts.policy_name} {ts.policy_version}"),
                    ("Contributions", str(ts.contribution_count)),
                ]
            )
        )
    else:
        story.append(_paragraph("Triage priority: not computed.", _SMALL_STYLE))
    story.append(Spacer(1, 4))

    if report.opacity is not None:
        op = report.opacity
        story.append(
            _paragraph(
                "Analysis opacity",
                ParagraphStyle("o", parent=_BASE_STYLE, fontName="Helvetica-Bold", fontSize=9.5),
            )
        )
        story.append(
            _kv_table(
                [
                    (
                        "Score",
                        f"{op.score} (concealment {op.concealment_score}, limits {op.limit_score})",
                    ),
                    ("State", op.state),
                    ("Interpretation", op.interpretation),
                    ("Limitations", op.limitations),
                ]
            )
        )
    else:
        story.append(_paragraph("Opacity: not computed.", _SMALL_STYLE))
    story.append(Spacer(1, 4))

    if report.coverage is not None:
        cov = report.coverage
        story.append(
            _paragraph(
                "Coverage",
                ParagraphStyle("c", parent=_BASE_STYLE, fontName="Helvetica-Bold", fontSize=9.5),
            )
        )
        story.append(
            _kv_table(
                [
                    ("Completed", f"{cov.completed_module_percent}%"),
                    (
                        "Modules",
                        f"{cov.succeeded_count} succeeded / {cov.partial_count} partial / {cov.failed_count} failed / {cov.skipped_count} skipped",
                    ),
                    ("State", cov.state),
                    ("Interpretation", cov.interpretation),
                    ("Limitations", cov.limitations),
                ]
            )
        )
    else:
        story.append(_paragraph("Coverage: not computed.", _SMALL_STYLE))
    story.append(Spacer(1, 4))

    # ── Graph / comparison / timeline (when available) ─────────────
    if report.graph is not None:
        story.append(PageBreak())
        story.append(_paragraph("Evidence graph", _SECTION_STYLE))
        g = report.graph
        story.append(
            _kv_table(
                [
                    ("Schema version", g.schema_version),
                    ("Nodes", str(g.node_count)),
                    ("Edges", str(g.edge_count)),
                    ("Caveat", g.caveat),
                ]
            )
        )
        story.append(
            _paragraph(
                "A graph edge states a relationship between two records. It never establishes "
                "causation, attribution, or that a behavior is malicious.",
                _SMALL_STYLE,
            )
        )
    if report.comparison is not None:
        story.append(PageBreak())
        story.append(_paragraph("Artifact comparison", _SECTION_STYLE))
        c = report.comparison
        story.append(
            _kv_table(
                [
                    ("Outcome", c.outcome),
                    ("Left artifact", c.left_artifact_sha256[:16] + "…"),
                    ("Right artifact", c.right_artifact_sha256[:16] + "…"),
                    ("Configuration digest", c.configuration_digest[:16] + "…"),
                    ("Caveat", c.caveat),
                ]
            )
        )
    if report.timeline is not None:
        story.append(PageBreak())
        story.append(_paragraph("Timeline context", _SECTION_STYLE))
        t = report.timeline
        story.append(
            _kv_table(
                [
                    ("Ordering rule", t.ordering_rule),
                    ("Entries", str(len(t.entries))),
                    ("Limitations", "; ".join(t.limitations) or "none recorded"),
                ]
            )
        )
        for entry in t.entries[:MAX_TABLE_ROWS]:
            story.append(
                _paragraph(
                    f"{entry.entry_id} — {entry.event_type} ({entry.time_quality}) "
                    f"{entry.timestamp or 'no timestamp'} — {entry.classification}",
                    _SMALL_STYLE,
                )
            )

    # ── Limitations ────────────────────────────────────────────────
    story.append(Spacer(1, 8))
    story.append(_paragraph("Limitations and honest statements", _SECTION_STYLE))
    limitations = []
    if report.coverage is not None and report.coverage.limitations:
        limitations.append("Coverage: " + report.coverage.limitations)
    if report.opacity is not None and report.opacity.limitations:
        limitations.append("Opacity: " + report.opacity.limitations)
    if report.triage_score is not None and report.triage_score.limitations:
        limitations.append("Triage: " + report.triage_score.limitations)
    if report.timeline is not None and t is not None and t.limitations:
        limitations.extend(t.limitations)
    limitations.append(
        "This report summarizes stored analysis results. A missing value means the "
        "corresponding analysis was not performed or not computed — it is not a clean result. "
        "A checksum bound to this report detects changed bytes; it does not establish that an "
        "observation is true or that evidence was acquired intact."
    )
    for lim in limitations:
        story.append(_paragraph("• " + lim, _SMALL_STYLE))

    story.append(Spacer(1, 10))
    story.append(
        _paragraph(
            "End of report. Generated from persisted evidence only; no analysis was "
            "(re)run while producing this document.",
            _SMALL_STYLE,
        )
    )

    try:
        doc.build(story, onFirstPage=_header_footer, onLaterPages=_header_footer)
    except Exception as exc:
        raise PdfRenderError(f"the PDF document could not be completed: {exc}") from None

    pdf_bytes = buffer.getvalue()
    if len(pdf_bytes) > MAX_OUTPUT_BYTES:
        raise PdfRenderError(
            f"the rendered PDF is {len(pdf_bytes)} bytes, over the {MAX_OUTPUT_BYTES} byte limit"
        )
    return pdf_bytes


def pdf_digest(pdf_bytes: bytes) -> str:
    """The SHA-256 digest of the rendered PDF bytes."""
    return hashlib.sha256(pdf_bytes).hexdigest()


__all__ = [
    "render_pdf",
    "pdf_digest",
    "PdfRenderError",
    "MAX_PAGES",
    "MAX_TABLE_ROWS",
    "MAX_FINDINGS_SHOWN",
]
