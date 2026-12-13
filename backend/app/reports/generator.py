import hashlib
from collections import Counter
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.db.models import AIExplanation, Contract, Finding, Scan, ScanToolRun
from app.risk.scoring import RISK_SCORE_VERSION


def build_scan_report_pdf(
    *,
    contract: Contract,
    scan: Scan,
    tool_runs: list[ScanToolRun],
    findings: list[Finding],
    explanations_by_finding: dict[str, list[AIExplanation]],
) -> tuple[bytes, str]:
    """Generate a PDF security report and return (pdf_bytes, sha256_hex_digest)."""
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=LETTER,
        leftMargin=48,
        rightMargin=48,
        topMargin=48,
        bottomMargin=48,
        title=f"ChainShield Security Report - {contract.name}",
    )

    styles = getSampleStyleSheet()
    h1 = styles["Heading1"]
    h2 = styles["Heading2"]
    body = styles["BodyText"]
    small = ParagraphStyle("Small", parent=body, fontSize=8.5, leading=11, textColor=colors.grey)

    story: list[object] = []
    story.append(Paragraph("ChainShield Security Analysis Report", h1))
    story.append(Spacer(1, 6))
    story.append(
        Paragraph(
            "Disclaimer: ChainShield is an automated decision-support tool. "
            "Findings are not guaranteed to be complete or confirmed exploitable, "
            "and this report does not replace a manual professional security audit.",
            small,
        )
    )
    story.append(Spacer(1, 14))

    meta_rows = [
        ["Contract Name", escape(contract.name)],
        ["Filename", escape(contract.filename)],
        ["Source SHA-256", contract.source_hash],
        ["Compiler Pragma", escape(contract.compiler_version or "Not specified")],
        ["Scan ID", str(scan.id)],
        ["Scan Status", scan.status.value],
        ["Risk Score", f"{scan.risk_score if scan.risk_score is not None else 'N/A'} / 100 ({RISK_SCORE_VERSION})"],
        ["Completed At (UTC)", scan.completed_at.isoformat() if scan.completed_at else "N/A"],
    ]
    meta_table = Table(meta_rows, colWidths=[140, 360])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(meta_table)
    story.append(Spacer(1, 14))

    # Tool runs summary
    story.append(Paragraph("Analyzer Execution Summary", h2))
    tool_rows = [["Tool", "Version", "Status", "Duration (ms)", "Notes"]]
    for tr in tool_runs:
        tool_rows.append(
            [
                escape(tr.tool_name),
                escape(tr.tool_version or "-"),
                escape(tr.status),
                str(tr.duration_ms if tr.duration_ms is not None else "-"),
                escape((tr.error_summary or "OK")[:80]),
            ]
        )
    tool_table = Table(tool_rows, colWidths=[80, 70, 80, 80, 190])
    tool_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("PADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(tool_table)
    story.append(Spacer(1, 14))

    # Severity summary
    counts = Counter(f.severity.value for f in findings)
    story.append(Paragraph("Findings Summary", h2))
    summary_text = ", ".join(
        f"{sev}: {counts.get(sev, 0)}"
        for sev in ("Critical", "High", "Medium", "Low", "Informational")
    )
    story.append(Paragraph(escape(summary_text), body))
    story.append(Spacer(1, 10))

    if not findings:
        story.append(Paragraph("No findings were reported by the configured analyzers.", body))
    else:
        for idx, finding in enumerate(findings, start=1):
            loc = (
                f"{finding.file_path or contract.filename}:{finding.start_line}"
                if finding.start_line
                else (finding.file_path or contract.filename)
            )
            story.append(
                Paragraph(
                    f"<b>{idx}. [{escape(finding.severity.value)}] {escape(finding.title)}</b> "
                    f"({escape(finding.tool_name)} / {escape(finding.detector_id)})",
                    body,
                )
            )
            story.append(
                Paragraph(
                    f"Location: {escape(loc)} | Confidence: {escape(finding.confidence or 'N/A')}",
                    small,
                )
            )
            story.append(Paragraph(escape(finding.description), body))
            if finding.remediation:
                story.append(Paragraph(f"<i>Remediation:</i> {escape(finding.remediation)}", body))

            ai_list = explanations_by_finding.get(str(finding.id), [])
            if ai_list:
                latest = ai_list[0]
                story.append(
                    Paragraph(
                        f"<i>AI Advisory ({escape(latest.provider)}/{escape(latest.model)}):</i> "
                        f"{escape(latest.explanation)}",
                        small,
                    )
                )
            story.append(Spacer(1, 8))

    doc.build(story)
    pdf_bytes = buffer.getvalue()
    report_hash = hashlib.sha256(pdf_bytes).hexdigest()
    return pdf_bytes, report_hash
