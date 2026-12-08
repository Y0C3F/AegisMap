"""ReportLab PDF report generator."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def write_pdf_report(dataset: dict[str, Any], out_path: Path) -> Path:
    """Generate a structured professional PDF technical/executive report."""
    doc = SimpleDocTemplate(str(out_path), pagesize=letter, title=dataset["title"])
    styles = getSampleStyleSheet()
    story = []

    story.append(Paragraph(f"<b>NetMapper — {dataset['title']}</b>", styles["Title"]))
    story.append(Spacer(1, 8))
    story.append(
        Paragraph(
            f"<b>Generated (UTC):</b> {dataset['generated_at_utc']}<br/>"
            f"<b>Scope:</b> {dataset['scope']}<br/>"
            f"<b>Data Mode:</b> {dataset['mode']}",
            styles["Normal"],
        )
    )
    story.append(Spacer(1, 12))

    story.append(Paragraph("<b>1. Methodology</b>", styles["Heading2"]))
    story.append(Paragraph(dataset["methodology"], styles["Normal"]))
    story.append(Spacer(1, 10))

    summary = dataset["executive_summary"]
    story.append(Paragraph("<b>2. Executive Summary</b>", styles["Heading2"]))
    sum_table = Table(
        [
            ["Total Devices", str(summary.get("total_devices", 0)), "Active Devices", str(summary.get("active_devices", 0))],
            ["Unknown Devices", str(summary.get("unknown_devices", 0)), "Subnets", str(summary.get("subnets_discovered", 0))],
            ["Open Ports", str(summary.get("open_ports", 0)), "Security Findings", str(summary.get("open_findings", 0))],
        ],
        colWidths=[120, 100, 120, 100],
    )
    sum_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F1F5F9")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
            ]
        )
    )
    story.append(sum_table)
    story.append(Spacer(1, 12))

    story.append(Paragraph("<b>3. Technical Findings</b>", styles["Heading2"]))
    if dataset["technical_findings"]:
        rows = [["Severity", "Affected IP", "Finding", "Remediation"]]
        for f in dataset["technical_findings"][:25]:
            rows.append([f["severity"], f["affected_ip"], f["title"][:45], f["remediation"][:55]])
        ft = Table(rows, colWidths=[65, 85, 160, 180])
        ft.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                ]
            )
        )
        story.append(ft)
    else:
        story.append(Paragraph("No security exposure findings recorded.", styles["Normal"]))
    story.append(Spacer(1, 12))

    story.append(Paragraph("<b>4. Detailed Asset Inventory</b>", styles["Heading2"]))
    if dataset["asset_inventory"]:
        inv_rows = [["IP Address", "Hostname", "Classification", "Vendor", "Open Ports"]]
        for a in dataset["asset_inventory"][:40]:
            inv_rows.append(
                [
                    a["ip_address"],
                    str(a["hostname"])[:22],
                    a["classification"],
                    str(a["vendor"])[:18],
                    ", ".join(a["open_ports"][:5]),
                ]
            )
        it = Table(inv_rows, colWidths=[85, 110, 95, 95, 105])
        it.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                ]
            )
        )
        story.append(it)
    else:
        story.append(Paragraph("No assets discovered in scope.", styles["Normal"]))
    story.append(Spacer(1, 12))

    story.append(Paragraph("<b>5. Recommendations &amp; Limitations</b>", styles["Heading2"]))
    for rec in dataset["recommendations"]:
        story.append(Paragraph(f"• {rec}", styles["Normal"]))
    story.append(Spacer(1, 6))
    story.append(Paragraph(f"<i>Limitations: {dataset['limitations']}</i>", styles["Normal"]))

    doc.build(story)
    return out_path
