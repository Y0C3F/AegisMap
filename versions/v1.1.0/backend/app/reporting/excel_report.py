"""OpenPyXL multi-sheet Excel report generator."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill


def write_excel_report(dataset: dict[str, Any], out_path: Path) -> Path:
    """Generate a styled multi-sheet Excel (.xlsx) workbook."""
    wb = Workbook()

    header_fill = PatternFill(start_color="0F172A", end_color="0F172A", fill_type="solid")
    header_font = Font(color="38BDF8", bold=True)

    # Sheet 1: Executive Summary
    ws_sum = wb.active
    ws_sum.title = "Executive Summary"
    ws_sum.append(["NetMapper Report", dataset["title"]])
    ws_sum.append(["Generated At (UTC)", dataset["generated_at_utc"]])
    ws_sum.append(["Scope", dataset["scope"]])
    ws_sum.append(["Mode", dataset["mode"]])
    ws_sum.append(["Methodology", dataset["methodology"]])
    ws_sum.append(["Limitations", dataset["limitations"]])
    ws_sum.append([])
    ws_sum.append(["Metric", "Value"])
    for k, v in dataset["executive_summary"].items():
        if isinstance(v, (int, str, float)):
            ws_sum.append([k, v])

    # Sheet 2: Asset Inventory
    ws_inv = wb.create_sheet("Asset Inventory")
    inv_headers = [
        "IP Address",
        "MAC Address",
        "Vendor",
        "Hostname",
        "Classification",
        "Confidence",
        "OS Estimate",
        "Subnet",
        "Investigation Status",
        "Open Ports",
    ]
    ws_inv.append(inv_headers)
    for cell in ws_inv[1]:
        cell.fill = header_fill
        cell.font = header_font
    for row in dataset["asset_inventory"]:
        ws_inv.append(
            [
                row["ip_address"],
                row["mac_address"],
                row["vendor"],
                row["hostname"],
                row["classification"],
                row["confidence"],
                row["os_estimate"],
                row["subnet"],
                row["investigation_status"],
                ", ".join(row["open_ports"]),
            ]
        )

    # Sheet 3: Security Findings
    ws_sec = wb.create_sheet("Security Findings")
    sec_headers = ["Severity", "Title", "Affected IP", "Category", "Evidence", "Remediation"]
    ws_sec.append(sec_headers)
    for cell in ws_sec[1]:
        cell.fill = header_fill
        cell.font = header_font
    for f in dataset["technical_findings"]:
        ws_sec.append(
            [f["severity"], f["title"], f["affected_ip"], f["category"], f["evidence"], f["remediation"]]
        )

    # Sheet 4: Network Changes
    ws_chg = wb.create_sheet("Network Changes")
    chg_headers = ["Severity", "Change Type", "Summary", "Detected At"]
    ws_chg.append(chg_headers)
    for cell in ws_chg[1]:
        cell.fill = header_fill
        cell.font = header_font
    for c in dataset["network_changes"]:
        ws_chg.append([c["severity"], c["change_type"], c["summary"], c["detected_at"]])

    wb.save(str(out_path))
    return out_path
