"""JSON & CSV report generation and shared report dataset builder."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from backend.app.database.models import Device, DeviceChange, Scan, SecurityFinding
from backend.app.database.repositories import get_overview_metrics

REPORT_TEMPLATES = {
    "network_discovery": "Network Discovery Report",
    "network_inventory": "Network Inventory Report",
    "network_topology": "Network Topology Report",
    "unknown_devices": "Unknown Devices Report",
    "ports_services": "Open Ports & Services Report",
    "network_changes": "Network Changes Report",
    "security_exposure": "Security Exposure Report",
    "executive_summary": "Executive Summary Report",
}


def build_report_dataset(
    db: Session,
    report_type: str,
    scope: str = "All Authorized Subnets",
    include_demo: bool = False,
) -> dict[str, Any]:
    """Assemble structured data for any of the 8 NetMapper report templates."""
    title = REPORT_TEMPLATES.get(report_type, "NetMapper Technical Report")
    overview = get_overview_metrics(db, include_demo=include_demo)
    devices = db.query(Device).filter(Device.is_demo == include_demo).order_by(Device.ip_address.asc()).all()
    findings = (
        db.query(SecurityFinding)
        .join(Device, SecurityFinding.device_id == Device.id)
        .filter(Device.is_demo == include_demo)
        .all()
    )
    changes = (
        db.query(DeviceChange)
        .join(Scan, DeviceChange.compare_scan_id == Scan.id)
        .filter(Scan.is_demo == include_demo)
        .order_by(DeviceChange.detected_at.desc())
        .all()
    )

    asset_rows = []
    for d in devices:
        if report_type == "unknown_devices" and not d.is_unknown:
            continue
        asset_rows.append(
            {
                "ip_address": d.ip_address,
                "mac_address": d.mac_address or "-",
                "vendor": d.vendor or "Unknown",
                "hostname": d.hostname or "-",
                "classification": d.classification,
                "confidence": d.classification_confidence,
                "os_estimate": d.os_estimate or "-",
                "subnet": d.subnet or "-",
                "is_unknown": d.is_unknown,
                "investigation_status": d.investigation_status,
                "open_ports": [f"{p.port_number}/{p.protocol}" for p in d.ports if p.state == "open"],
                "services": [f"{s.name} ({s.product or ''} {s.version or ''})".strip() for s in d.services],
            }
        )

    finding_rows = [
        {
            "title": f.title,
            "severity": f.severity,
            "category": f.category,
            "affected_ip": f.device.ip_address if f.device else "-",
            "evidence": f.evidence,
            "remediation": f.remediation,
            "detected_at": f.detected_at.isoformat(),
        }
        for f in findings
    ]

    change_rows = [
        {
            "change_type": c.change_type,
            "severity": c.severity,
            "summary": c.summary,
            "detected_at": c.detected_at.isoformat(),
        }
        for c in changes
    ]

    return {
        "title": title,
        "report_type": report_type,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "scope": scope,
        "mode": "DEMO" if include_demo else "PRODUCTION",
        "methodology": (
            "Authorized active TCP/ICMP/ARP discovery using Nmap and Scapy within explicitly "
            "approved IPv4 CIDR scopes. Device classifications and topology relationships are "
            "evidence-based with explicit confidence scores."
        ),
        "executive_summary": overview,
        "technical_findings": finding_rows,
        "network_changes": change_rows,
        "asset_inventory": asset_rows,
        "recommendations": [
            "Review and classify all assets listed in the Unknown Devices registry.",
            "Restrict or encrypt administrative and database services exposed on non-management VLANs.",
            "Maintain recurring authorized baseline scans to detect unauthorized drift.",
        ],
        "limitations": (
            "Discovery visibility depends on host firewall rules, ICMP/ARP reachability, and "
            "scanning privileges. Physical L2 switch-port wiring is not inferred without SNMP/LLDP."
        ),
    }


def write_json_report(dataset: dict[str, Any], out_path: Path) -> Path:
    out_path.write_text(json.dumps(dataset, indent=2), encoding="utf-8")
    return out_path


def write_csv_report(dataset: dict[str, Any], out_path: Path) -> Path:
    with out_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            [
                "IP Address",
                "MAC Address",
                "Vendor",
                "Hostname",
                "Classification",
                "Confidence",
                "OS Estimate",
                "Subnet",
                "Unknown",
                "Investigation Status",
                "Open Ports",
            ]
        )
        for row in dataset["asset_inventory"]:
            writer.writerow(
                [
                    row["ip_address"],
                    row["mac_address"],
                    row["vendor"],
                    row["hostname"],
                    row["classification"],
                    row["confidence"],
                    row["os_estimate"],
                    row["subnet"],
                    row["is_unknown"],
                    row["investigation_status"],
                    ", ".join(row["open_ports"]),
                ]
            )
    return out_path
