"""Evidence-based security exposure rule engine (non-alarmist, no false CVE claims)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.app.database.models import Device, SecurityFinding


def evaluate_device_risks(device: Device) -> list[dict[str, Any]]:
    """Evaluate a device's exposed ports and services against security exposure rules."""
    findings: list[dict[str, Any]] = []
    open_ports = {p.port_number: p for p in device.ports if p.state == "open"}
    svc_by_port = {s.port.port_number: s for s in device.services if s.port is not None}

    # Rule 1: Telnet (unencrypted remote administration)
    if 23 in open_ports:
        findings.append(
            {
                "rule_id": "EXP-UNENC-TELNET",
                "title": "Unencrypted Remote Administration (Telnet 23/tcp)",
                "severity": "High",
                "category": "Unencrypted Service",
                "evidence": f"Port 23/tcp observed open on {device.ip_address}.",
                "explanation": "Telnet transmits credentials and session data in cleartext over the network.",
                "remediation": "Disable Telnet and migrate management access to SSHv2 with key-based authentication.",
            }
        )

    # Rule 2: FTP cleartext file transfer
    if 21 in open_ports:
        findings.append(
            {
                "rule_id": "EXP-UNENC-FTP",
                "title": "Unencrypted File Transfer Service (FTP 21/tcp)",
                "severity": "Medium",
                "category": "Unencrypted Service",
                "evidence": f"Port 21/tcp observed open on {device.ip_address}.",
                "explanation": "Standard FTP exchanges authentication and data without transport encryption.",
                "remediation": "Replace FTP with SFTP or FTPS and restrict access to authorized management subnets.",
            }
        )

    # Rule 3: Exposed Remote Desktop / VNC
    for port_num, label in ((3389, "RDP"), (5900, "VNC")):
        if port_num in open_ports:
            findings.append(
                {
                    "rule_id": f"EXP-ADMIN-{label}",
                    "title": f"Exposed Remote Administration ({label} {port_num}/tcp)",
                    "severity": "Medium",
                    "category": "Remote Administration",
                    "evidence": f"Port {port_num}/tcp ({label}) is reachable on {device.ip_address}.",
                    "explanation": f"{label} exposure increases attack surface if accessible beyond dedicated jump hosts.",
                    "remediation": f"Restrict {label} access via VPN/bastion ACLs and enforce Network Level Authentication / MFA.",
                }
            )

    # Rule 4: Direct Database Exposure
    for port_num, db_name in (
        (3306, "MySQL"),
        (5432, "PostgreSQL"),
        (1433, "MSSQL"),
        (6379, "Redis"),
        (27017, "MongoDB"),
    ):
        if port_num in open_ports:
            svc = svc_by_port.get(port_num)
            ver = f" ({svc.product or ''} {svc.version or ''})".strip() if svc else ""
            findings.append(
                {
                    "rule_id": f"EXP-DB-{db_name.upper()}",
                    "title": f"Network-Exposed Database Port ({db_name} {port_num}/tcp)",
                    "severity": "High" if port_num in (6379, 27017) else "Medium",
                    "category": "Exposed Database",
                    "evidence": f"Port {port_num}/tcp {ver} observed open on {device.ip_address}.",
                    "explanation": "Database listeners should generally be bound to localhost or isolated backend VLANs.",
                    "remediation": "Bind database service to internal application interfaces and enforce TLS + firewall allowlists.",
                }
            )

    # Rule 5: Legacy SMB / NetBIOS
    if 139 in open_ports or 445 in open_ports:
        findings.append(
            {
                "rule_id": "EXP-SMB-EXPOSURE",
                "title": "SMB / NetBIOS File Sharing Exposure",
                "severity": "Low",
                "category": "Network Exposure",
                "evidence": f"SMB/NetBIOS ports ({sorted(p for p in (139, 445) if p in open_ports)}) open on {device.ip_address}.",
                "explanation": "Open SMB is normal on file servers/domain controllers, but should be verified to use SMBv3 signing and not SMBv1.",
                "remediation": "Confirm SMBv1 is disabled, require SMB signing, and segment file-sharing ports from untrusted VLANs.",
            }
        )

    # Rule 6: Unverified / Unknown Device with Active Services
    if device.is_unknown and len(open_ports) > 0:
        findings.append(
            {
                "rule_id": "EXP-UNKNOWN-ASSET",
                "title": "Unverified Asset with Exposed Network Services",
                "severity": "Medium",
                "category": "Asset Governance",
                "evidence": f"Unknown device {device.ip_address} ({device.mac_address or 'no MAC'}) has {len(open_ports)} open port(s).",
                "explanation": "An asset not yet verified in the inventory is exposing active network services.",
                "remediation": "Investigate asset ownership in the Unknown Devices registry and authorize or isolate as appropriate.",
            }
        )

    return findings


def run_security_analysis(
    db: Session,
    include_demo: bool = False,
    scan_id: int | None = None,
) -> list[SecurityFinding]:
    """Evaluate all devices in scope and persist current SecurityFindings."""
    devices = db.query(Device).filter(Device.is_demo == include_demo).all()
    device_ids = [d.id for d in devices]
    if device_ids:
        db.query(SecurityFinding).filter(SecurityFinding.device_id.in_(device_ids)).delete(
            synchronize_session=False
        )

    created: list[SecurityFinding] = []
    now = datetime.now(timezone.utc)
    for device in devices:
        for item in evaluate_device_risks(device):
            finding = SecurityFinding(
                device_id=device.id,
                scan_id=scan_id,
                title=item["title"],
                severity=item["severity"],
                category=item["category"],
                evidence=item["evidence"],
                explanation=item["explanation"],
                remediation=item["remediation"],
                rule_id=item["rule_id"],
                status="open",
                detected_at=now,
            )
            db.add(finding)
            created.append(finding)

    db.commit()
    return created
