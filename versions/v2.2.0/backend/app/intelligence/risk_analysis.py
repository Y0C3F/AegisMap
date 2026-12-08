"""Evidence-based security exposure & version-aware defensive advisory engine."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.app.database.models import Device, SecurityFinding

# Defensive advisory reference table:
# Only triggered when BOTH product AND confirmed version are present and < fixed_version.
KNOWN_PRODUCT_ADVISORIES: list[dict[str, Any]] = [
    {
        "rule_id": "ADV-OPENSSH-REGRESSHION",
        "product_match": "openssh",
        "min_affected": (8, 5),
        "fixed_version": (9, 8),
        "title": "Outdated OpenSSH Version Detected (Verify CVE-2024-6387 Patching)",
        "severity": "High",
        "explanation": "OpenSSH versions prior to 9.8p1 (excluding vendor backports) may be affected by remote signal-handler race conditions.",
        "remediation": "Verify OS vendor backports (e.g., Ubuntu/Debian/RHEL security patches) or upgrade OpenSSH to >= 9.8p1.",
    },
    {
        "rule_id": "ADV-NGINX-HTTP2",
        "product_match": "nginx",
        "min_affected": (1, 0),
        "fixed_version": (1, 25, 3),
        "title": "Legacy nginx Release Detected (Verify HTTP/2 & TLS Patching)",
        "severity": "Medium",
        "explanation": "nginx versions older than 1.25.3 (unless vendor-patched) lack recent HTTP/2 Rapid Reset and resolver hardening.",
        "remediation": "Confirm vendor security backports or upgrade nginx to a supported mainline/stable release (>= 1.25.3).",
    },
    {
        "rule_id": "ADV-APACHE-HTTPD",
        "product_match": "apache",
        "min_affected": (2, 0),
        "fixed_version": (2, 4, 62),
        "title": "Outdated Apache httpd Version Detected",
        "severity": "Medium",
        "explanation": "Apache httpd versions prior to 2.4.62 (unless backported by the OS) may be exposed to path/proxy vulnerabilities.",
        "remediation": "Upgrade Apache httpd to >= 2.4.62 or verify distribution security errata.",
    },
    {
        "rule_id": "ADV-POSTGRESQL-LEGACY",
        "product_match": "postgresql",
        "min_affected": (9, 0),
        "fixed_version": (16, 4),
        "title": "Potentially Outdated PostgreSQL Server Version",
        "severity": "Medium",
        "explanation": "PostgreSQL banner indicates a release prior to 16.4.",
        "remediation": "Verify minor patch level and restrict PostgreSQL network exposure to authorized backend hosts.",
    },
    {
        "rule_id": "ADV-REDIS-LEGACY",
        "product_match": "redis",
        "min_affected": (1, 0),
        "fixed_version": (7, 2, 6),
        "title": "Outdated Redis Server Version Detected",
        "severity": "High",
        "explanation": "Redis versions prior to 7.2.6 may contain integer-overflow or ACL bypass flaws.",
        "remediation": "Upgrade Redis to >= 7.2.6, enable AUTH/ACL, and bind to localhost or private management interfaces.",
    },
    {
        "rule_id": "ADV-VSFTPD-LEGACY",
        "product_match": "vsftpd",
        "min_affected": (1, 0),
        "fixed_version": (3, 0, 5),
        "title": "Legacy vsftpd Version Detected",
        "severity": "Medium",
        "explanation": "vsftpd banner reports a version older than 3.0.5.",
        "remediation": "Upgrade vsftpd to >= 3.0.5 or migrate file transfers to SFTP.",
    },
]


def parse_version_tuple(version_str: str | None) -> tuple[int, ...] | None:
    """Extract numeric version tuple (e.g., '9.6p1' -> (9, 6))."""
    if not version_str:
        return None
    nums = re.findall(r"\d+", version_str)
    if not nums:
        return None
    return tuple(int(n) for n in nums[:3])


def correlate_version_advisories(device: Device) -> list[dict[str, Any]]:
    """Correlate confirmed product + version banners against defensive advisories.

    Never infers CVEs from bare ports or missing version strings.
    """
    advisories: list[dict[str, Any]] = []
    for svc in device.services:
        product = (svc.product or "").strip()
        version = (svc.version or "").strip()
        if not product or not version:
            continue

        ver_tuple = parse_version_tuple(version)
        if ver_tuple is None:
            continue

        prod_lower = product.lower()
        for rule in KNOWN_PRODUCT_ADVISORIES:
            if rule["product_match"] in prod_lower:
                if rule["min_affected"] <= ver_tuple < rule["fixed_version"]:
                    port_num = svc.port.port_number if svc.port else "?"
                    advisories.append(
                        {
                            "rule_id": rule["rule_id"],
                            "title": rule["title"],
                            "severity": rule["severity"],
                            "category": "Version Advisory",
                            "evidence": (
                                f"Confirmed service banner on {device.ip_address}:{port_num}: "
                                f"{product} {version} (advisory threshold < {'.'.join(map(str, rule['fixed_version']))})."
                            ),
                            "explanation": rule["explanation"],
                            "remediation": rule["remediation"],
                        }
                    )
    return advisories


def evaluate_device_risks(device: Device) -> list[dict[str, Any]]:
    """Evaluate a device's exposed ports, services, and confirmed versions."""
    findings: list[dict[str, Any]] = []
    open_ports = {p.port_number: p for p in device.ports if p.state == "open"}
    svc_by_port = {s.port.port_number: s for s in device.services if s.port is not None}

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

    if 80 in open_ports and 443 not in open_ports:
        findings.append(
            {
                "rule_id": "EXP-UNENC-HTTP-ONLY",
                "title": "Cleartext HTTP Interface Without HTTPS (80/tcp)",
                "severity": "Low",
                "category": "Unencrypted Service",
                "evidence": f"Port 80/tcp is open on {device.ip_address} without port 443/tcp.",
                "explanation": "Web administration or application traffic over HTTP lacks transport encryption.",
                "remediation": "Enable HTTPS (TLS) and redirect HTTP requests to port 443.",
            }
        )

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

    if 2869 in open_ports or 1900 in open_ports:
        findings.append(
            {
                "rule_id": "EXP-UPNP-SSDP",
                "title": "UPnP / SSDP Service Exposure",
                "severity": "Low",
                "category": "Attack Surface",
                "evidence": f"UPnP/SSDP port(s) ({sorted(p for p in (1900, 2869) if p in open_ports)}) reachable on {device.ip_address}.",
                "explanation": "UPnP/SSDP can expose device metadata or allow unintended port-forwarding on untrusted segments.",
                "remediation": "Disable UPnP if not required on corporate/lab interfaces.",
            }
        )

    if 135 in open_ports:
        findings.append(
            {
                "rule_id": "EXP-MSRPC",
                "title": "Windows RPC Endpoint Mapper Exposed (135/tcp)",
                "severity": "Low",
                "category": "Attack Surface",
                "evidence": f"Port 135/tcp (MSRPC) is open on {device.ip_address}.",
                "explanation": "MSRPC exposure on untrusted networks increases Windows lateral-movement enumeration surface.",
                "remediation": "Restrict port 135/tcp via Windows Defender Firewall to trusted management subnets.",
            }
        )

    if 53 in open_ports:
        findings.append(
            {
                "rule_id": "EXP-DNS-LAN",
                "title": "DNS Listener Detected (53/tcp)",
                "severity": "Informational",
                "category": "Network Service",
                "evidence": f"Port 53/tcp (DNS) is open on {device.ip_address}.",
                "explanation": "Expected on gateways and domain controllers; verify recursion is restricted to internal clients.",
                "remediation": "Ensure DNS recursion is disabled for external interfaces.",
            }
        )

    findings.extend(correlate_version_advisories(device))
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
