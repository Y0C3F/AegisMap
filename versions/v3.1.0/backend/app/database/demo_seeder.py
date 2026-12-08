"""Clearly labeled Demo Mode dataset seeder (isolated via is_demo=True)."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from backend.app.database.models import Device, Port, Scan, ScanResult, Service
from backend.app.intelligence.change_detection import compare_scans
from backend.app.intelligence.risk_analysis import run_security_analysis
from backend.app.topology.graph_engine import rebuild_topology

DEMO_DEVICES = [
    ("10.10.0.1", "00:1B:17:AA:10:01", "Palo Alto Networks", "fw-edge-01", "PAN-OS 11.1", "Firewall", 0.94, False, "Authorized", "10.10.0.0/24", [(443, "https", "PAN-OS WebUI", "11.1"), (22, "ssh", "OpenSSH", "8.9")]),
    ("10.10.0.2", "00:00:0C:BB:20:02", "Cisco Systems", "core-rtr-01", "Cisco IOS XE 17", "Router", 0.92, False, "Authorized", "10.10.0.0/24", [(22, "ssh", "Cisco SSH", "2.0"), (161, "snmp", "SNMPv3", "3"), (179, "bgp", "BGP", "4")]),
    ("10.10.10.1", "00:1A:A1:CC:30:01", "Cisco Systems", "dist-sw-lan1", "Cisco IOS", "Switch", 0.89, False, "Authorized", "10.10.10.0/24", [(22, "ssh", "Cisco SSH", "2.0"), (161, "snmp", "SNMP", "2c")]),
    ("10.10.10.10", "14:FE:B5:11:22:10", "Dell Inc.", "dc-auth-01", "Windows Server 2022", "Server", 0.91, False, "Authorized", "10.10.10.0/24", [(53, "domain", "Microsoft DNS", "2022"), (88, "kerberos-sec", "Kerberos", "5"), (389, "ldap", "Active Directory", "2022"), (445, "microsoft-ds", "SMB", "3.1")]),
    ("10.10.10.15", "00:50:56:22:33:15", "VMware, Inc.", "app-erp-01", "Ubuntu 24.04 LTS", "Server", 0.88, False, "Authorized", "10.10.10.0/24", [(22, "ssh", "OpenSSH", "9.6"), (443, "https", "nginx", "1.24"), (5432, "postgresql", "PostgreSQL", "16.2")]),
    ("10.10.10.22", "52:54:00:44:55:22", "QEMU / KVM / Proxmox", "cache-vm-02", "Debian 12", "Virtual Machine", 0.86, False, "Authorized", "10.10.10.0/24", [(22, "ssh", "OpenSSH", "9.2"), (6379, "redis", "Redis", "7.2")]),
    ("10.10.10.45", "00:80:77:77:88:45", "Brother Industries", "prn-finance-01", "Embedded Linux", "Printer", 0.90, False, "Authorized", "10.10.10.0/24", [(80, "http", "Brother HTTP", "1.0"), (631, "ipp", "CUPS", "2.4"), (9100, "jetdirect", "JetDirect", "1.0")]),
    ("10.10.10.78", "AC:BC:32:99:00:78", "Apple, Inc.", "ws-exec-mac01", "macOS 15", "Workstation", 0.82, False, "Identified", "10.10.10.0/24", [(5900, "vnc", "Apple Remote Desktop", "3.8")]),
    ("10.10.10.99", "B8:27:EB:DE:AD:99", "Raspberry Pi Foundation", None, "Linux 6.x", "Unknown Device", 0.42, True, "New", "10.10.10.0/24", [(22, "ssh", "OpenSSH", "9.2"), (23, "telnet", "BusyBox telnetd", "1.36"), (8080, "http", "Werkzeug", "3.0")]),
    ("10.10.20.1", "24:A4:3C:11:22:01", "Ubiquiti Inc.", "uap-floor2-01", "UniFi OS", "Access Point", 0.85, False, "Authorized", "10.10.20.0/24", [(22, "ssh", "Dropbear", "2022"), (8080, "http", "UniFi", "8.0")]),
    ("10.10.20.30", "00:11:32:55:66:30", "Synology Incorporated", "nas-backup-01", "DSM 7.2", "Network Appliance", 0.88, False, "Authorized", "10.10.20.0/24", [(443, "https", "nginx", "1.22"), (445, "microsoft-ds", "Samba", "4.15"), (21, "ftp", "vsftpd", "3.0")]),
    ("10.10.20.54", "A4:4C:C8:12:34:54", "Intel Corporate", "ws-eng-04", "Windows 11", "Workstation", 0.80, False, "Authorized", "10.10.20.0/24", [(3389, "ms-wbt-server", "Microsoft RDP", "10.0")]),
    ("10.10.20.88", "08:00:27:CA:FE:88", "Oracle VirtualBox", "rogue-lab-vm", "Ubuntu 22.04", "Unknown Device", 0.35, True, "Under Investigation", "10.10.20.0/24", [(22, "ssh", "OpenSSH", "8.9"), (3306, "mysql", "MySQL", "8.0")]),
]


def clear_demo_data(db: Session) -> None:
    """Remove all demo-flagged records without touching production data."""
    db.query(Device).filter(Device.is_demo.is_(True)).delete(synchronize_session=False)
    db.query(Scan).filter(Scan.is_demo.is_(True)).delete(synchronize_session=False)
    db.commit()


def seed_demo_data(db: Session) -> dict[str, int]:
    """Populate a realistic 3-subnet enterprise demo dataset."""
    clear_demo_data(db)
    now = datetime.now(timezone.utc)
    t_prev = now - timedelta(days=1)

    scan_prev = Scan(
        name="Demo Baseline Discovery",
        target_cidr="10.10.0.0/16",
        profile="service",
        status="completed",
        progress=100,
        host_count=len(DEMO_DEVICES) - 2,
        open_port_count=20,
        is_demo=True,
        started_at=t_prev - timedelta(minutes=3),
        completed_at=t_prev,
        created_at=t_prev,
    )
    scan_curr = Scan(
        name="Demo Current Discovery",
        target_cidr="10.10.0.0/16",
        profile="detailed",
        status="completed",
        progress=100,
        host_count=len(DEMO_DEVICES),
        open_port_count=sum(len(d[10]) for d in DEMO_DEVICES),
        is_demo=True,
        started_at=now - timedelta(minutes=2),
        completed_at=now,
        created_at=now,
    )
    db.add_all([scan_prev, scan_curr])
    db.flush()

    traceroute_map: dict[str, list[str]] = {}
    for idx, row in enumerate(DEMO_DEVICES):
        ip, mac, vendor, hostname, os_est, cls, conf, is_unk, inv_st, subnet, ports_data = row
        dev = Device(
            ip_address=ip,
            mac_address=mac,
            vendor=vendor,
            hostname=hostname,
            os_estimate=os_est,
            os_confidence=0.88,
            classification=cls,
            classification_confidence=conf,
            classification_evidence_json=json.dumps([f"Demo evidence: {cls} ({vendor})"]),
            status="active",
            is_unknown=is_unk,
            investigation_status=inv_st,
            discovery_source="nmap+scapy_arp",
            subnet=subnet,
            is_demo=True,
            first_seen=t_prev,
            last_seen=now,
        )
        db.add(dev)
        db.flush()

        ports_json = []
        svcs_json = []
        for pnum, sname, prod, ver in ports_data:
            p = Port(device_id=dev.id, port_number=pnum, protocol="tcp", state="open", last_seen=now)
            db.add(p)
            db.flush()
            db.add(
                Service(
                    port_id=p.id,
                    device_id=dev.id,
                    name=sname,
                    product=prod,
                    version=ver,
                    confidence=0.9,
                    detected_at=now,
                )
            )
            ports_json.append({"port_number": pnum, "protocol": "tcp", "state": "open"})
            svcs_json.append({"port_number": pnum, "protocol": "tcp", "name": sname, "product": prod, "version": ver})

        # Current scan snapshot
        db.add(
            ScanResult(
                scan_id=scan_curr.id,
                device_id=dev.id,
                ip_address=ip,
                mac_address=mac,
                hostname=hostname,
                os_estimate=os_est,
                status="up",
                open_ports_json=json.dumps(ports_json),
                services_json=json.dumps(svcs_json),
                discovered_at=now,
            )
        )

        # Previous scan snapshot (omit the 2 unknown devices & 1 port on nas-backup-01 so real diff is generated)
        if not is_unk:
            prev_ports = [p for p in ports_json if not (ip == "10.10.20.30" and p["port_number"] == 21)]
            db.add(
                ScanResult(
                    scan_id=scan_prev.id,
                    device_id=dev.id,
                    ip_address=ip,
                    mac_address=mac,
                    hostname=hostname,
                    os_estimate=os_est,
                    status="up",
                    open_ports_json=json.dumps(prev_ports),
                    services_json=json.dumps(svcs_json),
                    discovered_at=t_prev,
                )
            )

        if subnet == "10.10.10.0/24" and ip != "10.10.10.1":
            traceroute_map[ip] = ["10.10.0.1", "10.10.0.2", "10.10.10.1", ip]
        elif subnet == "10.10.20.0/24" and ip != "10.10.20.1":
            traceroute_map[ip] = ["10.10.0.1", "10.10.0.2", "10.10.20.1", ip]
        elif ip == "10.10.0.2":
            traceroute_map[ip] = ["10.10.0.1", "10.10.0.2"]

    db.commit()
    topo = rebuild_topology(db, include_demo=True, scan_id=scan_curr.id, traceroute_map=traceroute_map)
    findings = run_security_analysis(db, include_demo=True, scan_id=scan_curr.id)
    diff = compare_scans(db, base_scan_id=scan_prev.id, compare_scan_id=scan_curr.id, persist=True)

    return {
        "devices": len(DEMO_DEVICES),
        "topology_nodes": topo["nodes"],
        "topology_edges": topo["edges"],
        "findings": len(findings),
        "changes": diff["total_changes"],
    }
