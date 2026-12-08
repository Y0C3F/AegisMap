"""Historical scan comparison and network change detection engine."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.app.database.models import DeviceChange, Scan, ScanResult


def _index_results(results: list[ScanResult]) -> dict[str, ScanResult]:
    return {r.ip_address: r for r in results}


def _port_set(result: ScanResult) -> set[tuple[int, str]]:
    ports = json.loads(result.open_ports_json or "[]")
    return {(int(p["port_number"]), str(p.get("protocol", "tcp"))) for p in ports}


def _service_map(result: ScanResult) -> dict[tuple[int, str], str]:
    svcs = json.loads(result.services_json or "[]")
    out: dict[tuple[int, str], str] = {}
    for s in svcs:
        key = (int(s.get("port_number", 0)), str(s.get("protocol", "tcp")))
        label = f"{s.get('name', 'unknown')} {s.get('product') or ''} {s.get('version') or ''}".strip()
        out[key] = label
    return out


def compare_scans(
    db: Session,
    base_scan_id: int,
    compare_scan_id: int,
    persist: bool = True,
) -> dict[str, Any]:
    """Compare two immutable scan snapshots and return structured before/after diffs."""
    base_scan = db.query(Scan).filter(Scan.id == base_scan_id).first()
    compare_scan = db.query(Scan).filter(Scan.id == compare_scan_id).first()
    if base_scan is None or compare_scan is None:
        raise ValueError("Both base_scan_id and compare_scan_id must exist.")

    base_results = _index_results(
        db.query(ScanResult).filter(ScanResult.scan_id == base_scan_id).all()
    )
    comp_results = _index_results(
        db.query(ScanResult).filter(ScanResult.scan_id == compare_scan_id).all()
    )

    changes: list[dict[str, Any]] = []
    now = datetime.now(timezone.utc)

    base_ips = set(base_results.keys())
    comp_ips = set(comp_results.keys())

    # 1. Newly discovered devices
    for ip in sorted(comp_ips - base_ips):
        r = comp_results[ip]
        changes.append(
            {
                "device_id": r.device_id,
                "ip_address": ip,
                "change_type": "new_device",
                "severity": "Medium",
                "summary": f"New device discovered at {ip} ({r.hostname or 'no hostname'})",
                "before": None,
                "after": {"ip_address": ip, "mac_address": r.mac_address, "hostname": r.hostname},
            }
        )

    # 2. Disappeared / removed devices
    for ip in sorted(base_ips - comp_ips):
        r = base_results[ip]
        changes.append(
            {
                "device_id": r.device_id,
                "ip_address": ip,
                "change_type": "removed_device",
                "severity": "Low",
                "summary": f"Device {ip} ({r.hostname or 'no hostname'}) absent in newer scan",
                "before": {"ip_address": ip, "mac_address": r.mac_address, "hostname": r.hostname},
                "after": None,
            }
        )

    # 3. Attribute, port, and service changes on persistent IPs
    for ip in sorted(base_ips & comp_ips):
        b = base_results[ip]
        c = comp_results[ip]

        if b.mac_address and c.mac_address and b.mac_address != c.mac_address:
            changes.append(
                {
                    "device_id": c.device_id,
                    "ip_address": ip,
                    "change_type": "mac_changed",
                    "severity": "High",
                    "summary": f"MAC address changed on {ip}: {b.mac_address} -> {c.mac_address}",
                    "before": {"mac_address": b.mac_address},
                    "after": {"mac_address": c.mac_address},
                }
            )

        if b.hostname != c.hostname and (b.hostname or c.hostname):
            changes.append(
                {
                    "device_id": c.device_id,
                    "ip_address": ip,
                    "change_type": "hostname_changed",
                    "severity": "Low",
                    "summary": f"Hostname changed on {ip}: {b.hostname or '-'} -> {c.hostname or '-'}",
                    "before": {"hostname": b.hostname},
                    "after": {"hostname": c.hostname},
                }
            )

        if b.os_estimate != c.os_estimate and (b.os_estimate or c.os_estimate):
            changes.append(
                {
                    "device_id": c.device_id,
                    "ip_address": ip,
                    "change_type": "os_changed",
                    "severity": "Informational",
                    "summary": f"OS estimate updated on {ip}: {b.os_estimate or '-'} -> {c.os_estimate or '-'}",
                    "before": {"os_estimate": b.os_estimate},
                    "after": {"os_estimate": c.os_estimate},
                }
            )

        b_ports = _port_set(b)
        c_ports = _port_set(c)
        for pnum, proto in sorted(c_ports - b_ports):
            changes.append(
                {
                    "device_id": c.device_id,
                    "ip_address": ip,
                    "change_type": "new_open_port",
                    "severity": "High" if pnum in {22, 23, 3389, 445, 3306, 5432} else "Medium",
                    "summary": f"New open port on {ip}: {pnum}/{proto}",
                    "before": {"port": None},
                    "after": {"port": pnum, "protocol": proto},
                }
            )

        for pnum, proto in sorted(b_ports - c_ports):
            changes.append(
                {
                    "device_id": c.device_id,
                    "ip_address": ip,
                    "change_type": "closed_port",
                    "severity": "Informational",
                    "summary": f"Port closed on {ip}: {pnum}/{proto}",
                    "before": {"port": pnum, "protocol": proto},
                    "after": {"port": None},
                }
            )

        b_svcs = _service_map(b)
        c_svcs = _service_map(c)
        for key in sorted(set(b_svcs.keys()) & set(c_svcs.keys())):
            if b_svcs[key] != c_svcs[key]:
                changes.append(
                    {
                        "device_id": c.device_id,
                        "ip_address": ip,
                        "change_type": "service_changed",
                        "severity": "Medium",
                        "summary": f"Service changed on {ip} ({key[0]}/{key[1]}): {b_svcs[key]} -> {c_svcs[key]}",
                        "before": {"service": b_svcs[key]},
                        "after": {"service": c_svcs[key]},
                    }
                )

    if persist:
        # Clear any prior cached diff for this exact pair to stay idempotent
        db.query(DeviceChange).filter(
            DeviceChange.base_scan_id == base_scan_id,
            DeviceChange.compare_scan_id == compare_scan_id,
        ).delete()
        for ch in changes:
            db.add(
                DeviceChange(
                    base_scan_id=base_scan_id,
                    compare_scan_id=compare_scan_id,
                    device_id=ch["device_id"],
                    change_type=ch["change_type"],
                    severity=ch["severity"],
                    summary=ch["summary"],
                    before_json=json.dumps(ch["before"]) if ch["before"] is not None else None,
                    after_json=json.dumps(ch["after"]) if ch["after"] is not None else None,
                    detected_at=now,
                )
            )
        db.commit()

    return {
        "base_scan_id": base_scan_id,
        "compare_scan_id": compare_scan_id,
        "total_changes": len(changes),
        "new_devices": sum(1 for c in changes if c["change_type"] == "new_device"),
        "removed_devices": sum(1 for c in changes if c["change_type"] == "removed_device"),
        "new_open_ports": sum(1 for c in changes if c["change_type"] == "new_open_port"),
        "critical_or_high": sum(1 for c in changes if c["severity"] in ("Critical", "High")),
        "changes": changes,
    }
