"""Data access repositories for NetMapper."""

from __future__ import annotations

from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.app.database.models import (
    AuditLog,
    AuthorizedNetwork,
    Device,
    DeviceChange,
    Port,
    Scan,
    SecurityFinding,
    Service,
)


def get_overview_metrics(db: Session, include_demo: bool = False) -> dict[str, Any]:
    """Compute real-time dashboard KPIs directly from database records."""
    device_filter = Device.is_demo == include_demo
    scan_filter = Scan.is_demo == include_demo

    total_devices = db.query(func.count(Device.id)).filter(device_filter).scalar() or 0
    active_devices = (
        db.query(func.count(Device.id))
        .filter(device_filter, Device.status == "active")
        .scalar()
        or 0
    )
    unknown_devices = (
        db.query(func.count(Device.id))
        .filter(device_filter, Device.is_unknown.is_(True))
        .scalar()
        or 0
    )
    subnets_count = (
        db.query(func.count(func.distinct(Device.subnet)))
        .filter(device_filter, Device.subnet.is_not(None))
        .scalar()
        or 0
    )

    open_ports_count = (
        db.query(func.count(Port.id))
        .join(Device, Port.device_id == Device.id)
        .filter(device_filter, Port.state == "open")
        .scalar()
        or 0
    )

    services_count = (
        db.query(func.count(Service.id))
        .join(Device, Service.device_id == Device.id)
        .filter(device_filter)
        .scalar()
        or 0
    )

    recent_changes = (
        db.query(func.count(DeviceChange.id))
        .join(Scan, DeviceChange.compare_scan_id == Scan.id)
        .filter(scan_filter)
        .scalar()
        or 0
    )

    open_findings = (
        db.query(func.count(SecurityFinding.id))
        .join(Device, SecurityFinding.device_id == Device.id)
        .filter(device_filter, SecurityFinding.status == "open")
        .scalar()
        or 0
    )

    last_scan_row = (
        db.query(Scan)
        .filter(scan_filter)
        .order_by(Scan.created_at.desc())
        .first()
    )
    last_scan = None
    if last_scan_row is not None:
        last_scan = {
            "id": last_scan_row.id,
            "name": last_scan_row.name,
            "target_cidr": last_scan_row.target_cidr,
            "profile": last_scan_row.profile,
            "status": last_scan_row.status,
            "host_count": last_scan_row.host_count,
            "completed_at": last_scan_row.completed_at.isoformat()
            if last_scan_row.completed_at
            else None,
        }

    dist_rows = (
        db.query(Device.classification, func.count(Device.id))
        .filter(device_filter)
        .group_by(Device.classification)
        .all()
    )
    device_distribution = {cls_name: count for cls_name, count in dist_rows}

    return {
        "mode": "demo" if include_demo else "production",
        "total_devices": total_devices,
        "active_devices": active_devices,
        "unknown_devices": unknown_devices,
        "subnets_discovered": subnets_count,
        "open_ports": open_ports_count,
        "detected_services": services_count,
        "recent_changes": recent_changes,
        "open_findings": open_findings,
        "last_scan": last_scan,
        "device_distribution": device_distribution,
    }


def list_authorized_networks(db: Session, active_only: bool = True) -> list[AuthorizedNetwork]:
    query = db.query(AuthorizedNetwork)
    if active_only:
        query = query.filter(AuthorizedNetwork.is_active.is_(True))
    return query.order_by(AuthorizedNetwork.created_at.desc()).all()


def list_audit_logs(db: Session, limit: int = 100) -> list[AuditLog]:
    return db.query(AuditLog).order_by(AuditLog.timestamp.desc()).limit(limit).all()
