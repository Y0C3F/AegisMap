"""Device inventory, classification editing, ports/services summary, and exports."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.app.core.security import get_current_user, record_audit_log, require_roles
from backend.app.database.database import get_db
from backend.app.database.models import Device, Port, ScanResult, Service, User
from backend.app.discovery.device_fingerprinting import DEVICE_CATEGORIES
from backend.app.intelligence.unknown_devices import INVESTIGATION_STATUSES, apply_investigation_decision

router = APIRouter(prefix="/api/devices", tags=["Devices"])


class DeviceUpdateRequest(BaseModel):
    classification: str | None = None
    investigation_status: str | None = None
    owner: str | None = None
    comments: str | None = None
    tags: list[str] | None = None


def _compute_risk_status(findings: list[Any]) -> str:
    if not findings:
        return "Clean"
    order = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Informational": 1}
    return max((f.severity for f in findings), key=lambda s: order.get(s, 0))


def _serialize_device(device: Device) -> dict[str, Any]:
    return {
        "id": device.id,
        "ip_address": device.ip_address,
        "mac_address": device.mac_address,
        "vendor": device.vendor,
        "hostname": device.hostname,
        "os_estimate": device.os_estimate,
        "os_confidence": device.os_confidence,
        "classification": device.classification,
        "classification_confidence": device.classification_confidence,
        "classification_evidence": json.loads(device.classification_evidence_json or "[]"),
        "status": device.status,
        "risk_status": _compute_risk_status(device.findings),
        "findings_count": len(device.findings),
        "is_unknown": device.is_unknown,
        "investigation_status": device.investigation_status,
        "discovery_source": device.discovery_source,
        "subnet": device.subnet,
        "tags": json.loads(device.tags_json or "[]"),
        "owner": device.owner,
        "comments": device.comments,
        "is_demo": device.is_demo,
        "first_seen": device.first_seen.isoformat() if device.first_seen else None,
        "last_seen": device.last_seen.isoformat() if device.last_seen else None,
        "enrichment": (
            json.loads(device.topology_node.metadata_json or "{}")
            if device.topology_node
            else {}
        ),
        "open_ports": [
            {
                "port_number": p.port_number,
                "protocol": p.protocol,
                "state": p.state,
            }
            for p in device.ports
        ],
        "services": [
            {
                "port_number": s.port.port_number if s.port else None,
                "protocol": s.port.protocol if s.port else "tcp",
                "name": s.name,
                "product": s.product,
                "version": s.version,
                "extrainfo": s.extrainfo,
                "confidence": s.confidence,
            }
            for s in device.services
        ],
        "security_findings": [
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity,
                "evidence": f.evidence,
                "remediation": f.remediation,
            }
            for f in device.findings
        ],
    }


@router.get("/ports-services/summary")
def ports_services_summary(
    demo: bool = Query(default=False),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Return aggregated port and service inventory across discovered devices."""
    rows = (
        db.query(Port, Device, Service)
        .join(Device, Port.device_id == Device.id)
        .outerjoin(Service, Service.port_id == Port.id)
        .filter(Device.is_demo == demo, Port.state == "open")
        .all()
    )
    items = []
    port_counts: dict[str, int] = {}
    for port, dev, svc in rows:
        key = f"{port.port_number}/{port.protocol}"
        port_counts[key] = port_counts.get(key, 0) + 1
        items.append(
            {
                "device_id": dev.id,
                "ip_address": dev.ip_address,
                "hostname": dev.hostname,
                "port_number": port.port_number,
                "protocol": port.protocol,
                "service_name": svc.name if svc else "unknown",
                "product": svc.product if svc else None,
                "version": svc.version if svc else None,
            }
        )
    return {
        "total_open_ports": len(items),
        "top_ports": sorted(port_counts.items(), key=lambda x: x[1], reverse=True)[:15],
        "items": items,
    }


@router.get("")
def list_devices(
    demo: bool = Query(default=False),
    unknown_only: bool = Query(default=False),
    search: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """List discovered devices from the database."""
    query = db.query(Device).filter(Device.is_demo == demo)
    if unknown_only:
        query = query.filter(Device.is_unknown.is_(True))
    if search:
        like = f"%{search.strip()}%"
        query = query.filter(
            (Device.ip_address.ilike(like))
            | (Device.hostname.ilike(like))
            | (Device.vendor.ilike(like))
            | (Device.classification.ilike(like))
        )
    total = query.count()
    items = query.order_by(Device.last_seen.desc()).offset(offset).limit(limit).all()
    return {
        "total": total,
        "items": [_serialize_device(d) for d in items],
    }


@router.get("/{device_id}")
def get_device(
    device_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Fetch full details for a specific device."""
    device = db.query(Device).filter(Device.id == device_id).first()
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found.")
    return _serialize_device(device)


@router.patch("/{device_id}")
def update_device(
    device_id: int,
    payload: DeviceUpdateRequest,
    request: Request,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Manually update classification, investigation status, owner, tags, or comments."""
    device = db.query(Device).filter(Device.id == device_id).first()
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found.")

    if payload.classification is not None:
        if payload.classification not in DEVICE_CATEGORIES:
            raise HTTPException(status_code=400, detail="Invalid device classification category.")
        device.classification = payload.classification
        device.classification_confidence = 1.0
        device.classification_evidence_json = json.dumps(
            [f"Manually classified as {payload.classification} by {current_user.username}."]
        )

    if payload.investigation_status is not None:
        if payload.investigation_status not in INVESTIGATION_STATUSES:
            raise HTTPException(status_code=400, detail="Invalid investigation status.")
        apply_investigation_decision(device, payload.investigation_status)

    if payload.owner is not None:
        device.owner = payload.owner
    if payload.comments is not None:
        device.comments = payload.comments
    if payload.tags is not None:
        device.tags_json = json.dumps(payload.tags)

    db.commit()
    db.refresh(device)

    record_audit_log(
        db,
        action="device.updated",
        resource_type="device",
        resource_id=device.id,
        details=payload.model_dump(exclude_none=True),
        user=current_user,
        request=request,
    )
    return _serialize_device(device)


@router.get("/{device_id}/export")
def export_device(
    device_id: int,
    format: str = Query(default="json", pattern="^(json|csv)$"),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> Response:
    """Export single device details as JSON or CSV."""
    device = db.query(Device).filter(Device.id == device_id).first()
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found.")
    data = _serialize_device(device)

    if format == "json":
        return Response(
            content=json.dumps(data, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="device_{device.ip_address}.json"'},
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Field", "Value"])
    for key in ("ip_address", "mac_address", "vendor", "hostname", "classification", "os_estimate", "subnet", "owner", "comments"):
        writer.writerow([key, data.get(key) or ""])
    writer.writerow(["open_ports", ", ".join(f"{p['port_number']}/{p['protocol']}" for p in data["open_ports"])])
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="device_{device.ip_address}.csv"'},
    )
