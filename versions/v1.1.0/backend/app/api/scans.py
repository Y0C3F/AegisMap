"""Scan history, immutable snapshots, and historical scan comparison endpoints."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.app.core.security import get_current_user
from backend.app.database.database import get_db
from backend.app.database.models import DeviceChange, Scan, ScanResult, User
from backend.app.intelligence.change_detection import compare_scans

router = APIRouter(prefix="/api/scans", tags=["Scans"])


class CompareScansRequest(BaseModel):
    base_scan_id: int
    compare_scan_id: int


def _serialize_scan(scan: Scan) -> dict[str, Any]:
    return {
        "id": scan.id,
        "name": scan.name,
        "target_cidr": scan.target_cidr,
        "profile": scan.profile,
        "status": scan.status,
        "progress": scan.progress,
        "host_count": scan.host_count,
        "open_port_count": scan.open_port_count,
        "error_message": scan.error_message,
        "is_demo": scan.is_demo,
        "started_at": scan.started_at.isoformat() if scan.started_at else None,
        "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        "created_at": scan.created_at.isoformat() if scan.created_at else None,
    }


@router.get("")
def list_scans(
    demo: bool = Query(default=False),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> list[dict[str, Any]]:
    """List scan history records."""
    scans = (
        db.query(Scan)
        .filter(Scan.is_demo == demo)
        .order_by(Scan.created_at.desc())
        .limit(limit)
        .all()
    )
    return [_serialize_scan(s) for s in scans]


@router.get("/changes")
def list_changes(
    demo: bool = Query(default=False),
    limit: int = Query(default=200, ge=1, le=1000),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> list[dict[str, Any]]:
    """List detected network changes across historical scans."""
    rows = (
        db.query(DeviceChange)
        .join(Scan, DeviceChange.compare_scan_id == Scan.id)
        .filter(Scan.is_demo == demo)
        .order_by(DeviceChange.detected_at.desc())
        .limit(limit)
        .all()
    )
    return [
        {
            "id": r.id,
            "base_scan_id": r.base_scan_id,
            "compare_scan_id": r.compare_scan_id,
            "device_id": r.device_id,
            "change_type": r.change_type,
            "severity": r.severity,
            "summary": r.summary,
            "before": json.loads(r.before_json) if r.before_json else None,
            "after": json.loads(r.after_json) if r.after_json else None,
            "detected_at": r.detected_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/compare")
def compare_two_scans(
    payload: CompareScansRequest,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Compare two immutable scan snapshots and return before/after diffs."""
    try:
        return compare_scans(db, payload.base_scan_id, payload.compare_scan_id, persist=True)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/{scan_id}")
def get_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Get details of a specific scan."""
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return _serialize_scan(scan)


@router.get("/{scan_id}/results")
def get_scan_results(
    scan_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> list[dict[str, Any]]:
    """Return immutable host snapshots for a given scan."""
    rows = db.query(ScanResult).filter(ScanResult.scan_id == scan_id).all()
    return [
        {
            "id": r.id,
            "ip_address": r.ip_address,
            "mac_address": r.mac_address,
            "hostname": r.hostname,
            "os_estimate": r.os_estimate,
            "status": r.status,
            "open_ports": json.loads(r.open_ports_json or "[]"),
            "services": json.loads(r.services_json or "[]"),
            "discovered_at": r.discovered_at.isoformat(),
        }
        for r in rows
    ]
