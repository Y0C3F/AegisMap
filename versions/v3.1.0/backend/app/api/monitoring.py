"""Health, overview telemetry, scope gate, security findings, demo mode, and audit logs."""

from __future__ import annotations

import math
import os
import re
import shutil
import subprocess
import time
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.config import settings
from backend.app.core.security import get_current_user, record_audit_log, require_roles
from backend.app.core.validation import ScopeValidationError, validate_cidr
from backend.app.database.database import get_db
from backend.app.database.demo_seeder import clear_demo_data, seed_demo_data
from backend.app.database.models import (
    AuthorizedNetwork,
    Device,
    DeviceChange,
    Interface,
    Port,
    Report,
    Scan,
    ScanResult,
    SecurityFinding,
    Service,
    TopologyNode,
    TopologyRelationship,
    User,
)
from backend.app.database.repositories import (
    get_overview_metrics,
    list_audit_logs,
    list_authorized_networks,
)
from backend.app.intelligence.risk_analysis import run_security_analysis
from backend.app.intelligence.threat_intel import analyze_target

router = APIRouter(prefix="/api", tags=["Monitoring & Scope"])


class AuthorizedNetworkCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    cidr: str = Field(..., min_length=7, max_length=64)
    description: str | None = Field(default=None, max_length=500)
    owner: str | None = Field(default=None, max_length=120)
    authorization_confirmed: bool = Field(...)


class AuthorizedNetworkOut(BaseModel):
    id: int
    name: str
    cidr: str
    description: str | None
    owner: str | None
    authorization_confirmed: bool
    confirmed_by: str | None
    confirmed_at: datetime | None
    created_at: datetime
    is_active: bool


@router.get("/health")
def health_check(db: Session = Depends(get_db)) -> dict[str, Any]:
    db_ok = False
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False

    nmap_bin = settings.NMAP_PATH or shutil.which("nmap")
    return {
        "status": "healthy" if db_ok else "degraded",
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "db_ok": db_ok,
        "nmap_available": bool(nmap_bin),
        "nmap_path": nmap_bin,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }


_NETSTAT_BYTES_RE = re.compile(r"^\s*Octets|Bytes\s+(\d+)\s+(\d+)", re.IGNORECASE)
_LAST_NET_SAMPLE: dict[str, float] = {"rx": 0.0, "tx": 0.0, "ts": 0.0}


def _sample_os_interface_kbps() -> tuple[float, float]:
    """Sample real host NIC byte counters via `netstat -e` (Windows) or `/proc/net/dev` (Linux)."""
    rx_bytes = 0.0
    tx_bytes = 0.0
    try:
        if os.name == "nt":
            proc = subprocess.run(
                ["netstat", "-e"],
                capture_output=True,
                encoding="cp850",
                errors="replace",
                timeout=2,
                shell=False,
            )
            for line in (proc.stdout or "").splitlines():
                nums = re.findall(r"\b(\d+)\b", line)
                if len(nums) == 2 and ("octets" in line.lower() or "bytes" in line.lower()):
                    rx_bytes, tx_bytes = float(nums[0]), float(nums[1])
                    break
        elif os.path.exists("/proc/net/dev"):
            with open("/proc/net/dev", encoding="utf-8") as fh:
                for line in fh.readlines()[2:]:
                    if ":" not in line or line.strip().startswith("lo:"):
                        continue
                    cols = line.split(":", 1)[1].split()
                    if len(cols) >= 9:
                        rx_bytes += float(cols[0])
                        tx_bytes += float(cols[8])
    except Exception:
        pass

    now = time.monotonic()
    prev_ts = _LAST_NET_SAMPLE["ts"]
    rx_kbps = 0.0
    tx_kbps = 0.0
    if prev_ts > 0 and (now - prev_ts) > 0.1 and rx_bytes >= _LAST_NET_SAMPLE["rx"]:
        dt = now - prev_ts
        rx_kbps = round(((rx_bytes - _LAST_NET_SAMPLE["rx"]) / dt) / 1024.0, 2)
        tx_kbps = round(((tx_bytes - _LAST_NET_SAMPLE["tx"]) / dt) / 1024.0, 2)

    _LAST_NET_SAMPLE["rx"] = rx_bytes
    _LAST_NET_SAMPLE["tx"] = tx_bytes
    _LAST_NET_SAMPLE["ts"] = now
    return rx_kbps, tx_kbps


@router.get("/telemetry/traffic")
def get_traffic_telemetry(
    demo: bool = Query(default=False),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Return live network traffic telemetry (real OS NIC delta in production, simulated in demo)."""
    devices = db.query(Device).filter(Device.is_demo == demo).all()
    active_links = db.query(TopologyRelationship).count()

    if demo:
        t = time.time()
        rx_kbps = round(1420.0 + 480.0 * abs(math.sin(t * 0.7)), 1)
        tx_kbps = round(890.0 + 310.0 * abs(math.cos(t * 0.5)), 1)
    else:
        rx_kbps, tx_kbps = _sample_os_interface_kbps()

    top_talkers = [
        {
            "ip_address": d.ip_address,
            "hostname": d.hostname or d.ip_address,
            "classification": d.classification,
            "open_ports": len([p for p in d.ports if p.state == "open"]),
        }
        for d in sorted(
            devices,
            key=lambda x: len([p for p in x.ports if p.state == "open"]),
            reverse=True,
        )[:5]
    ]

    return {
        "mode": "demo" if demo else "production",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "rx_kbps": rx_kbps,
        "tx_kbps": tx_kbps,
        "active_devices": len(devices),
        "active_links": active_links,
        "top_talkers": top_talkers,
    }


class IntelLookupRequest(BaseModel):
    target: str = Field(..., min_length=2, max_length=512)


@router.post("/intel/lookup")
def intel_lookup(
    payload: IntelLookupRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Analyze an IP, DNS name, domain, or website URL for OSINT, IPinfo, and malware."""
    try:
        result = analyze_target(payload.target)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit_log(
        db,
        action="intel.lookup",
        resource_type="osint",
        details={
            "target": result["host"],
            "verdict": result["verdict"],
            "threat_score": result["threat_score"],
        },
        user=current_user,
        request=request,
    )
    return result


@router.get("/overview")
def overview(
    demo: bool = Query(default=False),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> dict[str, Any]:
    return get_overview_metrics(db, include_demo=demo)


@router.get("/security/findings")
def list_security_findings(
    demo: bool = Query(default=False),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> list[dict[str, Any]]:
    rows = (
        db.query(SecurityFinding)
        .join(Device, SecurityFinding.device_id == Device.id)
        .filter(Device.is_demo == demo)
        .order_by(SecurityFinding.detected_at.desc())
        .all()
    )
    return [
        {
            "id": f.id,
            "device_id": f.device_id,
            "ip_address": f.device.ip_address if f.device else None,
            "hostname": f.device.hostname if f.device else None,
            "title": f.title,
            "severity": f.severity,
            "category": f.category,
            "evidence": f.evidence,
            "explanation": f.explanation,
            "remediation": f.remediation,
            "rule_id": f.rule_id,
            "status": f.status,
            "detected_at": f.detected_at.isoformat(),
        }
        for f in rows
    ]


@router.post("/security/analyze")
def trigger_security_analysis(
    demo: bool = Query(default=False),
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    findings = run_security_analysis(db, include_demo=demo)
    return {"evaluated": True, "findings_count": len(findings)}


@router.post("/demo/seed")
def seed_demo(
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    return seed_demo_data(db)


@router.delete("/demo/clear")
def clear_demo(
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles("admin", "analyst")),
) -> dict[str, str]:
    clear_demo_data(db)
    return {"status": "cleared"}


class SystemResetRequest(BaseModel):
    confirm_reset: bool = Field(...)


@router.post("/system/reset")
def reset_application_data(
    payload: SystemResetRequest,
    request: Request,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    """Delete all discovered devices, scan history, topology, findings, changes, and reports."""
    if not payload.confirm_reset:
        raise HTTPException(status_code=400, detail="Explicit reset confirmation is required.")

    for model in (
        DeviceChange,
        SecurityFinding,
        TopologyRelationship,
        TopologyNode,
        ScanResult,
        Service,
        Port,
        Interface,
        Device,
        Scan,
        Report,
    ):
        db.query(model).delete(synchronize_session=False)
    db.commit()

    record_audit_log(
        db,
        action="system.reset_all_data",
        resource_type="system",
        details={"reset_by": current_user.username},
        user=current_user,
        request=request,
    )
    return {"status": "reset_complete"}


@router.get("/authorized-networks", response_model=list[AuthorizedNetworkOut])
def get_authorized_networks(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> list[AuthorizedNetworkOut]:
    rows = list_authorized_networks(db, active_only=True)
    return [
        AuthorizedNetworkOut(
            id=r.id,
            name=r.name,
            cidr=r.cidr,
            description=r.description,
            owner=r.owner,
            authorization_confirmed=r.authorization_confirmed,
            confirmed_by=r.confirmed_by,
            confirmed_at=r.confirmed_at,
            created_at=r.created_at,
            is_active=r.is_active,
        )
        for r in rows
    ]


@router.post(
    "/authorized-networks",
    response_model=AuthorizedNetworkOut,
    status_code=status.HTTP_201_CREATED,
)
def create_authorized_network(
    payload: AuthorizedNetworkCreate,
    request: Request,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> AuthorizedNetworkOut:
    if not payload.authorization_confirmed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit authorization confirmation is required before adding a target scope.",
        )

    try:
        normalized_net = validate_cidr(payload.cidr)
    except ScopeValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    existing = (
        db.query(AuthorizedNetwork)
        .filter(
            AuthorizedNetwork.cidr == str(normalized_net),
            AuthorizedNetwork.is_active.is_(True),
        )
        .first()
    )
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Authorized network '{normalized_net}' already exists.",
        )

    now = datetime.now(timezone.utc)
    record = AuthorizedNetwork(
        name=payload.name.strip(),
        cidr=str(normalized_net),
        description=payload.description,
        owner=payload.owner,
        authorization_confirmed=True,
        confirmed_by=current_user.username,
        confirmed_at=now,
        is_active=True,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    record_audit_log(
        db,
        action="scope.authorized_network_added",
        resource_type="authorized_network",
        resource_id=record.id,
        details={"cidr": record.cidr, "name": record.name},
        user=current_user,
        request=request,
    )

    return AuthorizedNetworkOut(
        id=record.id,
        name=record.name,
        cidr=record.cidr,
        description=record.description,
        owner=record.owner,
        authorization_confirmed=record.authorization_confirmed,
        confirmed_by=record.confirmed_by,
        confirmed_at=record.confirmed_at,
        created_at=record.created_at,
        is_active=record.is_active,
    )


@router.delete("/authorized-networks/{network_id}")
def delete_authorized_network(
    network_id: int,
    request: Request,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    record = db.query(AuthorizedNetwork).filter(AuthorizedNetwork.id == network_id).first()
    if record is None or not record.is_active:
        raise HTTPException(status_code=404, detail="Authorized network not found.")

    record.is_active = False
    db.commit()

    record_audit_log(
        db,
        action="scope.authorized_network_removed",
        resource_type="authorized_network",
        resource_id=record.id,
        details={"cidr": record.cidr},
        user=current_user,
        request=request,
    )
    return {"status": "deleted", "id": network_id}


@router.get("/audit-logs")
def get_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    _admin: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    logs = list_audit_logs(db, limit=limit)
    return [
        {
            "id": entry.id,
            "username": entry.username,
            "action": entry.action,
            "resource_type": entry.resource_type,
            "resource_id": entry.resource_id,
            "details_json": entry.details_json,
            "ip_address": entry.ip_address,
            "timestamp": entry.timestamp.isoformat(),
        }
        for entry in logs
    ]
