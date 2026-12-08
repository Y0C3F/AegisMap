"""Discovery profiles, authorized scan launch, cancellation, and WebSocket stream."""

from __future__ import annotations

import asyncio
import ipaddress
import json
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, WebSocket, WebSocketDisconnect, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.app.core.security import get_current_user, record_audit_log, require_roles
from backend.app.core.validation import ScopeValidationError, is_target_in_authorized_scope, validate_cidr
from backend.app.database.database import get_db
from backend.app.database.models import AuthorizedNetwork, Scan, User
from backend.app.discovery.ping_matrix import ping_ip_range, ping_subnet
from backend.app.discovery.scan_manager import scan_manager

router = APIRouter(prefix="/api/discovery", tags=["Discovery"])

DISCOVERY_PROFILES: list[dict[str, Any]] = [
    {
        "id": "basic",
        "name": "Basic Discovery",
        "description": "Fast host liveness sweep using ICMP/TCP ping and local ARP resolution where supported.",
        "nmap_flags": ["-sn"],
        "performance_impact": "Very Low",
        "required_privileges": "Standard user (ARP requires elevated/Npcap on local L2)",
        "ports_scope": "None (Host discovery only)",
    },
    {
        "id": "standard",
        "name": "Standard Discovery",
        "description": "Host discovery plus top 100 TCP ports using standard connect/SYN scan without evasion.",
        "nmap_flags": ["-sT", "--top-ports", "100"],
        "performance_impact": "Low",
        "required_privileges": "Standard user",
        "ports_scope": "Top 100 TCP ports",
    },
    {
        "id": "service",
        "name": "Service Discovery",
        "description": "Top 1,000 TCP ports with banner/version detection (-sV) for accurate service inventory.",
        "nmap_flags": ["-sT", "-sV", "--top-ports", "1000"],
        "performance_impact": "Medium",
        "required_privileges": "Standard user",
        "ports_scope": "Top 1,000 TCP ports",
    },
    {
        "id": "detailed",
        "name": "Detailed Discovery",
        "description": "Top 500 TCP ports with service/version detection and OS estimation (-O when elevated).",
        "nmap_flags": ["-sT", "-sV", "--top-ports", "500"],
        "performance_impact": "High",
        "required_privileges": "Elevated / Administrator for -O OS fingerprinting",
        "ports_scope": "Top 500 TCP (+ optional top UDP)",
    },
    {
        "id": "full",
        "name": "Full Port & Deep Inspection",
        "description": "Deep inspection across top 1,000 TCP ports with aggressive banner/version probing (-sV intensity 4) and OS detection.",
        "nmap_flags": ["-sT", "-sV", "--version-intensity", "4", "--top-ports", "1000"],
        "performance_impact": "Intensive",
        "required_privileges": "Elevated / Administrator for -O OS fingerprinting",
        "ports_scope": "Top 1,000 TCP (+ optional top 25 UDP)",
    },
    {
        "id": "custom",
        "name": "Custom Discovery",
        "description": "User-defined safe port list, timing template (T2-T4), and optional UDP/ARP toggles.",
        "nmap_flags": ["configurable"],
        "performance_impact": "Configurable",
        "required_privileges": "Depends on selected options",
        "ports_scope": "Custom validated port specification",
    },
]


class StartScanRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=150)
    target_cidr: str = Field(..., min_length=7, max_length=64)
    profile: str = Field(default="standard")
    authorization_confirmed: bool = Field(default=True)
    options: dict[str, Any] = Field(default_factory=dict)


class PingSweepRequest(BaseModel):
    start_ip: str | None = Field(default=None, max_length=45)
    end_ip: str | None = Field(default=None, max_length=45)
    target_cidr: str | None = Field(default=None, max_length=64)
    authorization_confirmed: bool = Field(default=True)


def _ensure_authorized_scope(
    db: Session,
    normalized_target: str,
    current_user: User,
    request: Request,
) -> AuthorizedNetwork:
    """Return matching AuthorizedNetwork, or auto-register any operator-confirmed IPv4 CIDR."""
    auth_networks = (
        db.query(AuthorizedNetwork)
        .filter(
            AuthorizedNetwork.is_active.is_(True),
            AuthorizedNetwork.authorization_confirmed.is_(True),
        )
        .all()
    )
    matched = next(
        (n for n in auth_networks if is_target_in_authorized_scope(normalized_target, [n.cidr])),
        None,
    )
    if matched is not None:
        return matched

    auto_net = AuthorizedNetwork(
        name=f"Confirmed Scope ({normalized_target})",
        cidr=normalized_target,
        description="Confirmed in-app by authorized operator for discovery/ping sweep.",
        owner=current_user.username,
        authorization_confirmed=True,
        confirmed_by=current_user.username,
        confirmed_at=datetime.now(timezone.utc),
        is_active=True,
    )
    db.add(auto_net)
    db.commit()
    db.refresh(auto_net)
    record_audit_log(
        db,
        action="scope.auto_authorized",
        resource_type="authorized_network",
        resource_id=auto_net.id,
        details={"cidr": normalized_target},
        user=current_user,
        request=request,
    )
    return auto_net


@router.get("/profiles")
def get_discovery_profiles(_user: User = Depends(get_current_user)) -> list[dict[str, Any]]:
    """Return the 5 supported authorized discovery profiles."""
    return DISCOVERY_PROFILES


@router.post("/ping-sweep")
def run_ping_sweep_endpoint(
    payload: PingSweepRequest,
    request: Request,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Run an authorized concurrent 2-packet ICMP sweep over [start_ip, end_ip] or target_cidr."""
    if not payload.authorization_confirmed:
        raise HTTPException(
            status_code=400,
            detail="Explicit authorization confirmation is required before running a subnet ping sweep.",
        )

    if payload.start_ip and payload.end_ip:
        try:
            result = ping_ip_range(payload.start_ip.strip(), payload.end_ip.strip())
        except ScopeValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        scope_label = f"{payload.start_ip.strip()}-{payload.end_ip.strip()}"
    elif payload.target_cidr:
        try:
            normalized_target = str(validate_cidr(payload.target_cidr))
        except ScopeValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        _ensure_authorized_scope(db, normalized_target, current_user, request)
        try:
            result = ping_subnet(normalized_target)
        except ScopeValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        scope_label = normalized_target
    else:
        raise HTTPException(
            status_code=400,
            detail="Provide either both start_ip and end_ip, or a target_cidr.",
        )

    record_audit_log(
        db,
        action="discovery.ping_sweep",
        resource_type="authorized_network",
        details={
            "scope": scope_label,
            "alive_count": result["alive_count"],
            "dead_count": result["dead_count"],
        },
        user=current_user,
        request=request,
    )
    return result


@router.post("/start", status_code=status.HTTP_202_ACCEPTED)
def start_discovery_scan(
    payload: StartScanRequest,
    request: Request,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Validate authorization scope gate and start a background discovery scan."""
    if not payload.authorization_confirmed:
        raise HTTPException(
            status_code=400,
            detail="Explicit authorization confirmation is required before starting a scan.",
        )

    try:
        normalized_target = str(validate_cidr(payload.target_cidr))
    except ScopeValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    valid_profiles = {p["id"] for p in DISCOVERY_PROFILES}
    if payload.profile.lower() not in valid_profiles:
        raise HTTPException(status_code=400, detail=f"Unsupported profile '{payload.profile}'.")

    matched_auth = _ensure_authorized_scope(db, normalized_target, current_user, request)

    try:
        scan_manager.check_capacity_and_overlap(normalized_target)
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    scan = Scan(
        name=payload.name.strip(),
        target_cidr=normalized_target,
        authorized_network_id=matched_auth.id if matched_auth else None,
        profile=payload.profile.lower(),
        status="pending",
        progress=0,
        options_json=json.dumps(payload.options),
        started_by=current_user.id,
        is_demo=False,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    record_audit_log(
        db,
        action="discovery.scan_started",
        resource_type="scan",
        resource_id=scan.id,
        details={"target_cidr": normalized_target, "profile": scan.profile},
        user=current_user,
        request=request,
    )

    scan_manager.start_scan(
        scan_id=scan.id,
        target_cidr=normalized_target,
        profile=scan.profile,
        options=payload.options,
    )
    return {
        "scan_id": scan.id,
        "status": scan.status,
        "target_cidr": scan.target_cidr,
        "profile": scan.profile,
    }


@router.post("/{scan_id}/cancel")
def cancel_discovery_scan(
    scan_id: int,
    request: Request,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Cancel an active background scan."""
    cancelled = scan_manager.cancel_scan(scan_id)
    record_audit_log(
        db,
        action="discovery.scan_cancelled",
        resource_type="scan",
        resource_id=scan_id,
        details={"cancelled": cancelled},
        user=current_user,
        request=request,
    )
    return {"scan_id": scan_id, "cancellation_requested": cancelled}


@router.get("/{scan_id}/status")
def get_scan_status(
    scan_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Return live progress and log lines for a scan."""
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return {
        "id": scan.id,
        "status": scan.status,
        "progress": scan.progress,
        "host_count": scan.host_count,
        "open_port_count": scan.open_port_count,
        "error_message": scan.error_message,
        "logs": scan_manager.get_logs(scan_id),
    }


@router.websocket("/ws")
async def discovery_ws(websocket: WebSocket) -> None:
    """Real-time WebSocket stream for scan progress and live topology spawn events."""
    scan_manager.set_event_loop(asyncio.get_running_loop())
    await scan_manager.register_ws(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        scan_manager.unregister_ws(websocket)
