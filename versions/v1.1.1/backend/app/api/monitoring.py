"""Health, overview telemetry, scope gate, security findings, demo mode, and audit logs."""

from __future__ import annotations

import shutil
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
from backend.app.database.models import AuthorizedNetwork, Device, SecurityFinding, User
from backend.app.database.repositories import (
    get_overview_metrics,
    list_audit_logs,
    list_authorized_networks,
)
from backend.app.intelligence.risk_analysis import run_security_analysis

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
