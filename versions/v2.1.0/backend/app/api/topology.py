"""Topology graph, rebuild, and SVG export endpoints."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from sqlalchemy.orm import Session

from backend.app.core.security import get_current_user, require_roles
from backend.app.database.database import get_db
from backend.app.database.models import Device, TopologyNode, TopologyRelationship, User
from backend.app.topology.graph_engine import rebuild_topology
from backend.app.topology.topology_export import export_topology_svg

router = APIRouter(prefix="/api/topology", tags=["Topology"])


def _fetch_topology_payload(db: Session, demo: bool) -> dict[str, Any]:
    nodes = (
        db.query(TopologyNode)
        .join(Device, TopologyNode.device_id == Device.id)
        .filter(Device.is_demo == demo)
        .all()
    )
    node_ids = {n.id for n in nodes}

    edges = []
    if node_ids:
        edges = (
            db.query(TopologyRelationship)
            .filter(
                TopologyRelationship.source_node_id.in_(node_ids),
                TopologyRelationship.target_node_id.in_(node_ids),
            )
            .all()
        )

    return {
        "nodes": [
            {
                "id": n.id,
                "device_id": n.device_id,
                "label": n.label,
                "node_type": n.node_type,
                "subnet": n.subnet,
                "x": n.x,
                "y": n.y,
                "z": n.z,
                "ip_address": n.device.ip_address if n.device else None,
                "hostname": n.device.hostname if n.device else None,
                "vendor": n.device.vendor if n.device else None,
                "status": n.device.status if n.device else "unknown",
                "is_unknown": n.device.is_unknown if n.device else False,
                "findings_count": len(n.device.findings) if n.device else 0,
                "open_ports_count": len([p for p in n.device.ports if p.state == "open"]) if n.device else 0,
                "metadata": json.loads(n.metadata_json or "{}"),
            }
            for n in nodes
        ],
        "edges": [
            {
                "id": e.id,
                "source": e.source_node_id,
                "target": e.target_node_id,
                "relationship_type": e.relationship_type,
                "relation_category": e.relation_category,
                "confidence": e.confidence,
                "evidence": e.evidence,
            }
            for e in edges
        ],
    }


@router.get("")
def get_topology(
    demo: bool = Query(default=False),
    mode: str = Query(default="logical"),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Return real topology nodes and evidence-backed relationships."""
    payload = _fetch_topology_payload(db, demo=demo)
    payload["mode"] = mode
    return payload


@router.post("/rebuild")
def rebuild_topology_endpoint(
    demo: bool = Query(default=False),
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    """Recompute NetworkX layout and evidence-based relationships."""
    return rebuild_topology(db, include_demo=demo)


@router.get("/export/svg")
def export_svg(
    demo: bool = Query(default=False),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> Response:
    """Export current topology as a dark-cyber vector SVG."""
    payload = _fetch_topology_payload(db, demo=demo)
    svg = export_topology_svg(payload["nodes"], payload["edges"])
    return Response(
        content=svg,
        media_type="image/svg+xml",
        headers={"Content-Disposition": 'attachment; filename="netmapper_topology.svg"'},
    )
