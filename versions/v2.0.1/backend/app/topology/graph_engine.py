"""NetworkX topology graph computation and persistence."""

from __future__ import annotations

import json
import math
from datetime import datetime, timezone
from typing import Any

import networkx as nx
from sqlalchemy.orm import Session

from backend.app.database.models import Device, TopologyNode, TopologyRelationship
from backend.app.topology.relationship_engine import build_evidence_relationships

TIER_Y = {
    "Firewall": 180.0,
    "Router": 120.0,
    "Switch": 60.0,
    "Access Point": 30.0,
    "Server": -20.0,
    "Virtual Machine": -40.0,
    "Network Appliance": -50.0,
    "Workstation": -90.0,
    "Printer": -100.0,
    "Unknown Device": -120.0,
}


def rebuild_topology(
    db: Session,
    include_demo: bool = False,
    scan_id: int | None = None,
    traceroute_map: dict[str, list[str]] | None = None,
) -> dict[str, Any]:
    """Build NetworkX graph, compute 2D/3D coordinates, and persist nodes & relationships."""
    devices = db.query(Device).filter(Device.is_demo == include_demo).all()
    if not devices:
        return {"nodes": 0, "edges": 0}

    dev_dicts: list[dict[str, Any]] = []
    for d in devices:
        dev_dicts.append(
            {
                "id": d.id,
                "ip_address": d.ip_address,
                "hostname": d.hostname,
                "classification": d.classification,
                "subnet": d.subnet,
                "traceroute_hops": (traceroute_map or {}).get(d.ip_address, []),
            }
        )

    rel_dicts = build_evidence_relationships(dev_dicts)

    # Build NetworkX graph for layout & centrality metrics
    graph = nx.Graph()
    for d in dev_dicts:
        graph.add_node(d["ip_address"], classification=d["classification"], subnet=d["subnet"])
    for e in rel_dicts:
        graph.add_edge(e["source_ip"], e["target_ip"], weight=e["confidence"])

    pos_2d = nx.spring_layout(graph, seed=42, scale=260.0, k=1.4 / max(1, math.sqrt(len(dev_dicts))))
    centrality = nx.degree_centrality(graph) if len(graph.nodes) > 1 else {n: 0.0 for n in graph.nodes}

    now = datetime.now(timezone.utc)
    node_by_ip: dict[str, TopologyNode] = {}

    for idx, d in enumerate(devices):
        xy = pos_2d.get(d.ip_address, (0.0, 0.0))
        x_val = float(xy[0])
        z_val = float(xy[1])
        y_val = float(TIER_Y.get(d.classification, -60.0))

        label = d.hostname or d.ip_address
        meta = {
            "ip_address": d.ip_address,
            "mac_address": d.mac_address,
            "vendor": d.vendor,
            "centrality": round(float(centrality.get(d.ip_address, 0.0)), 3),
            "open_ports": len([p for p in d.ports if p.state == "open"]),
        }

        node = db.query(TopologyNode).filter(TopologyNode.device_id == d.id).first()
        if node is None:
            node = TopologyNode(
                device_id=d.id,
                label=label,
                node_type=d.classification,
                subnet=d.subnet,
                x=x_val,
                y=y_val,
                z=z_val,
                metadata_json=json.dumps(meta),
                updated_at=now,
            )
            db.add(node)
            db.flush()
        else:
            node.label = label
            node.node_type = d.classification
            node.subnet = d.subnet
            node.x = x_val
            node.y = y_val
            node.z = z_val
            node.metadata_json = json.dumps(meta)
            node.updated_at = now
        node_by_ip[d.ip_address] = node

    # Replace relationships for this mode's nodes cleanly
    node_ids = [n.id for n in node_by_ip.values()]
    if node_ids:
        db.query(TopologyRelationship).filter(
            TopologyRelationship.source_node_id.in_(node_ids),
            TopologyRelationship.target_node_id.in_(node_ids),
        ).delete(synchronize_session=False)

    created_edges = 0
    for e in rel_dicts:
        src_node = node_by_ip.get(e["source_ip"])
        dst_node = node_by_ip.get(e["target_ip"])
        if src_node and dst_node:
            db.add(
                TopologyRelationship(
                    source_node_id=src_node.id,
                    target_node_id=dst_node.id,
                    relationship_type=e["relationship_type"],
                    relation_category=e["relation_category"],
                    confidence=e["confidence"],
                    evidence=e["evidence"],
                    scan_id=scan_id,
                    created_at=now,
                )
            )
            created_edges += 1

    db.commit()
    return {"nodes": len(node_by_ip), "edges": created_edges}
