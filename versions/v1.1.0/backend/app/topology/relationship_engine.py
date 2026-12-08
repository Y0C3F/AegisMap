"""Evidence-based topology relationship inference engine.

Distinguishes strictly between:
- 'observed': Directly observed via traceroute hops or L2 ARP adjacency.
- 'inferred': Inferred subnet-to-gateway relationship when a Router/Firewall exists.
- 'unknown': Minimal peer association only when no gateway is identified.
Never invents physical switch/cable connections solely from shared subnet membership.
"""

from __future__ import annotations

from typing import Any


def build_evidence_relationships(
    devices: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Generate evidence-tagged relationships between discovered devices."""
    by_ip = {d["ip_address"]: d for d in devices if d.get("ip_address")}
    edges: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str]] = set()

    def add_edge(
        src_ip: str,
        dst_ip: str,
        rel_type: str,
        category: str,
        confidence: float,
        evidence: str,
    ) -> None:
        if src_ip == dst_ip or src_ip not in by_ip or dst_ip not in by_ip:
            return
        pair = (min(src_ip, dst_ip), max(src_ip, dst_ip))
        if pair in seen_pairs:
            return
        seen_pairs.add(pair)
        edges.append(
            {
                "source_ip": src_ip,
                "target_ip": dst_ip,
                "relationship_type": rel_type,
                "relation_category": category,
                "confidence": round(confidence, 2),
                "evidence": evidence,
            }
        )

    # 1. Directly observed traceroute hop relationships
    for dev in devices:
        hops = dev.get("traceroute_hops") or []
        prev_ip: str | None = None
        for hop_ip in hops:
            if hop_ip in by_ip and prev_ip and prev_ip in by_ip:
                add_edge(
                    prev_ip,
                    hop_ip,
                    rel_type="routed_hop",
                    category="observed",
                    confidence=0.92,
                    evidence=f"Directly observed consecutive traceroute hops ({prev_ip} -> {hop_ip})",
                )
            prev_ip = hop_ip

    # 2. Group by subnet to link hosts to detected gateway/router/firewall (inferred)
    subnets: dict[str, list[dict[str, Any]]] = {}
    for dev in devices:
        subnet = dev.get("subnet") or "unknown"
        subnets.setdefault(subnet, []).append(dev)

    gateways = [
        d
        for d in devices
        if d.get("classification") in ("Firewall", "Router")
    ]
    core_gw = gateways[0] if gateways else None

    for subnet, members in subnets.items():
        if len(members) < 2:
            continue
        # Prefer a router/firewall/switch inside the same subnet
        subnet_gw = next(
            (
                m
                for m in members
                if m.get("classification") in ("Firewall", "Router", "Switch")
            ),
            None,
        )
        anchor = subnet_gw or core_gw
        if anchor is not None:
            for m in members:
                if m["ip_address"] == anchor["ip_address"]:
                    continue
                is_same_subnet = m.get("subnet") == anchor.get("subnet")
                add_edge(
                    anchor["ip_address"],
                    m["ip_address"],
                    rel_type="subnet_gateway" if is_same_subnet else "routed_subnet",
                    category="inferred",
                    confidence=0.68 if is_same_subnet else 0.55,
                    evidence=(
                        f"Inferred logical association in subnet {subnet} via detected "
                        f"{anchor.get('classification', 'Gateway')} ({anchor['ip_address']}); "
                        "physical L2 port not directly observed."
                    ),
                )
        else:
            # No gateway identified: connect to first member as unknown logical peer
            head = members[0]
            for m in members[1:]:
                add_edge(
                    head["ip_address"],
                    m["ip_address"],
                    rel_type="shared_subnet_unverified",
                    category="unknown",
                    confidence=0.25,
                    evidence=f"Shared IPv4 subnet ({subnet}) without observed L2/L3 gateway.",
                )

    return edges
