"""SVG export generator for network topology maps."""

from __future__ import annotations

from html import escape
from typing import Any


def export_topology_svg(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    title: str = "NetMapper Network Topology",
) -> str:
    """Render a clean dark-cyber vector SVG representation of the topology."""
    width, height = 1200, 760
    if not nodes:
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}">'
            f'<rect width="100%" height="100%" fill="#070b14"/>'
            f'<text x="600" y="380" fill="#94a3b8" text-anchor="middle" font-family="sans-serif" font-size="18">'
            f"No topology nodes available</text></svg>"
        )

    xs = [float(n.get("x") or 0.0) for n in nodes]
    zs = [float(n.get("z") or n.get("y") or 0.0) for n in nodes]
    min_x, max_x = min(xs), max(xs)
    min_z, max_z = min(zs), max(zs)
    span_x = max(1.0, max_x - min_x)
    span_z = max(1.0, max_z - min_z)

    def map_pos(n: dict[str, Any]) -> tuple[float, float]:
        nx_val = float(n.get("x") or 0.0)
        nz_val = float(n.get("z") or n.get("y") or 0.0)
        px = 120.0 + ((nx_val - min_x) / span_x) * (width - 240.0)
        py = 110.0 + ((nz_val - min_z) / span_z) * (height - 220.0)
        return px, py

    pos_map = {n["id"]: map_pos(n) for n in nodes}

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#070b14"/>',
        f'<text x="36" y="42" fill="#e2e8f0" font-family="sans-serif" font-size="20" font-weight="bold">{escape(title)}</text>',
    ]

    for e in edges:
        p1 = pos_map.get(e["source"])
        p2 = pos_map.get(e["target"])
        if not p1 or not p2:
            continue
        cat = e.get("relation_category", "inferred")
        stroke = "#38bdf8" if cat == "observed" else ("#64748b" if cat == "inferred" else "#f59e0b")
        dash = "" if cat == "observed" else ' stroke-dasharray="6,4"'
        lines.append(
            f'<line x1="{p1[0]:.1f}" y1="{p1[1]:.1f}" x2="{p2[0]:.1f}" y2="{p2[1]:.1f}" '
            f'stroke="{stroke}" stroke-width="2" stroke-opacity="0.75"{dash}/>'
        )

    for n in nodes:
        px, py = pos_map[n["id"]]
        fill = "#f59e0b" if n.get("is_unknown") else "#0ea5e9"
        label = escape(str(n.get("label") or n.get("ip_address") or n["id"]))
        ip = escape(str(n.get("ip_address") or ""))
        lines.append(f'<circle cx="{px:.1f}" cy="{py:.1f}" r="14" fill="{fill}" stroke="#e2e8f0" stroke-width="2"/>')
        lines.append(
            f'<text x="{px:.1f}" y="{py + 28:.1f}" fill="#e2e8f0" text-anchor="middle" '
            f'font-family="sans-serif" font-size="11">{label}</text>'
        )
        if ip and ip != label:
            lines.append(
                f'<text x="{px:.1f}" y="{py + 42:.1f}" fill="#94a3b8" text-anchor="middle" '
                f'font-family="monospace" font-size="10">{ip}</text>'
            )

    lines.append("</svg>")
    return "\n".join(lines)
