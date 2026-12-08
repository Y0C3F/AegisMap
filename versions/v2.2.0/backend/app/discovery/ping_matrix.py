"""Concurrent ICMP Subnet Availability & Latency Matrix for White-Hat Auditing."""

from __future__ import annotations

import concurrent.futures
import os
import re
import subprocess
import time
from typing import Any

from backend.app.core.validation import ScopeValidationError, validate_cidr
from backend.app.discovery.arp_discovery import read_system_arp_cache
from backend.app.discovery.asset_enricher import parse_ping_a_hostname

RTT_RE = re.compile(r"(?:temps|time)\s*([=<])\s*(\d+(?:\.\d+)?)\s*ms", re.IGNORECASE)
TTL_RE = re.compile(r"TTL\s*=\s*(\d+)", re.IGNORECASE)


def parse_ping_output(output: str) -> tuple[bool, float | None, int | None]:
    """Parse Windows (EN/FR) or Linux ping output into (is_alive, rtt_ms, ttl)."""
    if not output:
        return False, None, None

    ttl_match = TTL_RE.search(output)
    rtt_match = RTT_RE.search(output)

    ttl = int(ttl_match.group(1)) if ttl_match else None
    rtt_ms: float | None = None
    if rtt_match:
        op, val = rtt_match.groups()
        rtt_ms = 0.5 if op == "<" else round(float(val), 2)

    is_alive = ttl is not None or rtt_ms is not None
    return is_alive, rtt_ms, ttl


def infer_os_from_ttl(ttl: int | None) -> str | None:
    """Estimate OS family from ICMP TTL value (heuristic, not definitive)."""
    if ttl is None:
        return None
    if ttl <= 64:
        return "Linux / macOS / Mobile (TTL~64)"
    if ttl <= 128:
        return "Windows (TTL~128)"
    return "Network Appliance / Router (TTL~255)"


def _ping_single_host(ip_str: str, timeout_ms: int = 600) -> dict[str, Any]:
    if os.name == "nt":
        cmd = ["ping", "-a", "-n", "1", "-w", str(timeout_ms), ip_str]
    else:
        timeout_sec = max(1, round(timeout_ms / 1000))
        cmd = ["ping", "-c", "1", "-W", str(timeout_sec), ip_str]

    hostname: str | None = None
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            encoding="cp850" if os.name == "nt" else "utf-8",
            errors="replace",
            timeout=max(2, (timeout_ms / 1000.0) + 1.5),
            shell=False,
        )
        out = proc.stdout or ""
        is_alive, rtt_ms, ttl = parse_ping_output(out)
        if is_alive and os.name == "nt":
            hostname = parse_ping_a_hostname(out, ip_str)
    except Exception:
        is_alive, rtt_ms, ttl = False, None, None

    return {
        "ip_address": ip_str,
        "hostname": hostname,
        "status": "alive" if is_alive else "dead",
        "rtt_ms": rtt_ms,
        "ttl": ttl,
        "os_hint": infer_os_from_ttl(ttl),
    }


def ping_subnet(
    cidr: str,
    timeout_ms: int = 600,
    max_workers: int = 48,
) -> dict[str, Any]:
    """Ping all usable host IPs in `cidr`, returning alive (with ms RTT) and dead assets."""
    network = validate_cidr(cidr)
    if network.prefixlen < 22:
        raise ScopeValidationError(
            "Subnet Availability Matrix supports /22 to /32 ranges (max 1,022 hosts)."
        )

    host_ips = [str(ip) for ip in network.hosts()]
    if not host_ips:
        host_ips = [str(network.network_address)]

    t0 = time.perf_counter()
    results_by_ip: dict[str, dict[str, Any]] = {}

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(max_workers, len(host_ips))) as pool:
        futures = {pool.submit(_ping_single_host, ip, timeout_ms): ip for ip in host_ips}
        for fut in concurrent.futures.as_completed(futures):
            ip = futures[fut]
            try:
                results_by_ip[ip] = fut.result()
            except Exception:
                results_by_ip[ip] = {
                    "ip_address": ip,
                    "status": "dead",
                    "rtt_ms": None,
                    "ttl": None,
                    "os_hint": None,
                }

    # Enrich with OS ARP cache (MAC + Vendor)
    arp_map = {h["ip_address"]: h for h in read_system_arp_cache(str(network))}
    ordered_hosts: list[dict[str, Any]] = []
    rtts: list[float] = []

    for ip in host_ips:
        row = results_by_ip[ip]
        arp = arp_map.get(ip, {})
        row["mac_address"] = arp.get("mac_address")
        row["vendor"] = arp.get("vendor")
        if row["status"] == "alive" and row["rtt_ms"] is not None:
            rtts.append(row["rtt_ms"])
        ordered_hosts.append(row)

    alive_count = sum(1 for h in ordered_hosts if h["status"] == "alive")
    dead_count = len(ordered_hosts) - alive_count
    duration_sec = round(time.perf_counter() - t0, 2)

    return {
        "cidr": str(network),
        "total_hosts": len(ordered_hosts),
        "alive_count": alive_count,
        "dead_count": dead_count,
        "avg_rtt_ms": round(sum(rtts) / len(rtts), 2) if rtts else None,
        "min_rtt_ms": min(rtts) if rtts else None,
        "max_rtt_ms": max(rtts) if rtts else None,
        "duration_sec": duration_sec,
        "hosts": ordered_hosts,
    }
