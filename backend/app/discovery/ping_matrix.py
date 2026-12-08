"""Angry IP-style Combined Multi-Method Discovery & Availability Matrix.

Combines:
1. ICMP Echo (2 packets)
2. TCP Connect / RST Liveness Probe (catches ICMP-blocked public/firewall hosts)
3. Angry IP-style Fetchers: Reverse DNS PTR, NetBIOS/OS Hostname, Open Ports, Web Title/Server
"""

from __future__ import annotations

import concurrent.futures
import errno
import ipaddress
import os
import re
import socket
import subprocess
import time
from typing import Any

from backend.app.core.validation import ScopeValidationError, validate_cidr
from backend.app.discovery.arp_discovery import read_system_arp_cache
from backend.app.discovery.asset_enricher import (
    lookup_netbios_name,
    probe_http_title,
    resolve_os_hostname,
)

RTT_RE = re.compile(r"(?:temps|time)\s*([=<])\s*(\d+(?:\.\d+)?)\s*ms", re.IGNORECASE)
TTL_RE = re.compile(r"TTL\s*=\s*(\d+)", re.IGNORECASE)
UNREACHABLE_MARKERS = (
    "unreachable",
    "impossible",
    "timed out",
    "dépassé",
    "100% loss",
    "100% de perte",
)
CONN_REFUSED_CODES = {errno.ECONNREFUSED, 10061, 111}
DEFAULT_PROBE_PORTS = (80, 443, 22, 53, 445, 3389, 8080, 8443)


def expand_ip_range(start_ip: str, end_ip: str, max_hosts: int = 1024) -> list[str]:
    """Validate and expand an inclusive IPv4 [start_ip, end_ip] range."""
    try:
        start_obj = ipaddress.IPv4Address(start_ip.strip())
        end_obj = ipaddress.IPv4Address(end_ip.strip())
    except ValueError as exc:
        raise ScopeValidationError(f"Invalid IPv4 address in range: {exc}") from exc

    if int(start_obj) > int(end_obj):
        raise ScopeValidationError("Start IP must be less than or equal to End IP.")

    count = int(end_obj) - int(start_obj) + 1
    if count > max_hosts:
        raise ScopeValidationError(
            f"IP range contains {count} hosts; maximum allowed per sweep is {max_hosts}."
        )

    ips: list[str] = []
    for val in range(int(start_obj), int(end_obj) + 1):
        ip_obj = ipaddress.IPv4Address(val)
        if ip_obj.is_multicast or ip_obj.is_unspecified:
            raise ScopeValidationError(f"Multicast or unspecified address '{ip_obj}' cannot be pinged.")
        ips.append(str(ip_obj))
    return ips


def parse_ping_output(output: str) -> tuple[bool, float | None, int | None]:
    """Parse Windows (EN/FR) or Linux ping output into (is_alive, avg_rtt_ms, ttl)."""
    if not output:
        return False, None, None

    rtts: list[float] = []
    ttl: int | None = None

    for line in output.splitlines():
        lower = line.lower()
        if any(marker in lower for marker in UNREACHABLE_MARKERS):
            continue
        ttl_match = TTL_RE.search(line)
        if not ttl_match:
            continue
        ttl = int(ttl_match.group(1))
        rtt_match = RTT_RE.search(line)
        if rtt_match:
            op, val = rtt_match.groups()
            rtts.append(0.5 if op == "<" else float(val))

    if ttl is None:
        return False, None, None

    avg_rtt = round(sum(rtts) / len(rtts), 2) if rtts else None
    return True, avg_rtt, ttl


def infer_os_from_ttl(ttl: int | None) -> str | None:
    """Estimate OS family from ICMP TTL value (heuristic, not definitive)."""
    if ttl is None:
        return None
    if ttl <= 64:
        return "Linux / macOS / Mobile (TTL~64)"
    if ttl <= 128:
        return "Windows (TTL~128)"
    return "Network Appliance / Router (TTL~255)"


def tcp_liveness_probe(
    ip_str: str,
    ports: tuple[int, ...] = DEFAULT_PROBE_PORTS,
    timeout: float = 0.65,
) -> tuple[bool, float | None, str | None, list[int]]:
    """Probe common TCP ports to detect alive hosts even when ICMP is filtered.

    - connect_ex == 0 -> TCP-OPEN (port open, host alive)
    - connect_ex in CONN_REFUSED_CODES -> TCP-RST (host actively replied RST, host alive)
    """
    open_ports: list[int] = []
    best_rtt: float | None = None
    saw_rst = False

    for port in ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        t0 = time.perf_counter()
        try:
            err = sock.connect_ex((ip_str, int(port)))
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            if err == 0:
                open_ports.append(int(port))
                if best_rtt is None or elapsed_ms < best_rtt:
                    best_rtt = elapsed_ms
            elif err in CONN_REFUSED_CODES:
                saw_rst = True
                if best_rtt is None or elapsed_ms < best_rtt:
                    best_rtt = elapsed_ms
        except OSError:
            pass
        finally:
            sock.close()

    if open_ports:
        return True, best_rtt, "TCP-OPEN", open_ports
    if saw_rst:
        return True, best_rtt, "TCP-RST", []
    return False, None, None, []


def _ping_single_host(ip_str: str) -> dict[str, Any]:
    """Angry IP-style combined probe: ICMP -> TCP Open/RST -> PTR/NetBIOS/HTTP fetchers."""
    if os.name == "nt":
        cmd = ["ping", "-n", "2", "-w", "1200", ip_str]
    else:
        cmd = ["ping", "-c", "2", "-W", "1", ip_str]

    icmp_alive = False
    rtt_ms: float | None = None
    ttl: int | None = None

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            encoding="cp850" if os.name == "nt" else "utf-8",
            errors="replace",
            timeout=5,
            shell=False,
        )
        icmp_alive, rtt_ms, ttl = parse_ping_output(proc.stdout or "")
    except Exception:
        icmp_alive, rtt_ms, ttl = False, None, None

    # Always run TCP probe so we capture open ports AND catch ICMP-blocked hosts
    tcp_alive, tcp_rtt, tcp_method, open_ports = tcp_liveness_probe(ip_str)
    is_alive = icmp_alive or tcp_alive

    detection_method: str | None = None
    if icmp_alive and open_ports:
        detection_method = "ICMP+TCP"
    elif icmp_alive:
        detection_method = "ICMP"
    elif tcp_alive:
        detection_method = tcp_method
        if rtt_ms is None:
            rtt_ms = tcp_rtt

    hostname: str | None = None
    web_detect: str | None = None

    if is_alive:
        # 1. Reverse DNS PTR (works on public & LAN IPs)
        try:
            hn, _a, _i = socket.gethostbyaddr(ip_str)
            if hn and hn != ip_str:
                hostname = hn
        except OSError:
            pass

        # 2. Windows native DNS/LLMNR/mDNS/NetBIOS on private LANs
        try:
            ip_obj = ipaddress.IPv4Address(ip_str)
            if not hostname and ip_obj.is_private:
                hostname = resolve_os_hostname(ip_str) or lookup_netbios_name(ip_str)
        except ValueError:
            pass

        # 3. Quick Web Detect fetcher if 80/443/8080/8443 is open
        for web_port, use_tls in ((443, True), (8443, True), (80, False), (8080, False)):
            if web_port in open_ports:
                info = probe_http_title(ip_str, web_port, use_tls=use_tls)
                web_detect = info.get("http_title") or info.get("http_server") or info.get("tls_cn")
                if not hostname and info.get("tls_cn"):
                    hostname = info["tls_cn"]
                if web_detect:
                    break

    return {
        "ip_address": ip_str,
        "hostname": hostname,
        "status": "alive" if is_alive else "dead",
        "detection_method": detection_method,
        "rtt_ms": rtt_ms,
        "ttl": ttl,
        "os_hint": infer_os_from_ttl(ttl),
        "open_ports": open_ports,
        "web_detect": web_detect,
    }


def _run_concurrent_ping(
    host_ips: list[str],
    label: str,
    arp_cidr: str | None = None,
    max_workers: int = 48,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    results_by_ip: dict[str, dict[str, Any]] = {}

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(max_workers, len(host_ips))) as pool:
        futures = {pool.submit(_ping_single_host, ip): ip for ip in host_ips}
        for fut in concurrent.futures.as_completed(futures):
            ip = futures[fut]
            try:
                results_by_ip[ip] = fut.result()
            except Exception:
                results_by_ip[ip] = {
                    "ip_address": ip,
                    "hostname": None,
                    "status": "dead",
                    "detection_method": None,
                    "rtt_ms": None,
                    "ttl": None,
                    "os_hint": None,
                    "open_ports": [],
                    "web_detect": None,
                }

    arp_map: dict[str, dict[str, Any]] = {}
    if arp_cidr:
        arp_map = {h["ip_address"]: h for h in read_system_arp_cache(arp_cidr)}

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
    reachability_notice = None
    ipinfo_summary = None
    if alive_count == 0:
        try:
            first_ip = ipaddress.IPv4Address(host_ips[0])
            if not (first_ip.is_private and not first_ip.is_global):
                from backend.app.intelligence.threat_intel import fetch_ipinfo

                ipinfo_summary = fetch_ipinfo(host_ips[0])
        except Exception:
            ipinfo_summary = None

        reachability_notice = (
            f"Range '{label}' appears unreachable or out of scope from your current network "
            "(0 hosts responded to ICMP or TCP probes)."
        )
        if ipinfo_summary and not ipinfo_summary.get("bogon"):
            org = ipinfo_summary.get("org") or "Unknown ASN"
            country = ipinfo_summary.get("country") or "-"
            city = ipinfo_summary.get("city") or "-"
            reachability_notice += (
                f" IPinfo confirms this public block exists: {org} ({city}, {country})."
            )

    return {
        "cidr": label,
        "total_hosts": len(ordered_hosts),
        "alive_count": alive_count,
        "dead_count": dead_count,
        "avg_rtt_ms": round(sum(rtts) / len(rtts), 2) if rtts else None,
        "min_rtt_ms": min(rtts) if rtts else None,
        "max_rtt_ms": max(rtts) if rtts else None,
        "duration_sec": round(time.perf_counter() - t0, 2),
        "reachability_notice": reachability_notice,
        "ipinfo_summary": ipinfo_summary,
        "hosts": ordered_hosts,
    }


def ping_ip_range(start_ip: str, end_ip: str, max_workers: int = 48) -> dict[str, Any]:
    """Probe every IPv4 address from start_ip through end_ip inclusive."""
    host_ips = expand_ip_range(start_ip, end_ip)
    arp_scope = f"{start_ip.rsplit('.', 1)[0]}.0/24"
    return _run_concurrent_ping(
        host_ips,
        label=f"{start_ip} - {end_ip}",
        arp_cidr=arp_scope,
        max_workers=max_workers,
    )


def ping_subnet(cidr: str, max_workers: int = 48) -> dict[str, Any]:
    """Probe all usable host IPs in `cidr`, returning alive and dead assets."""
    network = validate_cidr(cidr)
    if network.prefixlen < 22:
        raise ScopeValidationError(
            "Subnet Availability Matrix supports /22 to /32 ranges (max 1,022 hosts)."
        )
    host_ips = [str(ip) for ip in network.hosts()] or [str(network.network_address)]
    return _run_concurrent_ping(
        host_ips,
        label=str(network),
        arp_cidr=str(network),
        max_workers=max_workers,
    )
