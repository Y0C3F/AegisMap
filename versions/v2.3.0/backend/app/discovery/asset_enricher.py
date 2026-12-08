"""Deep read-only LAN asset enrichment (NetBIOS, HTTP/TLS metadata, TCP RTT)."""

from __future__ import annotations

import http.client
import os
import platform
import re
import socket
import ssl
import subprocess
import time
from typing import Any

NBTSTAT_NAME_RE = re.compile(r"^\s*([A-Za-z0-9_-]{1,15})\s+<00>\s+UNIQUE\b")
HTML_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
PING_A_HOST_RE = re.compile(
    r"^(?:Pinging|Envoi d'une requ[êe]te\s+['\"]?Ping['\"]?\s+(?:sur|à))\s+([^\s\[]+)\s+\[(\d{1,3}(?:\.\d{1,3}){3})\]",
    re.IGNORECASE,
)


def parse_ping_a_hostname(output: str, ip_address: str) -> str | None:
    """Extract resolved hostname from Windows `ping -a` output (EN/FR)."""
    if not output:
        return None
    for line in output.splitlines()[:4]:
        m = PING_A_HOST_RE.search(line.strip())
        if m:
            host_part, matched_ip = m.groups()
            if matched_ip == ip_address and host_part != ip_address:
                return host_part.strip()
    return None


def resolve_os_hostname(ip_address: str) -> str | None:
    """Resolve exact LAN hostname via Windows `ping -a` (DNS + LLMNR + mDNS + NetBIOS)."""
    if os.name != "nt":
        return None
    try:
        proc = subprocess.run(
            ["ping", "-a", "-n", "1", "-w", "400", ip_address],
            capture_output=True,
            encoding="cp850",
            errors="replace",
            timeout=2,
            shell=False,
        )
        return parse_ping_a_hostname(proc.stdout or "", ip_address)
    except Exception:
        return None


def parse_nbtstat_output(output: str) -> str | None:
    """Extract the unique NetBIOS computer name (<00> UNIQUE) from `nbtstat -A` output."""
    if not output:
        return None
    for line in output.splitlines():
        m = NBTSTAT_NAME_RE.match(line)
        if m:
            return m.group(1).strip()
    return None


def lookup_netbios_name(ip_address: str) -> str | None:
    """Query NetBIOS name on Windows LANs with a short 2s timeout."""
    if os.name != "nt":
        return None
    try:
        proc = subprocess.run(
            ["nbtstat", "-A", ip_address],
            capture_output=True,
            encoding="cp850",
            errors="replace",
            timeout=2,
            shell=False,
        )
        return parse_nbtstat_output(proc.stdout or "")
    except Exception:
        return None


def probe_http_title(ip_address: str, port: int, use_tls: bool = False) -> dict[str, Any]:
    """Perform a read-only HTTP/HTTPS GET / with 2s timeout to extract title, server, and TLS CN."""
    result: dict[str, Any] = {}
    conn = None
    try:
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(ip_address, port=port, timeout=2.0, context=ctx)
        else:
            conn = http.client.HTTPConnection(ip_address, port=port, timeout=2.0)

        conn.request("GET", "/", headers={"User-Agent": "AegisMap/2.0", "Connection": "close"})
        resp = conn.getresponse()
        server_hdr = resp.getheader("Server")
        if server_hdr:
            result["http_server"] = server_hdr.strip()[:120]

        body = resp.read(8192).decode("utf-8", errors="replace")
        title_match = HTML_TITLE_RE.search(body)
        if title_match:
            cleaned = re.sub(r"\s+", " ", title_match.group(1)).strip()
            if cleaned:
                result["http_title"] = cleaned[:100]

        if use_tls and conn.sock is not None:
            try:
                cert = conn.sock.getpeercert(binary_form=False) or {}
                for rdn in cert.get("subject", ()):
                    for k, v in rdn:
                        if k == "commonName":
                            result["tls_cn"] = str(v)[:120]
                for rdn in cert.get("issuer", ()):
                    for k, v in rdn:
                        if k in ("organizationName", "commonName"):
                            result["tls_issuer"] = str(v)[:120]
                            break
            except Exception:
                pass
    except Exception:
        pass
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    return result


def measure_tcp_rtt(ip_address: str, ports: list[int]) -> float | None:
    """Measure TCP connect round-trip time in milliseconds against the first open port."""
    probe_ports = ports[:3] if ports else [80, 443, 22, 445]
    for port in probe_ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1.2)
        t0 = time.perf_counter()
        try:
            err = sock.connect_ex((ip_address, int(port)))
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if err == 0:
                return round(elapsed_ms, 2)
        except OSError:
            pass
        finally:
            sock.close()
    return None


def enrich_host(host: dict[str, Any]) -> dict[str, Any]:
    """Enrich a discovered host dict with NetBIOS, HTTP/TLS metadata, RTT, and best name."""
    ip = host.get("ip_address", "")
    open_ports = [int(p["port_number"]) for p in host.get("ports", []) if p.get("port_number")]

    enrichment: dict[str, Any] = {
        "netbios_name": host.get("netbios_name"),
        "http_title": host.get("http_title"),
        "http_server": host.get("http_server"),
        "tls_cn": host.get("tls_cn"),
        "tls_issuer": host.get("tls_issuer"),
        "rtt_ms": host.get("rtt_ms"),
    }

    if ip and not enrichment["netbios_name"]:
        enrichment["netbios_name"] = lookup_netbios_name(ip)

    os_resolved_name: str | None = None
    cur_hn = (host.get("hostname") or "").strip()
    if ip and (not cur_hn or cur_hn == ip):
        os_resolved_name = resolve_os_hostname(ip)

    if ip and open_ports:
        if enrichment["rtt_ms"] is None:
            enrichment["rtt_ms"] = measure_tcp_rtt(ip, open_ports)

        for p in (443, 8443):
            if p in open_ports:
                tls_info = probe_http_title(ip, p, use_tls=True)
                for k, v in tls_info.items():
                    enrichment.setdefault(k, v)
                    if not enrichment.get(k):
                        enrichment[k] = v
                break

        for p in (80, 8080):
            if p in open_ports and not enrichment.get("http_title"):
                http_info = probe_http_title(ip, p, use_tls=False)
                for k, v in http_info.items():
                    if not enrichment.get(k):
                        enrichment[k] = v
                break

    # Detect if target is the local scanner host itself
    try:
        local_ips = set(socket.gethostbyname_ex(socket.gethostname())[2])
        if ip in local_ips:
            if not host.get("hostname") or host.get("hostname") == ip:
                host["hostname"] = socket.gethostname()
            if not host.get("os_estimate"):
                host["os_estimate"] = f"{platform.system()} {platform.release()}"
                host["os_confidence"] = 0.95
    except Exception:
        pass

    # Promote best human-readable name if hostname is missing or raw IP
    cur_hn = (host.get("hostname") or "").strip()
    if not cur_hn or cur_hn == ip:
        best_name = (
            os_resolved_name
            or enrichment.get("netbios_name")
            or enrichment.get("tls_cn")
            or enrichment.get("http_title")
        )
        if best_name:
            host["hostname"] = best_name

    host["enrichment"] = {k: v for k, v in enrichment.items() if v is not None}
    return host
