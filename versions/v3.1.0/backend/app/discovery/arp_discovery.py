"""Layer-2 ARP discovery using Scapy and OS ARP cache fallback."""

from __future__ import annotations

import ipaddress
import re
import subprocess
from typing import Any, Iterable

from backend.app.core.logging import get_logger
from backend.app.core.validation import validate_cidr
from backend.app.discovery.oui_lookup import lookup_vendor, normalize_mac

logger = get_logger("netmapper.arp")

ARP_LINE_RE = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})\b"
)


def parse_arp_table_output(output: str, cidr: str) -> list[dict[str, Any]]:
    """Parse `arp -a` output into normalized unicast host dicts within `cidr`."""
    network = validate_cidr(cidr)
    hosts: list[dict[str, Any]] = []
    seen_ips: set[str] = set()

    for line in output.splitlines():
        match = ARP_LINE_RE.match(line)
        if not match:
            continue
        ip_str, mac_raw = match.groups()
        try:
            ip_obj = ipaddress.IPv4Address(ip_str)
        except ValueError:
            continue

        if ip_obj not in network:
            continue
        if ip_obj == network.network_address or ip_obj == network.broadcast_address:
            continue
        if ip_obj.is_multicast or ip_obj.is_loopback or ip_obj.is_link_local:
            continue
        if ip_str in seen_ips:
            continue

        mac_addr = normalize_mac(mac_raw)
        if not mac_addr or mac_addr == "FF:FF:FF:FF:FF:FF" or mac_addr.startswith("01:00:5E"):
            continue

        seen_ips.add(ip_str)
        hosts.append(
            {
                "ip_address": ip_str,
                "mac_address": mac_addr,
                "vendor": lookup_vendor(mac_addr),
                "hostname": None,
                "os_estimate": None,
                "os_confidence": 0.0,
                "status": "active",
                "discovery_source": "arp_cache",
                "ports": [],
                "services": [],
                "traceroute_hops": [],
            }
        )
    return hosts


def read_system_arp_cache(cidr: str) -> list[dict[str, Any]]:
    """Read the local OS ARP cache via `arp -a` without requiring admin privileges."""
    try:
        proc = subprocess.run(
            ["arp", "-a"],
            capture_output=True,
            encoding="cp850" if os.name == "nt" else "utf-8",
            errors="replace",
            timeout=5,
            shell=False,
        )
        return parse_arp_table_output(proc.stdout or "", cidr)
    except Exception as exc:
        logger.debug("System ARP cache read failed: %s", exc)
        return []


def parse_scapy_arp_responses(answered: Iterable[Any]) -> list[dict[str, Any]]:
    """Convert Scapy srp() answered (sent, received) pairs into normalized host dicts."""
    hosts: list[dict[str, Any]] = []
    seen_ips: set[str] = set()
    for pair in answered:
        try:
            _sent, received = pair
            ip_addr = getattr(received, "psrc", None)
            mac_raw = getattr(received, "hwsrc", None)
        except (TypeError, ValueError):
            continue

        if not ip_addr or ip_addr in seen_ips:
            continue
        seen_ips.add(ip_addr)
        mac_addr = normalize_mac(mac_raw)
        hosts.append(
            {
                "ip_address": ip_addr,
                "mac_address": mac_addr,
                "vendor": lookup_vendor(mac_addr),
                "hostname": None,
                "os_estimate": None,
                "os_confidence": 0.0,
                "status": "active",
                "discovery_source": "scapy_arp",
                "ports": [],
                "services": [],
                "traceroute_hops": [],
            }
        )
    return hosts


def arp_sweep(cidr: str, timeout: float = 2.0) -> tuple[list[dict[str, Any]], str | None]:
    """Perform an authorized L2 ARP sweep via Scapy. Returns (hosts, warning_message)."""
    network = validate_cidr(cidr)
    try:
        from scapy.all import ARP, Ether, conf, srp  # type: ignore

        conf.verb = 0
        packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(network))
        answered, _unanswered = srp(packet, timeout=timeout, retry=1, verbose=0)
        return parse_scapy_arp_responses(answered), None
    except PermissionError as exc:
        msg = f"Scapy ARP skipped (insufficient privileges): {exc}"
        logger.warning(msg)
        return [], msg
    except Exception as exc:
        msg = f"Scapy ARP unavailable on this interface/environment: {exc}"
        logger.warning(msg)
        return [], msg
