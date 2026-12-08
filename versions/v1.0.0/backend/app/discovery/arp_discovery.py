"""Layer-2 ARP discovery using Scapy with graceful fallback."""

from __future__ import annotations

from typing import Any, Iterable

from backend.app.core.logging import get_logger
from backend.app.core.validation import validate_cidr
from backend.app.discovery.oui_lookup import lookup_vendor, normalize_mac

logger = get_logger("netmapper.arp")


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
        msg = f"ARP discovery skipped (insufficient privileges): {exc}"
        logger.warning(msg)
        return [], msg
    except Exception as exc:
        msg = f"ARP discovery unavailable on this interface/environment: {exc}"
        logger.warning(msg)
        return [], msg
