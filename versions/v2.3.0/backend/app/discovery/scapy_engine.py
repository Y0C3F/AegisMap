"""Scapy result merging and multi-source discovery coordination."""

from __future__ import annotations

from typing import Any

from backend.app.discovery.oui_lookup import lookup_vendor, normalize_mac


def merge_discovery_results(
    nmap_hosts: list[dict[str, Any]],
    arp_hosts: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Merge Nmap and Scapy ARP host records by IPv4 address without losing evidence."""
    merged: dict[str, dict[str, Any]] = {}

    for host in nmap_hosts:
        ip = host["ip_address"]
        merged[ip] = dict(host)

    for arp_host in arp_hosts:
        ip = arp_host["ip_address"]
        mac = normalize_mac(arp_host.get("mac_address"))
        if ip not in merged:
            merged[ip] = dict(arp_host)
        else:
            existing = merged[ip]
            if not existing.get("mac_address") and mac:
                existing["mac_address"] = mac
            if not existing.get("vendor") and mac:
                existing["vendor"] = lookup_vendor(mac)
            src = existing.get("discovery_source", "nmap")
            if "scapy_arp" not in src:
                existing["discovery_source"] = f"{src}+scapy_arp"

    return list(merged.values())
