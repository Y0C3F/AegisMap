"""Service enrichment and safe reverse DNS resolution."""

from __future__ import annotations

import socket
from typing import Any

REMOTE_ADMIN_PORTS = {22, 23, 3389, 5900, 5985, 5986}
UNENCRYPTED_PORTS = {21, 23, 80, 110, 143, 161, 389, 8080}
DATABASE_PORTS = {1433, 1521, 3306, 5432, 6379, 27017}
FILE_SHARING_PORTS = {139, 445, 2049}
DIRECTORY_PORTS = {53, 88, 389, 636}


def safe_reverse_dns(ip_address: str) -> str | None:
    """Attempt reverse PTR lookup with a short fallback."""
    try:
        hostname, _aliases, _addrs = socket.gethostbyaddr(ip_address)
        return hostname
    except (socket.herror, socket.gaierror, OSError):
        return None


def enrich_services(services: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Tag discovered services with functional categories."""
    enriched: list[dict[str, Any]] = []
    for svc in services:
        item = dict(svc)
        port = int(item.get("port_number") or 0)
        name = (item.get("name") or "").lower()
        tags: list[str] = []

        if port in REMOTE_ADMIN_PORTS or name in {"ssh", "telnet", "ms-wbt-server", "vnc"}:
            tags.append("remote_admin")
        if port in UNENCRYPTED_PORTS or name in {"telnet", "ftp", "http", "snmp"}:
            tags.append("unencrypted")
        if port in DATABASE_PORTS or name in {"mysql", "postgresql", "ms-sql-s", "redis", "mongodb"}:
            tags.append("database")
        if port in FILE_SHARING_PORTS or name in {"microsoft-ds", "netbios-ssn", "nfs"}:
            tags.append("file_sharing")
        if port in DIRECTORY_PORTS or name in {"domain", "ldap", "ldaps", "kerberos-sec"}:
            tags.append("directory_service")

        item["categories"] = tags
        enriched.append(item)
    return enriched
