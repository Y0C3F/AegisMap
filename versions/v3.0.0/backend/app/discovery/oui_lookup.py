"""Local MAC OUI vendor lookup database + Nmap nmap-mac-prefixes loader."""

from __future__ import annotations

import re
import shutil
from pathlib import Path

from backend.app.config import settings

# Fallback curated OUI prefixes (XX:XX:XX -> Vendor)
OUI_DATABASE: dict[str, str] = {
    "00:00:0C": "Cisco Systems",
    "00:1A:A1": "Cisco Systems",
    "00:1B:54": "Cisco Systems",
    "F4:CF:E2": "Cisco Systems",
    "00:05:85": "Juniper Networks",
    "00:10:DB": "Juniper Networks",
    "24:A4:3C": "Ubiquiti Inc.",
    "74:83:C2": "Ubiquiti Inc.",
    "FC:EC:DA": "Ubiquiti Inc.",
    "B4:FB:E4": "Ubiquiti Inc.",
    "4C:5E:0C": "MikroTik",
    "D4:CA:6D": "MikroTik",
    "6C:3B:6B": "MikroTik",
    "00:09:0F": "Fortinet",
    "70:4C:A5": "Fortinet",
    "90:6C:AC": "Fortinet",
    "00:1B:17": "Palo Alto Networks",
    "B4:0C:25": "Palo Alto Networks",
    "00:0B:86": "Aruba / HPE",
    "24:DE:C6": "Aruba / HPE",
    "9C:1C:12": "Aruba / HPE",
    "14:FE:B5": "Dell Inc.",
    "F8:BC:12": "Dell Inc.",
    "D4:BE:D9": "Dell Inc.",
    "3C:D9:2B": "Hewlett Packard",
    "00:1E:0B": "Hewlett Packard",
    "94:57:A5": "Hewlett Packard",
    "E8:6A:64": "Lenovo",
    "54:EE:75": "Lenovo",
    "00:1C:B3": "Apple, Inc.",
    "AC:BC:32": "Apple, Inc.",
    "F0:18:98": "Apple, Inc.",
    "00:1B:21": "Intel Corporate",
    "3C:97:0E": "Intel Corporate",
    "A4:4C:C8": "Intel Corporate",
    "00:50:56": "VMware, Inc.",
    "00:0C:29": "VMware, Inc.",
    "00:05:69": "VMware, Inc.",
    "52:54:00": "QEMU / KVM / Proxmox",
    "00:15:5D": "Microsoft Hyper-V",
    "08:00:27": "Oracle VirtualBox",
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Foundation",
    "E4:5F:01": "Raspberry Pi Foundation",
    "00:11:32": "Synology Incorporated",
    "00:80:77": "Brother Industries",
    "00:1E:8F": "Canon Inc.",
    "00:00:AA": "Xerox Corporation",
    "00:14:6C": "Netgear",
    "C0:3F:0E": "Netgear",
    "50:C7:BF": "TP-Link Technologies",
    "AC:84:C6": "TP-Link Technologies",
    "00:25:90": "Super Micro Computer",
    "AC:1F:6B": "Super Micro Computer",
}

_NMAP_OUI_CACHE: dict[str, str] | None = None


def _load_nmap_mac_prefixes() -> dict[str, str]:
    """Load Nmap's local nmap-mac-prefixes database if present on disk."""
    global _NMAP_OUI_CACHE
    if _NMAP_OUI_CACHE is not None:
        return _NMAP_OUI_CACHE

    cache: dict[str, str] = {}
    candidates: list[Path] = []
    nmap_bin = settings.NMAP_PATH or shutil.which("nmap")
    if nmap_bin:
        candidates.append(Path(nmap_bin).resolve().parent / "nmap-mac-prefixes")
    candidates.extend(
        [
            Path("/usr/share/nmap/nmap-mac-prefixes"),
            Path("/usr/local/share/nmap/nmap-mac-prefixes"),
        ]
    )

    for path in candidates:
        if path.is_file():
            try:
                for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split(None, 1)
                    if len(parts) == 2 and len(parts[0]) == 6:
                        hex6 = parts[0].upper()
                        key = f"{hex6[0:2]}:{hex6[2:4]}:{hex6[4:6]}"
                        cache[key] = parts[1].strip()
                break
            except OSError:
                continue

    _NMAP_OUI_CACHE = cache
    return _NMAP_OUI_CACHE


def normalize_mac(mac: str | None) -> str | None:
    """Normalize a MAC address to uppercase colon-separated XX:XX:XX:XX:XX:XX."""
    if not mac:
        return None
    hex_chars = re.sub(r"[^0-9A-Fa-f]", "", mac)
    if len(hex_chars) != 12:
        return mac.strip().upper()
    pairs = [hex_chars[i : i + 2].upper() for i in range(0, 12, 2)]
    return ":".join(pairs)


def is_locally_administered_mac(mac: str | None) -> bool:
    """Return True if the MAC address has the IEEE 802.3 LAA bit (randomized/private MAC) set."""
    norm = normalize_mac(mac)
    if not norm or len(norm) < 2:
        return False
    try:
        first_octet = int(norm[:2], 16)
        return bool(first_octet & 0x02)
    except ValueError:
        return False


def lookup_vendor(mac: str | None) -> str | None:
    """Resolve hardware vendor from a MAC address using Nmap's local OUI DB + fallback."""
    norm = normalize_mac(mac)
    if not norm or len(norm) < 8:
        return None
    prefix = norm[:8]
    nmap_oui = _load_nmap_mac_prefixes()
    if prefix in nmap_oui:
        return nmap_oui[prefix]
    if prefix in OUI_DATABASE:
        return OUI_DATABASE[prefix]
    if is_locally_administered_mac(norm):
        return "Private / Randomized MAC"
    return None
