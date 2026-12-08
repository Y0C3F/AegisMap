"""Evidence-based device classification engine."""

from __future__ import annotations

from typing import Any

DEVICE_CATEGORIES = (
    "Router",
    "Switch",
    "Firewall",
    "Server",
    "Workstation",
    "Printer",
    "Access Point",
    "Virtual Machine",
    "Network Appliance",
    "Unknown Device",
)


def classify_device(host_data: dict[str, Any]) -> dict[str, Any]:
    """Classify a discovered host strictly from observed evidence.

    Never presents uncertain guesses as confirmed facts: returns both a
    confidence score (0.0-1.0) and explicit evidence strings.
    """
    ip = host_data.get("ip_address", "")
    vendor = (host_data.get("vendor") or "").lower()
    hostname = (host_data.get("hostname") or "").lower()
    os_est = (host_data.get("os_estimate") or "").lower()
    ports = {int(p["port_number"]) for p in host_data.get("ports", []) if p.get("port_number")}
    svc_names = {(s.get("name") or "").lower() for s in host_data.get("services", [])}

    scores: dict[str, float] = {cat: 0.0 for cat in DEVICE_CATEGORIES}
    evidence: dict[str, list[str]] = {cat: [] for cat in DEVICE_CATEGORIES}

    def add(cat: str, pts: float, reason: str) -> None:
        scores[cat] += pts
        evidence[cat].append(reason)

    # Printer signals
    if ports & {515, 631, 9100}:
        add("Printer", 0.55, f"Printing ports open: {sorted(ports & {515, 631, 9100})}")
    if any(v in vendor for v in ("brother", "canon", "xerox", "epson")):
        add("Printer", 0.35, f"Printer vendor OUI: {host_data.get('vendor')}")
    if any(k in hostname for k in ("prn", "printer", "mfp")):
        add("Printer", 0.25, f"Hostname indicates printer: {host_data.get('hostname')}")

    # Firewall signals
    if any(v in vendor for v in ("palo alto", "fortinet", "checkpoint", "sophos")):
        add("Firewall", 0.45, f"Security appliance vendor: {host_data.get('vendor')}")
    if any(k in hostname for k in ("fw", "firewall", "pfsense", "opnsense", "fortigate")):
        add("Firewall", 0.40, f"Hostname suggests firewall: {host_data.get('hostname')}")
    if any(k in os_est for k in ("fortios", "pan-os", "pfsense")):
        add("Firewall", 0.45, f"OS estimate matches firewall: {host_data.get('os_estimate')}")

    # Router signals (enterprise + ISP gateways like Livebox/Freebox/FritzBox)
    if any(k in hostname for k in ("rtr", "router", "gw", "gateway", "core-rt", "livebox", "freebox", "bbox", "fritz")):
        add("Router", 0.45, f"Hostname suggests router/gateway: {host_data.get('hostname')}")
    if any(v in vendor for v in ("cisco", "juniper", "mikrotik", "sagemcom", "arcadyan", "technicolor")) and (
        ports & {53, 80, 161, 179, 443}
    ):
        add("Router", 0.40, f"Gateway ports on network vendor ({host_data.get('vendor')})")
    if ip.endswith(".1") or ip.endswith(".254"):
        add("Router", 0.15, "Conventional gateway host address (.1/.254)")
        if 53 in ports and (80 in ports or 443 in ports):
            add("Router", 0.25, "Gateway address exposing DNS + HTTP(S) admin interface")

    # Switch signals
    if any(k in hostname for k in ("sw", "switch", "tor-", "dist-sw")):
        add("Switch", 0.45, f"Hostname suggests switch: {host_data.get('hostname')}")
    if any(v in vendor for v in ("aruba", "cisco", "netgear", "hpe")) and 161 in ports and 22 in ports:
        add("Switch", 0.30, "SNMP + SSH management on switching vendor")

    # Access Point signals
    if any(k in hostname for k in ("ap-", "wifi", "wlan", "uap")):
        add("Access Point", 0.50, f"Hostname suggests wireless AP: {host_data.get('hostname')}")
    if "ubiquiti" in vendor and (8080 in ports or 22 in ports):
        add("Access Point", 0.30, "Ubiquiti OUI with management port")

    # Virtual Machine signals
    if any(v in vendor for v in ("vmware", "qemu", "hyper-v", "virtualbox")):
        add("Virtual Machine", 0.55, f"Hypervisor MAC OUI: {host_data.get('vendor')}")

    # Server signals
    server_ports = {22, 53, 80, 443, 445, 1433, 3306, 5432, 6379, 8080, 8443}
    if len(ports & server_ports) >= 2 and not (ip.endswith(".1") or "livebox" in hostname):
        add("Server", 0.45, f"Multiple server ports open: {sorted(ports & server_ports)}")
    if any(k in os_est for k in ("linux", "ubuntu", "debian", "centos", "red hat", "windows server", "freebsd")):
        add("Server", 0.25, f"Server-capable OS estimate: {host_data.get('os_estimate')}")
    if any(k in hostname for k in ("srv", "server", "db", "web", "app", "dc", "ns", "api")):
        add("Server", 0.30, f"Hostname indicates server role: {host_data.get('hostname')}")
    if svc_names & {"postgresql", "mysql", "domain", "ldap", "http", "https"} and not ip.endswith(".1"):
        add("Server", 0.20, "Server application service detected")

    # Workstation signals
    if 3389 in ports and not (ports & {53, 80, 443, 3306, 5432}):
        add("Workstation", 0.40, "RDP (3389) open without server services")
    if any(k in os_est for k in ("windows 10", "windows 11", "macos", "mac os")):
        add("Workstation", 0.45, f"Desktop OS estimate: {host_data.get('os_estimate')}")
    if any(k in hostname for k in ("ws-", "laptop", "desktop", "pc-", "macbook")):
        add("Workstation", 0.35, f"Hostname indicates workstation: {host_data.get('hostname')}")
    if "randomized mac" in vendor:
        add("Workstation", 0.35, "Locally administered / randomized Wi-Fi MAC (mobile or desktop endpoint)")
    if (135 in ports and (445 in ports or 139 in ports)) and not (ports & {53, 88, 389}):
        add("Workstation", 0.55, "Windows RPC/NetBIOS/SMB endpoint ports (135, 139/445) without domain controller ports")

    # Network Appliance signals
    if any(v in vendor for v in ("synology", "qnap", "raspberry pi")):
        add("Network Appliance", 0.45, f"Appliance/NAS OUI: {host_data.get('vendor')}")

    best_cat = max(scores, key=lambda c: scores[c])
    best_score = min(0.98, round(scores[best_cat], 2))

    # Minimum evidence threshold: do not present weak guesses as classified
    if best_score < 0.30:
        return {
            "classification": "Unknown Device",
            "confidence": best_score,
            "evidence": evidence[best_cat] or ["Insufficient discovery evidence to classify reliably."],
        }

    return {
        "classification": best_cat,
        "confidence": best_score,
        "evidence": evidence[best_cat],
    }
