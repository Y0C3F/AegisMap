<div align="center">
  <img src="frontend/assets/images/logo.svg" alt="AegisMap Logo" width="88" />
  <h1>AegisMap</h1>
  <p><strong>Enterprise Network Discovery, 3D Live Traffic Topology &amp; Threat Intelligence Platform</strong></p>
  <p>
    <img src="https://img.shields.io/badge/Version-v3.1.0-0ea5e9?style=flat-square" alt="Version v3.1.0" />
    <img src="https://img.shields.io/badge/Python-3.12%2B-3776ab?style=flat-square" alt="Python 3.12+" />
    <img src="https://img.shields.io/badge/FastAPI-0.115%2B-009688?style=flat-square" alt="FastAPI" />
    <img src="https://img.shields.io/badge/Nmap%20%2B%20Scapy-Discovery-38bdf8?style=flat-square" alt="Nmap + Scapy" />
    <img src="https://img.shields.io/badge/Three.js%20%2B%20Cytoscape-3D%20%2F%202D%20Topology-6366f1?style=flat-square" alt="3D / 2D Topology" />
    <img src="https://img.shields.io/badge/License-MIT-10b981?style=flat-square" alt="MIT License" />
  </p>
</div>

---

## Overview

**AegisMap** is a modular, white-hat network discovery, asset intelligence, 2D/3D live traffic topology, and OSINT/malware reputation platform built for network engineers, security architects, and penetration testers.

It combines **Nmap**, **Scapy**, **Angry IP–style multi-method probing**, **NetworkX**, **Cytoscape.js**, **Three.js WebGL**, and **threat intelligence feeds** inside a Dark Cyber Command Center interface.

---

## Project Context & Why It Exists

Asset visibility and shadow-IT detection require more than a one-off port scan. **AegisMap** was engineered for white-hat network architects and defenders who need **evidence-based device classification** (strictly separating *Observed* vs. *Inferred* links), **change-diff drift tracking** across immutable scan snapshots, **unknown-device governance**, and integrated **IPinfo / URLhaus / DNSBL OSINT reputation** in one unified platform.

---

## Screenshots

### 1. Command Center Overview — Asset Inventory & Live Telemetry
![AegisMap Overview Command Center](docs/screenshots/aegismap-overview.png)

### 2. 3D Live Animated Network Topology (`Three.js WebGL`)
![AegisMap 3D Live Topology](docs/screenshots/aegismap-topology3d.png)

---

## What's Inside

### 1. Two-Stage Fast Real Discovery (`backend/app/discovery/`)
- **Stage 1 (Host Discovery)**: Runs combined ICMP + TCP SYN/ACK Nmap sweep (`-PE -PS80,443,22,445,3389 -PA80,443`), Scapy L2 ARP sweep (where privileges/Npcap allow), and local OS ARP cache (`arp -a`) to identify live hosts in seconds.
- **Stage 2 (Parallel Per-Host Inspection)**: Scans verified live hosts concurrently with deadlock-free XML parsing, Nmap's 35,000+ `nmap-mac-prefixes` OUI database, IEEE 802.3 LAA randomized MAC detection, and deep asset enrichment (`ping -a` DNS/LLMNR/mDNS/NetBIOS, HTTP `<title>`/`Server`, TLS certificate `CN`/issuer, and TCP RTT).
- **6 Discovery Profiles**: `Basic`, `Standard`, `Service`, `Detailed`, `Full Port & Deep Inspection` (top 1,000 TCP ports, `-sV --version-intensity 4`), and `Custom`.

### 2. Angry IP–Style Subnet Availability Matrix (`ping_matrix.py`)
- Probe any **Start IP → End IP** range (up to 1,024 hosts per sweep) across private or public networks.
- Combines **2-packet ICMP** + **TCP-OPEN** + **TCP-RST** detection to catch hosts that filter ICMP.
- Resolves Reverse DNS PTR, LAN hostnames, open ports, and HTTP/TLS banners, displaying an **IP Availability Heatmap** (`ALIVE` with `ms` RTT & TTL vs. `DEAD`), plus **IPinfo** ASN/geolocation enrichment if a public block is unreachable from your network.

### 3. Threat Intel & OSINT + Malware Scanner (`threat_intel.py`)
- Analyze any **IP address**, **DNS hostname**, **domain**, or **website URL** (`POST /api/intel/lookup`).
- Integrates **IPinfo** (ASN/org, city/region/country), **DNS & Reverse PTR**, **TCP port reachability**, **HTTP/TLS security headers** (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`), **Spamhaus ZEN & DBL**, **SpamCop**, and **abuse.ch URLhaus** malware reputation scoring (`CLEAN`, `SUSPICIOUS`, `MALICIOUS`).

### 4. Interactive 3D Live Traffic & 2D Topology (`topology3d.js`, `topology2d.js`, `graph_engine.py`)
- **3D Live Animated Topology (Three.js WebGL)**: Category-specific 3D node meshes, animated radar floor sweep, multi-stream bidirectional glowing traffic packets modulated by real-time RX/TX throughput, pulsing risk aura spheres, drag-orbit, zoom, and click-to-fly-to device inspector.
- **2D Topology (Cytoscape.js)**: 5 visualization modes (*Logical*, *Physical/Observed*, *Subnet*, *Device Classification*, *Security Exposure*), neighbor highlighting, and **PNG / SVG** exports.
- **Evidence-Based Links**: Strictly separates **Observed** (traceroute/ARP), **Inferred** (subnet-to-gateway), and **Unknown** relationships.

### 5. Asset Intelligence, Change Diff & Security Exposure (`backend/app/intelligence/`)
- **Evidence-Based Fingerprinting**: Classifies devices across 10 categories (`Router`, `Switch`, `Firewall`, `Server`, `Workstation`, `Printer`, `Access Point`, `Virtual Machine`, `Network Appliance`, `Unknown Device`) with explicit confidence scores and evidence.
- **Unknown Device Registry**: Tracks unverified assets across 6 investigation statuses (`New`, `Under Investigation`, `Identified`, `Authorized`, `Unauthorized`, `False Positive`).
- **Change Intelligence**: Compares immutable `ScanResult` snapshots to detect new/removed hosts, MAC/hostname/OS changes, and port/service drift.
- **Per-Device Security State**: Evaluates exposed services (`Telnet`, `FTP`, `HTTP-only`, `RDP/VNC`, `Databases`, `SMB`, `UPnP`, `MSRPC`, `DNS`) and confirmed product/version banners against defensive advisories without fabricating CVEs.

### 6. Reporting, RBAC & Audit Trail (`backend/app/reporting/`)
- Export **PDF** (ReportLab), **Excel** (OpenPyXL multi-sheet), **CSV**, **JSON**, **PNG**, and **SVG** across 8 templates.
- `bcrypt` password hashing, `PyJWT` authentication, RBAC (`admin`, `analyst`, `viewer`), **Reset App & Delete All Scan History**, and immutable `audit_logs`.

---

## Architecture

```mermaid
graph TB
    UI["Dark Cyber Command Center (Tailwind + Three.js 3D + Cytoscape.js + Chart.js)"] --> API["FastAPI REST + WebSocket API"]
    API --> AUTH["JWT Auth + RBAC + Audit Logs"]
    API --> DISC["Two-Stage Discovery (Nmap XML + Scapy ARP + OUI + Asset Enricher)"]
    API --> PING["Angry IP-Style Matrix (ICMP + TCP-Open/RST + PTR/NetBIOS/HTTP)"]
    API --> OSINT["Threat Intel & OSINT (IPinfo + URLhaus + DNSBL + TLS Headers)"]
    DISC --> TOPO["NetworkX Topology Engine (Observed / Inferred / Unknown)"]
    DISC --> INTEL["Unknown Devices + Change Diff + Security Exposure"]
    TOPO --> DB["SQLAlchemy ORM (15 Tables: SQLite / PostgreSQL)"]
    INTEL --> DB
    API --> REP["Reporting Engine (PDF / Excel / CSV / JSON / SVG)"]
```

---

## Installation

### Prerequisites
- **Python 3.12+**
- **Nmap** installed and available on `PATH`
- **Npcap** (Windows) or `libpcap-dev` (Linux) for Scapy L2 ARP sweeps

### Windows (PowerShell)
```powershell
git clone https://github.com/<your-username>/AegisMap.git
cd AegisMap
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
copy .env.example .env
.\scripts\start.ps1
```
`start.ps1` automatically selects a free local TCP port (defaulting to `8085`, with fallback to `8888`, `9000`, `8090`, `8001–8020`) and prints the exact URL.

### Linux / macOS
```bash
git clone https://github.com/<your-username>/AegisMap.git
cd AegisMap
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
./scripts/start.sh
```

### Docker
```bash
docker compose up --build
```

---

## How to Use

1. **Sign In**: Open the URL printed by `start.ps1` (e.g. `http://127.0.0.1:8085`) and sign in with the bootstrap admin credentials from `.env` (`admin` / `NetMapperAdmin!2026` — change immediately in production).
2. **Run Subnet Availability**: Go to **Subnet Availability**, enter a **Start IP** and **End IP** (e.g. `192.168.11.1` → `192.168.11.254`), and click **Run Live Multi-Method Sweep** to see every `ALIVE` / `DEAD` host, detection method (`ICMP`, `TCP-OPEN`, `TCP-RST`), latency (`ms`), device name, open ports, and web banner.
3. **Run Network Discovery**: Go to **Network Discovery**, enter any target IPv4 CIDR, choose a profile (`Standard`, `Service`, `Detailed`, or `Full Port & Deep Inspection`), and click **Start Scan**.
4. **Explore 3D & 2D Topology**: Open **Network Topology** to inspect live animated traffic flows in 3D WebGL or switch to 2D Cytoscape to filter by subnet, classification, or security exposure and export PNG/SVG.
5. **Analyze Domains / IPs / URLs**: Open **Threat Intel & OSINT**, enter an IP, domain, or website URL, and click **Analyze & Check Malware** for IPinfo, DNS/TLS, and URLhaus/DNSBL reputation results.
6. **Generate Reports & Reset**: Export PDF/Excel/CSV/JSON reports from **Reports**, or wipe all scan history cleanly from **Settings → Reset App & Delete All Scan History**.

---

## Automated Testing

```powershell
.\.venv\Scripts\python.exe -m pytest tests -v
```
All 25 automated tests verify CIDR validation, Nmap XML parsing, Scapy ARP merging, OUI lookup, fingerprinting, Angry IP-style TCP probing, OSINT/malware scoring, topology generation, change diffs, reporting, and API security.

---

## Version History Archive

Every release is preserved as an immutable snapshot inside `versions/`:
- `versions/v1.0.0/` through `versions/v3.1.0/` (latest).

---

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Installation Guide](docs/INSTALLATION.md)
- [User Guide](docs/USER_GUIDE.md)
- [API Reference](docs/API_REFERENCE.md)
- [Discovery Engine](docs/DISCOVERY_ENGINE.md)
- [Topology Engine](docs/TOPOLOGY_ENGINE.md)
- [Security Model](docs/SECURITY_MODEL.md)
- [Testing](docs/TESTING.md)
- [Changelog](CHANGELOG.md)

---

## License & Disclaimer

Released under the [MIT License](LICENSE).  
**Disclaimer**: AegisMap is intended strictly for authorized network administration, defensive security auditing, and white-hat penetration testing. Only scan networks and assets you own or have explicit permission to assess.
