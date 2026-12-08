# Changelog

All notable changes to **NetMapper** are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [3.1.0] - 2026-12-08

### Added
- **IPinfo Enrichment on Unreachable Public Subnets (`ping_matrix.py`)**: Automatically queries `ipinfo.io` when a public IPv4 range returns 0 live hosts, reporting the ASN/organization and geolocation in the reachability banner.
- **Threat Intel & OSINT Module (`threat_intel.py`, `POST /api/intel/lookup`)**: Analyzes any IP, DNS hostname, domain, or website URL with IPinfo geolocation/ASN, DNS/PTR resolution, TCP/TLS & HTTP security headers inspection, Spamhaus ZEN/DBL + SpamCop DNSBL checks, and abuse.ch URLhaus malware reputation scoring (`CLEAN`, `SUSPICIOUS`, `MALICIOUS`).

## [3.0.0] - 2026-12-07

### Added & Improved (Angry IP-Style Multi-Method Discovery)
- **Combined Multi-Method Liveness (`ping_matrix.py`, `nmap_engine.py`)**: Detects live hosts on both private LANs and public ranges using ICMP Echo + TCP Open + TCP RST (`connect_ex` refusal detection) + Nmap `-PE -PS80,443,22,445,3389 -PA80,443`, catching hosts that block ICMP.
- **Angry IP-Style Fetchers**: Resolves Reverse DNS PTR (public & LAN), Windows DNS/LLMNR/mDNS/NetBIOS names, open ports, and HTTP/TLS titles/banners, displaying **Method**, **Open Ports**, and **Web / Banner** columns in Subnet Availability.
- **Unreachable Range Banner**: Clearly reports `"Range ... appears unreachable or out of scope from your current network"` when 0 hosts respond.
- **Frictionless White-Hat UI**: Removed the manual Authorized Network Scopes registration form from Settings and confirmation checkboxes from Discovery & Subnet Availability, replacing Settings with Reset App + Recent Operator Audit Trail.

## [2.3.0] - 2026-12-07

### Fixed & Improved
- **Start IP → End IP Ping Matrix**: Replaced the single CIDR + 600ms timeout inputs with explicit **Start IP** and **End IP** range probing (`ping_ip_range` + `POST /api/discovery/ping-sweep`).
- **Accurate 2-Packet ICMP Verification**: Uses 2-packet ICMP (`-n 2 -w 1500` on Windows, `-c 2 -W 2` on Linux) without blocking on `-a` DNS during liveness checks, ignores `"Destination host unreachable"` / `"Impossible de joindre"` lines, averages RTTs, and resolves hostnames only after confirming the host is alive.

## [2.2.1] - 2026-12-07

### Improved
- **One-Step Confirmed Scope Authorization**: Any valid IPv4 CIDR (private or public, `/16`–`/32`) confirmed by an authenticated operator in **Network Discovery** or **Subnet Availability** is automatically registered in `AuthorizedNetwork` and audit-logged, while unconfirmed requests (`authorization_confirmed=False`) remain rejected (`400`).

## [2.2.0] - 2026-12-07

### Added & Improved
- **Seamless Private-LAN Auto-Authorization**: RFC1918 private subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) are automatically registered and audit-logged when confirmed in Discovery or Subnet Availability, while unregistered public CIDRs remain strictly blocked (`403 Forbidden`).
- **Exact Device Name Resolution (`ping -a`)**: Uses native Windows `ping -a` (DNS + LLMNR + mDNS + NetBIOS) during both Subnet Availability sweeps and Stage-2 asset enrichment to resolve exact LAN device names.
- **Per-Device Security State Badges & Extended Exposure Rules**: Displays `Clean` / `Low` / `Medium` / `High` / `Critical` posture directly in Live Devices & Live Discovered Hosts, including UPnP/SSDP (`2869/1900`), MSRPC (`135`), and DNS (`53`) checks.
- **Reset App & Delete All Scan History (`POST /api/system/reset`)**: Added a Settings Danger Zone control to wipe all scan history, devices, topology, findings, and reports cleanly while preserving user accounts and audit logs.

## [2.1.0] - 2026-12-07

### Added & Fixed (White-Hat Edition)
- **Subnet Availability & Ping Matrix (`ping_matrix.py`, `POST /api/discovery/ping-sweep`)**: Concurrent ICMP sweep across an authorized CIDR returning every alive/pingable host (with `ms` RTT, TTL, OS family hint, MAC, and vendor) and every dead/unreachable asset in an interactive heatmap grid & filterable table.
- **Clean Production Top Bar**: Removed the Demo Mode toggle/button from the UI header for a distraction-free enterprise & white-hat pentester workflow.
- **CP850 Subprocess Encoding Fix**: Fixed Windows `UnicodeDecodeError: 'charmap' codec can't decode byte 0x90` in `netstat -e`, `arp -a`, `nbtstat -A`, and Nmap subprocess readers by explicitly using `encoding="cp850"` with `errors="replace"` on Windows.

## [2.0.1] - 2026-12-07

### Fixed & Improved
- **3D Topology UMD Bundle & Resize Fix**: Switched Three.js CDN to `r128` UMD (`cdnjs`) so `THREE` loads reliably in browsers, added `requestAnimationFrame` canvas resize on view switch, and added automatic 2D Cytoscape fallback if WebGL/CDN is unavailable.
- **Full Scan Speed & Port Preservation**: Added `--min-rate 250 --max-rtt-timeout 350ms` and scaled per-host timeouts (`90s` for `full`, `55s` for `detailed`) so `full` scans complete reliably without wiping previously discovered ports on timed-out hosts.
- **Windows Workstation & Local Host Enrichment**: Automatically resolves the local scanner host's computer name & OS, and classifies Windows RPC/NetBIOS/SMB (`135` + `139/445`) endpoints as `Workstation`.

## [2.0.0] - 2026-12-07

### Added (Next-Generation Release)
- **Deep Asset Enricher (`asset_enricher.py`)**: Resolves real NetBIOS computer names, HTTP `<title>` & `Server` headers, TLS certificate `CN`/issuer, and TCP connect RTT latency, promoting human-readable names automatically.
- **Full Port & Deep Inspection Profile (`full`)**: Scans top 1,000 TCP ports with aggressive service/banner probing (`--version-intensity 4`).
- **Version-Aware Defensive Advisory Engine**: Correlates confirmed `product` + `version` banners (OpenSSH, nginx, Apache, PostgreSQL, Redis, vsftpd) against known security advisories without guessing CVEs from bare ports.
- **Live Network Traffic Telemetry & 3D Animated Traffic Topology**: Added `/api/telemetry/traffic`, a real-time Chart.js RX/TX throughput graph, and multi-stream bidirectional glowing traffic particles + radar floor sweep + risk auras in Three.js 3D topology.

## [1.1.1] - 2026-12-07

### Fixed & Improved
- **Deadlock-Free Nmap Execution**: Writes Nmap XML output to a temporary file and drains `stderr` asynchronously to eliminate Windows `stdout` pipe deadlocks (`Nmap scan exceeded timeout of 300s`).
- **Parallel Stage-2 Live-Host Scanning**: Runs per-host port/service discovery concurrently across live hosts with `-Pn` and `--top-ports 200`, streaming real-time progress and remaining resilient if an individual host times out.
- **Full Local OUI Database & Endpoint Classification**: Automatically loads Nmap's `nmap-mac-prefixes` database, detects IEEE 802.3 LAA randomized Wi-Fi MACs, and classifies ISP/enterprise gateways (e.g., Livebox, Freebox, FritzBox) accurately.

## [1.1.0] - 2026-12-07

### Added & Improved
- **Rebranded to AegisMap**: Attractive GitHub-ready identity across UI, API, reports, and documentation.
- **Two-Stage Ultra-Fast Real Discovery**:
  - Stage 1 runs fast Nmap `-sn -T4` host sweep + Scapy ARP + OS ARP cache (`arp -a`) in seconds and immediately persists discovered devices.
  - Stage 2 runs targeted port/service/OS scanning strictly against verified live hosts with `--max-retries 1`, `--host-timeout 25s`, and privilege-aware `-O`.
- **Live Discovered Hosts Panel**: Shows real discovered IPs, MACs, vendors, hostnames, and open ports directly in Network Discovery as soon as Stage 1 completes, with a 1-click jump to 3D Live Topology.
- **Stale Scan Recovery**: Automatically marks interrupted scans on server restart so capacity/overlap locks never get stuck.

## [1.0.2] - 2026-12-07

### Improved
- **Inline Authorized Scope Selector & Quick-Authorize UX**: Added clickable registered CIDR scope chips in the Network Discovery view and an inline **Register & Confirm Scope and Retry Real Scan** action when an unregistered target CIDR is entered, while keeping the backend Scope Gate strictly enforced.

## [1.0.1] - 2026-12-07

### Fixed & Improved
- **Smart Port Auto-Selection (`scripts/start.ps1`, `scripts/start.sh`)**: Automatically detects occupied or Windows-restricted ports (`WinError 10013` / `10048` on port `8000`) and selects the next available port (defaulting to `8085`, with fallback to `8888`, `9000`, `8090`, `8001-8020`).
- **CORS Origins**: Expanded default allowed origins to include `8085`, `8888`, `9000`, and `8000`.

## [1.0.0] - 2026-12-07

### Added
- **Project Foundation**: Modular FastAPI + SQLAlchemy 15-table normalized schema (SQLite default, PostgreSQL optional), JWT authentication, RBAC (`admin`, `analyst`, `viewer`), and immutable audit logging.
- **Network Discovery Engine**: Safe subprocess Nmap XML parser, Scapy L2 ARP discovery with graceful privilege fallback, local MAC OUI database, 5 discovery profiles (`basic`, `standard`, `service`, `detailed`, `custom`), concurrency/overlap protection, and scan cancellation.
- **Asset Intelligence**: Evidence-based device classification across 10 categories with confidence scores, Unknown Device Registry with 6 investigation statuses, and manual governance editing.
- **2D & 3D Live Animated Topology**: NetworkX graph computation distinguishing `observed`, `inferred`, and `unknown` relationships; Cytoscape.js 2D interactive views (5 modes + PNG/SVG export); Three.js 3D live animated topology with pulsing status halos and telemetry flow particles.
- **Change Intelligence & Security Exposure**: Immutable scan snapshots, historical scan before/after diffing, and non-alarmist evidence-based exposure rule engine.
- **Reporting Engine & Demo Mode**: PDF (ReportLab), Excel (OpenPyXL), CSV, and JSON exports across 8 templates, plus a clearly labeled Demo Mode seeder.
