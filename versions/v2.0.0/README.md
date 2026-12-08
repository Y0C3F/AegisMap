<div align="center">
  <img src="frontend/assets/images/logo.svg" alt="NetMapper Logo" width="84" />
  <h1>AegisMap</h1>
  <p><strong>Enterprise Network Discovery &amp; 3D Topology Intelligence Platform</strong></p>
  <p><em>Latest Stable Release: v2.0.0</em></p>
</div>

---

## 1. Overview

**AegisMap** is a modular, security-first network discovery, asset intelligence, and 2D/3D live topology platform built for authorized network engineers, infrastructure architects, and cybersecurity teams.

## 2. Objectives

- Discover authorized IPv4 network assets reliably using Nmap and Scapy.
- Provide evidence-based device classification with explicit confidence scores.
- Visualize live 2D (Cytoscape.js) and 3D animated (Three.js) topologies without inventing unverified physical links.
- Track unknown devices, historical scan diffs, and security exposure findings.
- Generate technical and executive reports in PDF, Excel, CSV, JSON, and SVG.

## 3. Main Features

- **Authorized Network Scope Gate**: Rejects any target outside explicitly registered and confirmed IPv4 CIDR scopes.
- **5 Discovery Profiles**: Basic, Standard, Service, Detailed, and Custom with concurrency limits, timeouts, and cancellation.
- **Evidence-Based Device Intelligence**: 10 device categories, local MAC OUI lookup, manual classification, tags, owners, and comments.
- **2D & 3D Live Animated Topology**:
  - **3D WebGL View**: Category-specific 3D node meshes, pulsing status halos, animated telemetry packets, drag-orbit, zoom, and fly-to device inspector.
  - **2D Cytoscape View**: 5 visualization modes (*Physical/Observed*, *Logical*, *Subnet*, *Classification*, *Security Exposure*) + PNG/SVG export.
- **Unknown Device Registry**: Tracks newly discovered assets across 6 investigation statuses without falsely marking every unknown host as malicious.
- **Change Intelligence**: Compares immutable scan snapshots (`ScanResult`) for new/removed hosts, MAC/hostname/OS changes, and port/service drift.
- **Security Exposure Analysis**: Configurable, non-alarmist rule engine for unencrypted, administrative, and database exposure.
- **Reporting Engine**: 8 templates exportable to PDF (ReportLab), Excel (OpenPyXL), CSV, and JSON.
- **Demo Mode**: Clearly labeled sample enterprise dataset isolated from production data.

## 4. Architecture

```mermaid
graph TB
    UI["Dark Cyber Command Center (Tailwind + Cytoscape.js + Three.js 3D + Chart.js)"] --> API["FastAPI REST + WebSocket API"]
    API --> AUTH["JWT Auth + RBAC + Audit Logs"]
    API --> SCOPE["Authorized Scope Gate (CIDR Validator)"]
    SCOPE --> SCAN["ScanManager (Concurrency + Cancel)"]
    SCAN --> DISC["Nmap XML + Scapy ARP + OUI + Fingerprinting"]
    DISC --> TOPO["NetworkX Topology + Evidence Relationships"]
    DISC --> INTEL["Unknown Devices + Change Diff + Risk Rules"]
    TOPO --> DB["SQLAlchemy ORM (SQLite / PostgreSQL)"]
    INTEL --> DB
    API --> REP["Reporting Engine (PDF / Excel / CSV / JSON)"]
```

## 5. Technology Stack

- **Backend**: Python 3.12+, FastAPI, Uvicorn, Pydantic, SQLAlchemy
- **Discovery**: Nmap (safe subprocess XML), Scapy (L2 ARP), `ipaddress`, `socket`
- **Analysis**: NetworkX, Pandas, NumPy
- **Frontend**: HTML5, CSS3, ES6+, Tailwind CSS, Cytoscape.js, Three.js, Chart.js, Lucide Icons
- **Database**: SQLite (default) / PostgreSQL (optional)
- **Reporting**: ReportLab (PDF), OpenPyXL (Excel), CSV, JSON, SVG/PNG

## 6. Installation

### Prerequisites
- Python 3.12+
- Nmap installed and available on `PATH`
- Npcap (Windows) or `libpcap` + `CAP_NET_RAW` (Linux) for L2 ARP discovery

### Local Setup
```bash
git clone <your-repo-url>
cd NetMapper
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

### Docker Setup
```bash
docker compose up --build
```

## 7. Quick Usage Guide

1. Open `http://127.0.0.1:8000` in your browser.
2. Sign in with the bootstrap admin account configured in `.env` (`admin` / `NetMapperAdmin!2026` by default — change immediately).
3. Click **Load Demo Lab** in the top bar to explore the 3-subnet 3D/2D topology, change diffs, and reports immediately, **or** go to **Settings** to register and confirm an authorized IPv4 CIDR scope.
4. Launch a scan from **Network Discovery** and monitor live progress.

## 8. Security & Authorization

- All discovery requests must pass `is_target_in_authorized_scope`.
- No stealth scanning, IDS/firewall evasion, or exploitation features are included.
- Subprocess commands use strict argument arrays (`shell=False`).
- Every scope change, login, scan, and export is recorded in `audit_logs`.

## 9. Documentation Index

- [Architecture](docs/ARCHITECTURE.md)
- [Installation](docs/INSTALLATION.md)
- [User Guide](docs/USER_GUIDE.md)
- [API Reference](docs/API_REFERENCE.md)
- [Discovery Engine](docs/DISCOVERY_ENGINE.md)
- [Topology Engine](docs/TOPOLOGY_ENGINE.md)
- [Security Model](docs/SECURITY_MODEL.md)
- [Testing](docs/TESTING.md)

## 10. License & Disclaimer

Released under the [MIT License](LICENSE).  
**Disclaimer**: NetMapper must only be used on networks and systems for which you hold explicit written authorization.
