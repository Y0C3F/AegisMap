# Changelog

All notable changes to **NetMapper** are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-07

### Added
- **Project Foundation**: Modular FastAPI + SQLAlchemy 15-table normalized schema (SQLite default, PostgreSQL optional), JWT authentication, RBAC (`admin`, `analyst`, `viewer`), and immutable audit logging.
- **Network Discovery Engine**: Safe subprocess Nmap XML parser, Scapy L2 ARP discovery with graceful privilege fallback, local MAC OUI database, 5 discovery profiles (`basic`, `standard`, `service`, `detailed`, `custom`), concurrency/overlap protection, and scan cancellation.
- **Asset Intelligence**: Evidence-based device classification across 10 categories with confidence scores, Unknown Device Registry with 6 investigation statuses, and manual governance editing.
- **2D & 3D Live Animated Topology**: NetworkX graph computation distinguishing `observed`, `inferred`, and `unknown` relationships; Cytoscape.js 2D interactive views (5 modes + PNG/SVG export); Three.js 3D live animated topology with pulsing status halos and telemetry flow particles.
- **Change Intelligence & Security Exposure**: Immutable scan snapshots, historical scan before/after diffing, and non-alarmist evidence-based exposure rule engine.
- **Reporting Engine & Demo Mode**: PDF (ReportLab), Excel (OpenPyXL), CSV, and JSON exports across 8 templates, plus a clearly labeled Demo Mode seeder.
