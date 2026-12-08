# API Reference

Interactive OpenAPI / Swagger documentation is available at `/docs` when the server is running.

Key endpoints:
- `GET /api/health` — System, DB, and Nmap health
- `POST /api/auth/login` — Obtain JWT Bearer token
- `GET /api/overview` — Real-time KPI summary
- `GET /api/telemetry/traffic` — Real-time interface RX/TX throughput & active link telemetry
- `GET /api/discovery/profiles` — List 6 discovery profiles
- `POST /api/discovery/start`, `POST /api/discovery/{id}/cancel`, `GET /api/discovery/{id}/status`
- `POST /api/discovery/ping-sweep` — Angry IP-style Start-to-End IP / CIDR availability matrix
- `POST /api/intel/lookup` — OSINT, IPinfo, TLS headers, DNSBL & URLhaus malware analysis
- `GET / PATCH /api/devices`, `GET /api/devices/{id}/export`
- `GET /api/topology`, `POST /api/topology/rebuild`, `GET /api/topology/export/svg`
- `GET /api/scans`, `POST /api/scans/compare`, `GET /api/scans/changes`
- `GET /api/security/findings`, `POST /api/security/analyze`
- `POST /api/reports/generate`, `GET /api/reports/{id}/download`
- `POST /api/system/reset` — Admin-only reset of scan/device/topology/report data
