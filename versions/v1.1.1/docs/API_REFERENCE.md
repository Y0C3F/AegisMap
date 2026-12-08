# API Reference

Interactive OpenAPI / Swagger documentation is available at `/docs` when the server is running.

Key endpoints:
- `GET /api/health` — System, DB, and Nmap health
- `POST /api/auth/login` — Obtain JWT Bearer token
- `GET /api/overview?demo=false` — Real-time KPI summary
- `GET / POST / DELETE /api/authorized-networks` — Scope Gate management
- `GET /api/discovery/profiles` — List 5 discovery profiles
- `POST /api/discovery/start`, `POST /api/discovery/{id}/cancel`, `GET /api/discovery/{id}/status`
- `GET / PATCH /api/devices`, `GET /api/devices/{id}/export`
- `GET /api/topology`, `POST /api/topology/rebuild`, `GET /api/topology/export/svg`
- `GET /api/scans`, `POST /api/scans/compare`, `GET /api/scans/changes`
- `GET /api/security/findings`, `POST /api/security/analyze`
- `POST /api/reports/generate`, `GET /api/reports/{id}/download`
