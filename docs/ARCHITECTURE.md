# Architecture

NetMapper separates presentation, API orchestration, discovery, topology, intelligence, reporting, and persistence into dedicated layers:

1. **API Layer (`backend/app/api/`)**: FastAPI routers with Pydantic validation, JWT authentication, and RBAC dependencies.
2. **Core Layer (`backend/app/core/`)**: `bcrypt` password hashing, `PyJWT` tokens, UTC logging, CIDR validation, and audit logging.
3. **Discovery Layer (`backend/app/discovery/`)**: Nmap XML runner, Scapy ARP sweep, local MAC OUI lookup, service enrichment, evidence-based fingerprinting, and `ScanManager`.
4. **Topology Layer (`backend/app/topology/`)**: Evidence-tagged relationship builder (`observed`, `inferred`, `unknown`), NetworkX layout/centrality engine, and SVG exporter.
5. **Intelligence Layer (`backend/app/intelligence/`)**: Unknown device registry, immutable scan diff engine, and non-alarmist security exposure rules.
6. **Reporting Layer (`backend/app/reporting/`)**: ReportLab PDF, OpenPyXL Excel, CSV, and JSON generators.
7. **Database Layer (`backend/app/database/`)**: 15 normalized SQLAlchemy ORM entities with SQLite WAL default and PostgreSQL compatibility.
