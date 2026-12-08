# Testing

Run the automated test suite using the Python 3.12 virtual environment:

```bash
pytest tests -v
```

Test coverage includes:
- `tests/test_phase1_foundation.py`: Health, 15-table schema, auth/JWT, Scope Gate, audit logs, overview, frontend serving.
- `tests/test_phase2_discovery.py`: CIDR validation, safe Nmap arg building, Nmap XML parsing, Scapy ARP mock parsing/merging, OUI lookup, fingerprinting, scope rejection.
- `tests/test_phase3_to_6_platform.py`: Demo seeder, 2D/3D topology & SVG export, unknown device investigation, change diffing, security rules, PDF/Excel/CSV/JSON report generation.
