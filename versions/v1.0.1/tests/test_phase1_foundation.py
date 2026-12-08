"""Phase 1 Foundation automated verification tests."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker

# Ensure NetMapper/ is on sys.path
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.app.config import settings
from backend.app.database.database import Base, get_db
from backend.app.database.migrations import init_db
from backend.app.main import app


@pytest.fixture()
def client(tmp_path: Path):
    """Create a TestClient backed by an isolated temporary SQLite database."""
    db_file = tmp_path / "test_phase1.db"
    test_engine = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    TestingSessionLocal = sessionmaker(
        autocommit=False, autoflush=False, bind=test_engine, future=True
    )
    init_db(engine_override=test_engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client, test_engine
    app.dependency_overrides.clear()
    test_engine.dispose()


def _auth_header(client: TestClient) -> dict[str, str]:
    resp = client.post(
        "/api/auth/login",
        json={
            "username": settings.DEFAULT_ADMIN_USERNAME,
            "password": settings.DEFAULT_ADMIN_PASSWORD,
        },
    )
    assert resp.status_code == 200
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_health_endpoint(client):
    test_client, _ = client
    resp = test_client.get("/api/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "healthy"
    assert data["version"] == "1.0.1"
    assert data["db_ok"] is True
    assert "nmap_available" in data


def test_all_15_database_tables_created(client):
    _, test_engine = client
    inspector = inspect(test_engine)
    tables = set(inspector.get_table_names())
    expected = {
        "roles",
        "users",
        "authorized_networks",
        "scans",
        "scan_results",
        "devices",
        "interfaces",
        "ports",
        "services",
        "topology_nodes",
        "topology_relationships",
        "device_changes",
        "security_findings",
        "reports",
        "audit_logs",
    }
    assert expected.issubset(tables)


def test_authentication_and_me(client):
    test_client, _ = client
    bad_resp = test_client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "wrong-password"},
    )
    assert bad_resp.status_code == 401

    headers = _auth_header(test_client)
    me_resp = test_client.get("/api/auth/me", headers=headers)
    assert me_resp.status_code == 200
    assert me_resp.json()["username"] == settings.DEFAULT_ADMIN_USERNAME
    assert me_resp.json()["role"] == "admin"


def test_authorized_network_scope_gate_and_audit_log(client):
    test_client, _ = client
    headers = _auth_header(test_client)

    # Invalid CIDR
    r1 = test_client.post(
        "/api/authorized-networks",
        headers=headers,
        json={
            "name": "Bad",
            "cidr": "not-a-cidr",
            "authorization_confirmed": True,
        },
    )
    assert r1.status_code == 400

    # Unconfirmed authorization
    r2 = test_client.post(
        "/api/authorized-networks",
        headers=headers,
        json={
            "name": "Unconfirmed",
            "cidr": "192.168.10.0/24",
            "authorization_confirmed": False,
        },
    )
    assert r2.status_code == 400

    # Valid confirmed CIDR
    r3 = test_client.post(
        "/api/authorized-networks",
        headers=headers,
        json={
            "name": "Lab Subnet",
            "cidr": "192.168.10.0/24",
            "owner": "NetSec",
            "authorization_confirmed": True,
        },
    )
    assert r3.status_code == 201
    assert r3.json()["cidr"] == "192.168.10.0/24"

    # Audit log recorded
    logs_resp = test_client.get("/api/audit-logs", headers=headers)
    assert logs_resp.status_code == 200
    actions = [entry["action"] for entry in logs_resp.json()]
    assert "scope.authorized_network_added" in actions


def test_overview_zeroed_on_fresh_db(client):
    test_client, _ = client
    headers = _auth_header(test_client)
    resp = test_client.get("/api/overview", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_devices"] == 0
    assert data["active_devices"] == 0
    assert data["unknown_devices"] == 0
    assert data["open_ports"] == 0


def test_frontend_served(client):
    test_client, _ = client
    resp = test_client.get("/")
    assert resp.status_code == 200
    assert "NetMapper" in resp.text
