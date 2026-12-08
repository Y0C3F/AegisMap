"""Phases 3-6 Intelligence, Topology, Change Diff, Security, and Reporting tests."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.app.config import settings
from backend.app.database.database import get_db
from backend.app.database.migrations import init_db
from backend.app.main import app


@pytest.fixture()
def authed_client(tmp_path: Path):
    db_file = tmp_path / "test_platform.db"
    test_engine = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine, future=True)
    init_db(engine_override=test_engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as client:
        tok = client.post(
            "/api/auth/login",
            json={
                "username": settings.DEFAULT_ADMIN_USERNAME,
                "password": settings.DEFAULT_ADMIN_PASSWORD,
            },
        ).json()["access_token"]
        yield client, {"Authorization": f"Bearer {tok}"}
    app.dependency_overrides.clear()
    test_engine.dispose()


def test_full_platform_workflow_with_demo_dataset(authed_client):
    client, headers = authed_client

    # 1. Seed clearly labeled demo dataset
    seed_resp = client.post("/api/demo/seed", headers=headers)
    assert seed_resp.status_code == 200
    seed_data = seed_resp.json()
    assert seed_data["devices"] >= 10
    assert seed_data["topology_nodes"] >= 10
    assert seed_data["topology_edges"] >= 8
    assert seed_data["findings"] >= 1
    assert seed_data["changes"] >= 1

    # 2. Production mode remains zeroed while Demo mode reflects seeded data
    prod_ov = client.get("/api/overview?demo=false", headers=headers).json()
    demo_ov = client.get("/api/overview?demo=true", headers=headers).json()
    assert prod_ov["total_devices"] == 0
    assert demo_ov["total_devices"] == seed_data["devices"]

    # 3. Topology returns observed + inferred edges and SVG export works
    topo = client.get("/api/topology?demo=true&mode=logical", headers=headers).json()
    categories = {e["relation_category"] for e in topo["edges"]}
    assert "observed" in categories
    svg_resp = client.get("/api/topology/export/svg?demo=true", headers=headers)
    assert svg_resp.status_code == 200
    assert "<svg" in svg_resp.text

    # 4. Unknown device investigation & manual classification
    unk_list = client.get("/api/devices?demo=true&unknown_only=true", headers=headers).json()
    assert unk_list["total"] >= 1
    target_id = unk_list["items"][0]["id"]
    patch_resp = client.patch(
        f"/api/devices/{target_id}",
        headers=headers,
        json={
            "classification": "Network Appliance",
            "investigation_status": "Authorized",
            "owner": "Lab Ops",
            "comments": "Verified test sensor",
        },
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["is_unknown"] is False
    assert patch_resp.json()["classification"] == "Network Appliance"

    # Single-device CSV/JSON export
    csv_exp = client.get(f"/api/devices/{target_id}/export?format=csv", headers=headers)
    assert csv_exp.status_code == 200
    assert "ip_address" in csv_exp.text

    # 5. Change Intelligence
    changes_resp = client.get("/api/scans/changes?demo=true", headers=headers)
    assert changes_resp.status_code == 200
    assert len(changes_resp.json()) >= 1

    # 6. Security Exposure
    sec_resp = client.get("/api/security/findings?demo=true", headers=headers)
    assert sec_resp.status_code == 200
    assert len(sec_resp.json()) >= 1

    # 7. Report Generation (PDF, Excel, CSV, JSON) + Download
    for fmt in ("pdf", "xlsx", "csv", "json"):
        rep = client.post(
            "/api/reports/generate",
            headers=headers,
            json={
                "report_type": "executive_summary",
                "format": fmt,
                "scope": "10.10.0.0/16",
                "demo": True,
            },
        )
        assert rep.status_code == 200
        rep_id = rep.json()["id"]
        dl = client.get(f"/api/reports/{rep_id}/download", headers=headers)
        assert dl.status_code == 200
        assert len(dl.content) > 100
