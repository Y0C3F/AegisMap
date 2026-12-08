"""AegisMap v2.0.0 Next-Generation Asset Enrichment, Advisory & Telemetry tests."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.app.config import settings
from backend.app.database.database import get_db
from backend.app.database.migrations import init_db
from backend.app.discovery.asset_enricher import enrich_host, parse_nbtstat_output
from backend.app.discovery.nmap_engine import build_nmap_args
from backend.app.intelligence.risk_analysis import correlate_version_advisories
from backend.app.main import app


def test_nbtstat_parsing_and_host_name_promotion():
    sample = """
       NetBIOS Remote Machine Name Table

       Name               Type         Status
    ---------------------------------------------
    CORP-WS-04     <00>  UNIQUE      Registered
    WORKGROUP      <00>  GROUP       Registered
    """
    assert parse_nbtstat_output(sample) == "CORP-WS-04"

    host = {
        "ip_address": "192.168.11.105",
        "hostname": "192.168.11.105",
        "netbios_name": "CORP-WS-04",
        "ports": [],
    }
    enriched = enrich_host(host)
    assert enriched["hostname"] == "CORP-WS-04"
    assert enriched["enrichment"]["netbios_name"] == "CORP-WS-04"


def test_full_profile_nmap_args():
    args = build_nmap_args("192.168.11.0/24", "full", nmap_path="nmap")
    assert "--top-ports" in args
    assert "1000" in args
    assert "--version-intensity" in args
    assert "4" in args


def test_version_aware_advisory_correlation():
    # Confirmed vulnerable OpenSSH version triggers advisory
    vuln_dev = SimpleNamespace(
        ip_address="10.10.10.15",
        services=[
            SimpleNamespace(
                product="OpenSSH",
                version="9.6p1",
                port=SimpleNamespace(port_number=22),
            )
        ],
    )
    advs = correlate_version_advisories(vuln_dev)
    assert len(advs) == 1
    assert advs[0]["rule_id"] == "ADV-OPENSSH-REGRESSHION"

    # Unversioned service must NOT fabricate a CVE/advisory
    no_ver_dev = SimpleNamespace(
        ip_address="10.10.10.16",
        services=[
            SimpleNamespace(
                product="OpenSSH",
                version="",
                port=SimpleNamespace(port_number=22),
            )
        ],
    )
    assert correlate_version_advisories(no_ver_dev) == []


def test_traffic_telemetry_endpoint(tmp_path: Path):
    db_file = tmp_path / "test_v2_telemetry.db"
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
        headers = {"Authorization": f"Bearer {tok}"}

        resp = client.get("/api/telemetry/traffic?demo=true", headers=headers)
        assert resp.status_code == 200
        data = resp.json()
        assert data["mode"] == "demo"
        assert data["rx_kbps"] > 0
        assert data["tx_kbps"] > 0
    app.dependency_overrides.clear()
    test_engine.dispose()


def test_windows_workstation_classification_and_threejs_umd():
    from backend.app.discovery.device_fingerprinting import classify_device

    win_cls = classify_device(
        {
            "ip_address": "192.168.11.124",
            "vendor": "Intel Corporate",
            "ports": [{"port_number": 135}, {"port_number": 139}, {"port_number": 445}],
            "services": [],
        }
    )
    assert win_cls["classification"] == "Workstation"

    html = (PROJECT_ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
    assert "three.js/r128/three.min.js" in html
    assert "demo-mode-toggle" not in html
    assert "seed-demo-btn" not in html


def test_ping_matrix_parsing_ttl_and_scope_gate(tmp_path: Path):
    from backend.app.discovery.ping_matrix import infer_os_from_ttl, parse_ping_output

    alive_fr, rtt_fr, ttl_fr = parse_ping_output(
        "Réponse de 192.168.11.1 : octets=32 temps=3 ms TTL=64"
    )
    assert alive_fr is True
    assert rtt_fr == 3.0
    assert ttl_fr == 64
    assert "Linux" in (infer_os_from_ttl(ttl_fr) or "")

    alive_fast, rtt_fast, ttl_fast = parse_ping_output(
        "Reply from 192.168.11.124: bytes=32 time<1ms TTL=128"
    )
    assert alive_fast is True
    assert rtt_fast == 0.5
    assert "Windows" in (infer_os_from_ttl(ttl_fast) or "")

    dead, rtt_dead, ttl_dead = parse_ping_output("Délai d'attente de la demande dépassé.")
    assert dead is False
    assert rtt_dead is None
    assert ttl_dead is None

    db_file = tmp_path / "test_ping_scope.db"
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
        resp = client.post(
            "/api/discovery/ping-sweep",
            headers={"Authorization": f"Bearer {tok}"},
            json={
                "target_cidr": "41.92.96.0/24",
                "authorization_confirmed": False,
                "timeout_ms": 400,
            },
        )
        assert resp.status_code == 400
    app.dependency_overrides.clear()
    test_engine.dispose()


def test_ping_a_hostname_and_system_reset(tmp_path: Path):
    from backend.app.discovery.asset_enricher import parse_ping_a_hostname

    assert (
        parse_ping_a_hostname("Pinging DESKTOP-SEC01 [192.168.11.124] with 32 bytes of data:", "192.168.11.124")
        == "DESKTOP-SEC01"
    )
    assert (
        parse_ping_a_hostname("Envoi d'une requête 'Ping' sur Livebox.Home [192.168.11.1] avec 32 octets de données :", "192.168.11.1")
        == "Livebox.Home"
    )

    db_file = tmp_path / "test_reset.db"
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
        headers = {"Authorization": f"Bearer {tok}"}

        client.post("/api/demo/seed", headers=headers)
        demo_devs = client.get("/api/devices?demo=true", headers=headers).json()
        assert demo_devs["total"] > 0
        assert "risk_status" in demo_devs["items"][0]

        rst = client.post("/api/system/reset", headers=headers, json={"confirm_reset": True})
        assert rst.status_code == 200
        assert rst.json()["status"] == "reset_complete"

        after_devs = client.get("/api/devices?demo=true", headers=headers).json()
        assert after_devs["total"] == 0
    app.dependency_overrides.clear()
    test_engine.dispose()


def test_start_end_ip_range_and_unreachable_ping_parsing():
    import pytest
    from backend.app.core.validation import ScopeValidationError
    from backend.app.discovery.ping_matrix import expand_ip_range, parse_ping_output

    ips = expand_ip_range("192.168.11.1", "192.168.11.5")
    assert ips == [
        "192.168.11.1",
        "192.168.11.2",
        "192.168.11.3",
        "192.168.11.4",
        "192.168.11.5",
    ]
    with pytest.raises(ScopeValidationError):
        expand_ip_range("192.168.11.10", "192.168.11.1")

    # Unreachable message must be treated as dead
    dead, rtt_d, ttl_d = parse_ping_output("Réponse de 192.168.11.124 : Impossible de joindre l'hôte de destination.")
    assert dead is False
    assert rtt_d is None
    assert ttl_d is None

    # Multi-packet average RTT
    alive, avg_rtt, ttl = parse_ping_output(
        "Reply from 192.168.11.1: bytes=32 time=2ms TTL=64\n"
        "Reply from 192.168.11.1: bytes=32 time=4ms TTL=64"
    )
    assert alive is True
    assert avg_rtt == 3.0
    assert ttl == 64

    html = (PROJECT_ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
    assert "ping-start-ip" in html
    assert "ping-end-ip" in html
    assert "ping-timeout" not in html
    assert "authorized-network-form" not in html


def test_angry_ip_tcp_liveness_probe_and_unreachable_notice():
    import socket
    from backend.app.discovery.ping_matrix import _run_concurrent_ping, tcp_liveness_probe

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    try:
        alive, rtt, method, open_ports = tcp_liveness_probe("127.0.0.1", ports=(port,), timeout=0.5)
        assert alive is True
        assert method == "TCP-OPEN"
        assert port in open_ports
        assert rtt is not None
    finally:
        srv.close()

    # Empty/unreachable notice check using non-routable TEST-NET-1 single host
    res = _run_concurrent_ping(["192.0.2.1"], label="192.0.2.1 - 192.0.2.1", max_workers=1)
    assert res["alive_count"] == 0
    assert "unreachable" in (res["reachability_notice"] or "").lower()


def test_threat_intel_normalize_malware_verdict_and_endpoint(tmp_path: Path, monkeypatch):
    from backend.app.intelligence import threat_intel

    n1 = threat_intel.normalize_target("https://Example.COM:8443/login")
    assert n1["host"] == "example.com"
    assert n1["kind"] == "url"
    assert n1["use_tls"] is True
    assert n1["port"] == 8443

    n2 = threat_intel.normalize_target("41.92.96.1")
    assert n2["ip_address"] == "41.92.96.1"
    assert n2["kind"] == "ip"

    # Mock external calls for deterministic unit + API testing
    monkeypatch.setattr(threat_intel, "fetch_ipinfo", lambda ip, timeout=3.5: {"ip": ip, "org": "AS36903 Maroc Telecom", "country": "MA"})
    monkeypatch.setattr(threat_intel, "check_dnsbl", lambda ip, dom=None: [{"provider": "zen.spamhaus.org", "listed": False, "code": None, "detail": "Not listed"}])
    monkeypatch.setattr(threat_intel, "check_http_security_headers", lambda host, port=443, use_tls=True: {"reachable": False})

    # Case A: Clean
    monkeypatch.setattr(threat_intel, "check_urlhaus", lambda host, timeout=3.5: {"provider": "abuse.ch URLhaus", "listed": False, "urls_count": 0, "detail": "No malware URLs"})
    clean_res = threat_intel.analyze_target("127.0.0.1")
    assert clean_res["verdict"] == "CLEAN"

    # Case B: Malicious via URLhaus hit
    monkeypatch.setattr(threat_intel, "check_urlhaus", lambda host, timeout=3.5: {"provider": "abuse.ch URLhaus", "listed": True, "urls_count": 4, "detail": "4 malware URLs"})
    bad_res = threat_intel.analyze_target("127.0.0.1")
    assert bad_res["verdict"] == "MALICIOUS"
    assert bad_res["threat_score"] >= 60

    db_file = tmp_path / "test_osint.db"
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
        resp = client.post(
            "/api/intel/lookup",
            headers={"Authorization": f"Bearer {tok}"},
            json={"target": "127.0.0.1"},
        )
        assert resp.status_code == 200
        assert resp.json()["verdict"] == "MALICIOUS"
    app.dependency_overrides.clear()
    test_engine.dispose()
