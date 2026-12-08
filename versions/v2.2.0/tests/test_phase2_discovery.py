"""Phase 2 Discovery Engine automated tests (using mock Nmap XML & Scapy responses)."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.app.config import settings
from backend.app.core.validation import ScopeValidationError, is_target_in_authorized_scope, validate_cidr
from backend.app.database.database import get_db
from backend.app.database.migrations import init_db
from backend.app.discovery.arp_discovery import parse_arp_table_output, parse_scapy_arp_responses
from backend.app.discovery.device_fingerprinting import classify_device
from backend.app.discovery.nmap_engine import build_nmap_args, parse_nmap_xml
from backend.app.discovery.oui_lookup import lookup_vendor
from backend.app.discovery.scapy_engine import merge_discovery_results
from backend.app.discovery.service_detection import enrich_services
from backend.app.main import app

SAMPLE_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="10.20.1.1" addrtype="ipv4"/>
    <address addr="00:1B:17:01:02:03" addrtype="mac"/>
    <hostnames><hostname name="fw-edge-01"/></hostnames>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="PAN-OS" version="11.0" conf="10"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.9" conf="10"/>
      </port>
    </ports>
    <os><osmatch name="PAN-OS 11" accuracy="95"/></os>
    <trace><hop ipaddr="10.20.1.1"/></trace>
  </host>
  <host>
    <status state="up"/>
    <address addr="10.20.1.50" addrtype="ipv4"/>
    <hostnames><hostname name="prn-lobby"/></hostnames>
    <ports>
      <port protocol="tcp" portid="9100">
        <state state="open"/>
        <service name="jetdirect" conf="8"/>
      </port>
      <port protocol="tcp" portid="631">
        <state state="open"/>
        <service name="ipp" conf="8"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


def test_cidr_and_scope_validation():
    net = validate_cidr("192.168.10.5/24")
    assert str(net) == "192.168.10.0/24"
    assert is_target_in_authorized_scope("192.168.10.0/25", ["192.168.10.0/24"]) is True
    assert is_target_in_authorized_scope("10.0.0.0/24", ["192.168.10.0/24"]) is False

    with pytest.raises(ScopeValidationError):
        validate_cidr("0.0.0.0/0")


def test_build_nmap_args_safe_array():
    args = build_nmap_args("192.168.1.0/24", "service", nmap_path="nmap")
    assert args[0] == "nmap"
    assert "-sT" in args
    assert "-sV" in args
    assert "-oX" in args
    assert "192.168.1.0/24" in args
    # Ensure no stealth/evasion flags
    assert "-sS" not in args
    assert "-f" not in args

    with pytest.raises(ValueError):
        build_nmap_args("192.168.1.0/24", "custom", {"ports": "80; rm -rf /"}, nmap_path="nmap")

    # Stage 2 targeted live_targets mode
    stage2_args = build_nmap_args(
        "192.168.11.0/24",
        "standard",
        nmap_path="nmap",
        live_targets=["192.168.11.1", "192.168.11.124"],
    )
    assert "192.168.11.1" in stage2_args
    assert "192.168.11.124" in stage2_args
    assert "192.168.11.0/24" not in stage2_args


def test_parse_windows_arp_table_output():
    sample_arp = """
Interface : 192.168.11.124 --- 0xe
  Adresse Internet      Adresse physique      Type
  192.168.11.1          00-1b-17-30-a0-83     dynamique
  192.168.11.255        ff-ff-ff-ff-ff-ff     statique
  224.0.0.22            01-00-5e-00-00-16     statique
"""
    hosts = parse_arp_table_output(sample_arp, "192.168.11.0/24")
    assert len(hosts) == 1
    assert hosts[0]["ip_address"] == "192.168.11.1"
    assert hosts[0]["mac_address"] == "00:1B:17:30:A0:83"
    assert hosts[0]["vendor"] == "Palo Alto Networks"


def test_nmap_xml_parsing_and_fingerprinting():
    hosts = parse_nmap_xml(SAMPLE_NMAP_XML)
    assert len(hosts) == 2

    fw = hosts[0]
    assert fw["ip_address"] == "10.20.1.1"
    assert fw["vendor"] == "Palo Alto Networks"
    fw_cls = classify_device(fw)
    assert fw_cls["classification"] == "Firewall"
    assert fw_cls["confidence"] >= 0.7

    prn = hosts[1]
    prn_cls = classify_device(prn)
    assert prn_cls["classification"] == "Printer"
    assert prn_cls["confidence"] >= 0.7

    # Insufficient evidence must stay Unknown Device
    unknown_cls = classify_device({"ip_address": "10.20.1.99", "ports": [], "services": []})
    assert unknown_cls["classification"] == "Unknown Device"


def test_scapy_arp_parsing_merge_and_oui():
    assert "VMware" in (lookup_vendor("00:50:56:11:22:33") or "")
    mock_answered = [
        (SimpleNamespace(), SimpleNamespace(psrc="10.20.1.50", hwsrc="00:80:77:AA:BB:CC")),
        (SimpleNamespace(), SimpleNamespace(psrc="10.20.1.77", hwsrc="B8:27:EB:11:22:33")),
    ]
    arp_hosts = parse_scapy_arp_responses(mock_answered)
    assert len(arp_hosts) == 2
    assert "Raspberry Pi" in (arp_hosts[1]["vendor"] or "")

    nmap_hosts = parse_nmap_xml(SAMPLE_NMAP_XML)
    merged = merge_discovery_results(nmap_hosts, arp_hosts)
    assert len(merged) == 3
    by_ip = {h["ip_address"]: h for h in merged}
    assert by_ip["10.20.1.50"]["mac_address"] == "00:80:77:AA:BB:CC"
    assert "scapy_arp" in by_ip["10.20.1.50"]["discovery_source"]


def test_service_enrichment():
    enriched = enrich_services([{"port_number": 23, "name": "telnet"}])
    assert "remote_admin" in enriched[0]["categories"]
    assert "unencrypted" in enriched[0]["categories"]


def test_laa_randomized_mac_and_gateway_classification():
    assert lookup_vendor("62:3F:AD:B4:9A:03") == "Private / Randomized MAC"
    rand_cls = classify_device(
        {
            "ip_address": "192.168.11.103",
            "vendor": "Private / Randomized MAC",
            "ports": [],
            "services": [],
        }
    )
    assert rand_cls["classification"] == "Workstation"

    gw_cls = classify_device(
        {
            "ip_address": "192.168.11.1",
            "hostname": "Livebox.Home",
            "ports": [{"port_number": 53}, {"port_number": 80}, {"port_number": 443}],
            "services": [],
        }
    )
    assert gw_cls["classification"] == "Router"


def test_start_scan_rejects_unauthorized_scope(tmp_path: Path):
    db_file = tmp_path / "test_scope.db"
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

        resp = client.post(
            "/api/discovery/start",
            headers=headers,
            json={
                "name": "Unauthorized Public Attempt",
                "target_cidr": "8.8.8.0/24",
                "profile": "basic",
                "authorization_confirmed": True,
            },
        )
        assert resp.status_code == 403
    app.dependency_overrides.clear()
    test_engine.dispose()
