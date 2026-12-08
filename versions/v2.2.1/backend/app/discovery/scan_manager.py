"""Background scan manager with two-stage parallel fast discovery and WebSocket updates."""

from __future__ import annotations

import asyncio
import concurrent.futures
import ipaddress
import json
import threading
from datetime import datetime, timezone
from typing import Any

from fastapi import WebSocket
from sqlalchemy.orm import Session

from backend.app.config import settings
from backend.app.core.logging import get_logger
from backend.app.database.database import SessionLocal
from backend.app.database.models import (
    Device,
    Interface,
    Port,
    Scan,
    ScanResult,
    Service,
)
from backend.app.discovery.arp_discovery import arp_sweep, read_system_arp_cache
from backend.app.discovery.asset_enricher import enrich_host
from backend.app.discovery.device_fingerprinting import classify_device
from backend.app.discovery.nmap_engine import (
    is_admin_privileged,
    run_nmap_host_sweep,
    run_nmap_scan,
)
from backend.app.discovery.scapy_engine import merge_discovery_results
from backend.app.discovery.service_detection import safe_reverse_dns
from backend.app.intelligence.change_detection import compare_scans
from backend.app.intelligence.risk_analysis import run_security_analysis
from backend.app.intelligence.unknown_devices import evaluate_unknown_status
from backend.app.topology.graph_engine import rebuild_topology

logger = get_logger("aegismap.scan_manager")


class ScanManager:
    """Coordinates authorized background network scans."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cancel_events: dict[int, threading.Event] = {}
        self._active_cidrs: dict[int, ipaddress.IPv4Network] = {}
        self._logs: dict[int, list[str]] = {}
        self._ws_clients: set[WebSocket] = set()
        self._loop: asyncio.AbstractEventLoop | None = None

    def set_event_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    async def register_ws(self, ws: WebSocket) -> None:
        await ws.accept()
        self._ws_clients.add(ws)

    def unregister_ws(self, ws: WebSocket) -> None:
        self._ws_clients.discard(ws)

    def _broadcast(self, event: dict[str, Any]) -> None:
        if not self._ws_clients or self._loop is None:
            return
        payload = json.dumps(event, default=str)
        for ws in list(self._ws_clients):
            try:
                asyncio.run_coroutine_threadsafe(ws.send_text(payload), self._loop)
            except Exception:
                self._ws_clients.discard(ws)

    def _append_log(self, scan_id: int, message: str) -> None:
        ts = datetime.now(timezone.utc).strftime("%H:%M:%SZ")
        line = f"[{ts}] {message}"
        with self._lock:
            self._logs.setdefault(scan_id, []).append(line)
        self._broadcast({"type": "scan_log", "scan_id": scan_id, "line": line})

    def get_logs(self, scan_id: int) -> list[str]:
        with self._lock:
            return list(self._logs.get(scan_id, []))

    def check_capacity_and_overlap(self, target_cidr: str) -> None:
        target_net = ipaddress.ip_network(target_cidr, strict=False)
        with self._lock:
            if len(self._active_cidrs) >= settings.MAX_CONCURRENT_SCANS:
                raise RuntimeError(
                    f"Maximum concurrent scan limit ({settings.MAX_CONCURRENT_SCANS}) reached."
                )
            for active_id, active_net in self._active_cidrs.items():
                if target_net.overlaps(active_net):
                    raise RuntimeError(
                        f"Target '{target_cidr}' overlaps with active scan #{active_id} ({active_net})."
                    )

    def start_scan(
        self,
        scan_id: int,
        target_cidr: str,
        profile: str,
        options: dict[str, Any] | None = None,
    ) -> None:
        """Launch a background thread for the given persisted Scan record."""
        cancel_ev = threading.Event()
        target_net = ipaddress.ip_network(target_cidr, strict=False)
        with self._lock:
            self._cancel_events[scan_id] = cancel_ev
            self._active_cidrs[scan_id] = target_net  # type: ignore[assignment]
            self._logs[scan_id] = []

        t = threading.Thread(
            target=self._execute_scan,
            args=(scan_id, target_cidr, profile, options or {}, cancel_ev),
            daemon=True,
        )
        t.start()

    def cancel_scan(self, scan_id: int) -> bool:
        with self._lock:
            ev = self._cancel_events.get(scan_id)
        if ev is not None:
            ev.set()
            self._append_log(scan_id, "Cancellation requested by operator.")
            return True
        return False

    def _update_progress(self, db: Session, scan: Scan, progress: int, status_str: str | None = None) -> None:
        scan.progress = progress
        if status_str:
            scan.status = status_str
        db.commit()
        self._broadcast(
            {
                "type": "scan_progress",
                "scan_id": scan.id,
                "progress": scan.progress,
                "status": scan.status,
            }
        )

    def _upsert_devices(
        self,
        db: Session,
        hosts: list[dict[str, Any]],
        subnet_str: str,
        scan: Scan,
        persist_ports_and_snapshots: bool,
        succeeded_ips: set[str] | None = None,
    ) -> tuple[int, dict[str, list[str]]]:
        now = datetime.now(timezone.utc)
        total_open_ports = 0
        traceroute_map: dict[str, list[str]] = {}

        for host in hosts:
            ip = host["ip_address"]
            if not host.get("hostname"):
                host["hostname"] = safe_reverse_dns(ip)

            cls_info = classify_device(host)
            device = (
                db.query(Device)
                .filter(Device.ip_address == ip, Device.is_demo.is_(False))
                .first()
            )
            if device is None:
                device = Device(
                    ip_address=ip,
                    mac_address=host.get("mac_address"),
                    vendor=host.get("vendor"),
                    hostname=host.get("hostname"),
                    os_estimate=host.get("os_estimate"),
                    os_confidence=host.get("os_confidence", 0.0),
                    classification=cls_info["classification"],
                    classification_confidence=cls_info["confidence"],
                    classification_evidence_json=json.dumps(cls_info["evidence"]),
                    status="active",
                    discovery_source=host.get("discovery_source", "nmap"),
                    subnet=subnet_str,
                    is_demo=False,
                    first_seen=now,
                    last_seen=now,
                )
                evaluate_unknown_status(device, is_new_device=True)
                db.add(device)
                db.flush()
            else:
                if host.get("mac_address"):
                    device.mac_address = host["mac_address"]
                if host.get("vendor"):
                    device.vendor = host["vendor"]
                if host.get("hostname"):
                    device.hostname = host["hostname"]
                if host.get("os_estimate"):
                    device.os_estimate = host["os_estimate"]
                    device.os_confidence = host.get("os_confidence", device.os_confidence)
                if device.classification == "Unknown Device" or device.classification_confidence < 1.0:
                    device.classification = cls_info["classification"]
                    device.classification_confidence = cls_info["confidence"]
                    device.classification_evidence_json = json.dumps(cls_info["evidence"])
                device.status = "active"
                device.subnet = subnet_str
                device.last_seen = now
                evaluate_unknown_status(device, is_new_device=False)

            iface = (
                db.query(Interface)
                .filter(Interface.device_id == device.id, Interface.ip_address == ip)
                .first()
            )
            if iface is None:
                db.add(
                    Interface(
                        device_id=device.id,
                        name="eth0",
                        ip_address=ip,
                        mac_address=device.mac_address,
                        subnet=subnet_str,
                        is_primary=True,
                    )
                )

            should_update_ports = persist_ports_and_snapshots and (
                succeeded_ips is None or ip in succeeded_ips
            )
            if should_update_ports:
                db.query(Service).filter(Service.device_id == device.id).delete()
                db.query(Port).filter(Port.device_id == device.id).delete()
                db.flush()

                svc_lookup = {
                    (int(s["port_number"]), s.get("protocol", "tcp")): s
                    for s in host.get("services", [])
                }
                for p in host.get("ports", []):
                    total_open_ports += 1
                    p_obj = Port(
                        device_id=device.id,
                        port_number=int(p["port_number"]),
                        protocol=p.get("protocol", "tcp"),
                        state=p.get("state", "open"),
                        last_seen=now,
                    )
                    db.add(p_obj)
                    db.flush()

                    svc = svc_lookup.get((p_obj.port_number, p_obj.protocol))
                    if svc:
                        db.add(
                            Service(
                                port_id=p_obj.id,
                                device_id=device.id,
                                name=svc.get("name", "unknown"),
                                product=svc.get("product"),
                                version=svc.get("version"),
                                extrainfo=svc.get("extrainfo"),
                                confidence=float(svc.get("confidence", 0.5)),
                                detected_at=now,
                            )
                        )

                db.add(
                    ScanResult(
                        scan_id=scan.id,
                        device_id=device.id,
                        ip_address=ip,
                        mac_address=host.get("mac_address"),
                        hostname=host.get("hostname"),
                        os_estimate=host.get("os_estimate"),
                        status="up",
                        open_ports_json=json.dumps(host.get("ports", [])),
                        services_json=json.dumps(host.get("services", [])),
                        raw_metadata_json=json.dumps(
                            {"vendor": host.get("vendor"), "enrichment": host.get("enrichment", {})}
                        ),
                        discovered_at=now,
                    )
                )

            if host.get("traceroute_hops"):
                traceroute_map[ip] = host["traceroute_hops"]

        db.commit()
        return total_open_ports, traceroute_map

    def _execute_scan(
        self,
        scan_id: int,
        target_cidr: str,
        profile: str,
        options: dict[str, Any],
        cancel_ev: threading.Event,
    ) -> None:
        db = SessionLocal()
        try:
            scan = db.query(Scan).filter(Scan.id == scan_id).first()
            if scan is None:
                return

            scan.started_at = datetime.now(timezone.utc)
            self._update_progress(db, scan, 10, "running")
            self._append_log(scan_id, f"Stage 1: Fast host sweep on authorized scope {target_cidr}")

            # Stage 1: Fast Nmap -sn + Scapy ARP + OS ARP cache
            nmap_sweep_hosts, _ = run_nmap_host_sweep(
                target_cidr=target_cidr,
                timeout_sec=45,
                cancel_event=cancel_ev,
            )
            self._append_log(scan_id, f"Nmap fast sweep found {len(nmap_sweep_hosts)} live host(s).")

            arp_hosts: list[dict[str, Any]] = []
            if options.get("enable_arp", True) and not cancel_ev.is_set():
                arp_hosts, arp_warn = arp_sweep(target_cidr)
                if arp_warn:
                    self._append_log(scan_id, arp_warn)
                else:
                    self._append_log(scan_id, f"Scapy ARP sweep returned {len(arp_hosts)} host(s).")

            cache_hosts = read_system_arp_cache(target_cidr)
            if cache_hosts:
                self._append_log(scan_id, f"OS ARP cache contributed {len(cache_hosts)} neighbor(s).")

            stage1_hosts = merge_discovery_results(
                merge_discovery_results(nmap_sweep_hosts, arp_hosts),
                cache_hosts,
            )
            subnet_str = str(ipaddress.ip_network(target_cidr, strict=False))

            # Persist Stage 1 hosts immediately so UI renders real devices right away
            self._upsert_devices(db, stage1_hosts, subnet_str, scan, persist_ports_and_snapshots=False)
            scan.host_count = len(stage1_hosts)
            self._update_progress(db, scan, 40)
            for h in stage1_hosts:
                self._append_log(
                    scan_id,
                    f"  [+] {h['ip_address']} | MAC: {h.get('mac_address') or '-'} | Vendor: {h.get('vendor') or 'Unknown'}",
                )
            rebuild_topology(db, include_demo=False, scan_id=scan.id)

            # Stage 2: Parallel per-host port/service/OS scan on live IPs only
            final_hosts = stage1_hosts
            succeeded_ips: set[str] | None = None
            if profile.lower() != "basic" and stage1_hosts and not cancel_ev.is_set():
                live_ips = [h["ip_address"] for h in stage1_hosts]
                if profile.lower() in ("detailed", "full") and not is_admin_privileged():
                    self._append_log(
                        scan_id,
                        "Note: Running without Administrator privileges — Nmap OS detection (-O) skipped; TCP & service detection active.",
                    )
                self._append_log(
                    scan_id,
                    f"Stage 2: Parallel '{profile}' scan on {len(live_ips)} live host(s)...",
                )

                stage2_hosts: list[dict[str, Any]] = []
                succeeded_ips = set()
                max_workers = min(4, len(live_ips))
                per_host_timeout = 115 if profile.lower() == "full" else (70 if profile.lower() == "detailed" else 45)

                def _scan_one(ip: str) -> tuple[str, list[dict[str, Any]]]:
                    hosts_res, _ = run_nmap_scan(
                        target_cidr=target_cidr,
                        profile=profile,
                        custom_options=options,
                        timeout_sec=per_host_timeout,
                        cancel_event=cancel_ev,
                        live_targets=[ip],
                    )
                    return ip, hosts_res

                with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
                    futures = {pool.submit(_scan_one, ip): ip for ip in live_ips}
                    completed = 0
                    for fut in concurrent.futures.as_completed(futures):
                        ip = futures[fut]
                        completed += 1
                        pct = 40 + int((completed / len(live_ips)) * 45)
                        try:
                            _ip, res_list = fut.result()
                            stage2_hosts.extend(res_list)
                            succeeded_ips.add(ip)
                            open_p = [
                                p["port_number"]
                                for h in res_list
                                for p in h.get("ports", [])
                            ]
                            self._append_log(
                                scan_id,
                                f"  [✓] {ip}: {len(open_p)} open port(s) {open_p if open_p else ''}".strip(),
                            )
                        except Exception as host_exc:
                            self._append_log(scan_id, f"  [!] {ip} scan skipped/timed out: {host_exc}")
                        self._update_progress(db, scan, pct)

                # Preserve Stage 1 MAC/Vendor/ARP data while adopting Stage 2 ports/services/OS
                stage1_by_ip = {h["ip_address"]: h for h in stage1_hosts}
                for s2 in stage2_hosts:
                    s1 = stage1_by_ip.get(s2["ip_address"], {})
                    if not s2.get("mac_address") and s1.get("mac_address"):
                        s2["mac_address"] = s1["mac_address"]
                    if not s2.get("vendor") and s1.get("vendor"):
                        s2["vendor"] = s1["vendor"]
                final_hosts = [enrich_host(h) for h in merge_discovery_results(stage2_hosts, stage1_hosts)]
            else:
                final_hosts = [enrich_host(h) for h in stage1_hosts]

            self._update_progress(db, scan, 88)
            total_open_ports, traceroute_map = self._upsert_devices(
                db,
                final_hosts,
                subnet_str,
                scan,
                persist_ports_and_snapshots=True,
                succeeded_ips=succeeded_ips,
            )

            rebuild_topology(db, include_demo=False, scan_id=scan.id, traceroute_map=traceroute_map)
            run_security_analysis(db, include_demo=False, scan_id=scan.id)

            prev_scan = (
                db.query(Scan)
                .filter(
                    Scan.id != scan.id,
                    Scan.target_cidr == scan.target_cidr,
                    Scan.status == "completed",
                    Scan.is_demo.is_(False),
                )
                .order_by(Scan.completed_at.desc())
                .first()
            )
            if prev_scan is not None:
                compare_scans(db, base_scan_id=prev_scan.id, compare_scan_id=scan.id, persist=True)

            scan.host_count = len(final_hosts)
            scan.open_port_count = total_open_ports
            scan.completed_at = datetime.now(timezone.utc)
            self._update_progress(db, scan, 100, "completed")
            self._append_log(
                scan_id,
                f"Discovery completed: {len(final_hosts)} host(s), {total_open_ports} open port(s).",
            )
        except Exception as exc:
            logger.error("Scan #%s failed: %s", scan_id, exc)
            scan = db.query(Scan).filter(Scan.id == scan_id).first()
            if scan is not None:
                scan.status = "cancelled" if cancel_ev.is_set() else "failed"
                scan.error_message = str(exc)
                scan.completed_at = datetime.now(timezone.utc)
                db.commit()
            self._append_log(scan_id, f"Scan ended: {exc}")
            self._broadcast({"type": "scan_finished", "scan_id": scan_id, "error": str(exc)})
        finally:
            with self._lock:
                self._cancel_events.pop(scan_id, None)
                self._active_cidrs.pop(scan_id, None)
            db.close()


scan_manager = ScanManager()
