"""Safe Nmap subprocess runner and XML parser with deadlock-free temp XML output."""

from __future__ import annotations

import ctypes
import ipaddress
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from backend.app.config import settings
from backend.app.core.validation import validate_cidr
from backend.app.discovery.oui_lookup import lookup_vendor, normalize_mac

PORT_SPEC_RE = re.compile(r"^[0-9,-]+$")
ALLOWED_TIMINGS = {"T2", "T3", "T4"}


class NmapExecutionError(RuntimeError):
    """Raised when Nmap fails or is unavailable."""


def is_admin_privileged() -> bool:
    """Return True if the current process has Administrator/root privileges."""
    try:
        if os.name == "nt":
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0  # type: ignore[attr-defined]
    except Exception:
        return False


def build_nmap_args(
    target_cidr: str,
    profile: str,
    custom_options: dict[str, Any] | None = None,
    nmap_path: str | None = None,
    live_targets: list[str] | None = None,
) -> list[str]:
    """Construct a safe Nmap argument array (never shell-concatenated, no stealth/evasion)."""
    network = validate_cidr(target_cidr)
    binary = nmap_path or settings.NMAP_PATH or shutil.which("nmap") or "nmap"
    opts = custom_options or {}

    args: list[str] = [binary]

    profile_key = (profile or "standard").strip().lower()
    if profile_key == "basic":
        args.extend(["-sn"])
    elif profile_key == "standard":
        args.extend(["-sT", "--top-ports", "100"])
    elif profile_key == "service":
        args.extend(["-sT", "-sV", "--version-intensity", "2", "--top-ports", "200"])
    elif profile_key == "detailed":
        args.extend(["-sT", "-sV", "--version-intensity", "2", "--top-ports", "500"])
        if is_admin_privileged():
            args.extend(["-O", "--osscan-guess"])
        if opts.get("include_udp") and is_admin_privileged():
            args.extend(["-sU", "--top-ports", "20"])
    elif profile_key == "full":
        args.extend(["-sT", "-sV", "--version-intensity", "4", "--top-ports", "1000"])
        if is_admin_privileged():
            args.extend(["-O", "--osscan-guess"])
        if opts.get("include_udp") and is_admin_privileged():
            args.extend(["-sU", "--top-ports", "25"])
    elif profile_key == "custom":
        args.append("-sT")
        if opts.get("service_detection", True):
            args.extend(["-sV", "--version-intensity", "2"])
        if opts.get("os_detection") and is_admin_privileged():
            args.extend(["-O", "--osscan-guess"])
        if opts.get("include_udp") and is_admin_privileged():
            args.append("-sU")
        ports = str(opts.get("ports") or "").strip()
        if ports:
            if not PORT_SPEC_RE.match(ports):
                raise ValueError("Custom port specification must only contain digits, commas, and hyphens.")
            args.extend(["-p", ports])
        else:
            args.extend(["--top-ports", "100"])
    else:
        raise ValueError(f"Unsupported discovery profile '{profile}'.")

    timing = str(opts.get("timing") or "T4").upper()
    if timing in ALLOWED_TIMINGS and profile_key != "basic":
        args.append(f"-{timing}")

    if profile_key != "basic":
        args.extend(["--max-retries", "1", "--min-rate", "250", "--max-rtt-timeout", "350ms"])

    max_rate = opts.get("max_rate")
    if isinstance(max_rate, int) and 10 <= max_rate <= 5000:
        args.extend(["--max-rate", str(max_rate)])

    host_timeout = opts.get("host_timeout_sec")
    if isinstance(host_timeout, int) and 5 <= host_timeout <= 300:
        args.extend(["--host-timeout", f"{host_timeout}s"])
    elif profile_key == "full":
        args.extend(["--host-timeout", "90s"])
    elif profile_key == "detailed":
        args.extend(["--host-timeout", "55s"])
    elif profile_key != "basic":
        args.extend(["--host-timeout", "30s"])

    if live_targets and profile_key != "basic":
        # Stage 1 already confirmed liveness; skip redundant ping probe
        args.append("-Pn")

    args.extend(["-oX", "-"])

    if live_targets:
        validated_ips: list[str] = []
        for ip_str in live_targets:
            ip_obj = ipaddress.IPv4Address(ip_str.strip())
            if ip_obj in network:
                validated_ips.append(str(ip_obj))
        if not validated_ips:
            raise ValueError("No valid live IPv4 targets within authorized network.")
        args.extend(validated_ips)
    else:
        args.append(str(network))

    return args


def parse_nmap_xml(xml_content: str) -> list[dict[str, Any]]:
    """Parse Nmap XML output into normalized host dictionaries."""
    if not xml_content or not xml_content.strip():
        return []

    root = ET.fromstring(xml_content)
    hosts: list[dict[str, Any]] = []

    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        state = status_el.attrib.get("state", "down") if status_el is not None else "down"
        if state != "up":
            continue

        ip_address: str | None = None
        mac_address: str | None = None
        vendor: str | None = None

        for addr_el in host_el.findall("address"):
            addr_type = addr_el.attrib.get("addrtype")
            if addr_type == "ipv4":
                ip_address = addr_el.attrib.get("addr")
            elif addr_type == "mac":
                mac_address = normalize_mac(addr_el.attrib.get("addr"))
                vendor = addr_el.attrib.get("vendor")

        if not ip_address:
            continue

        if not vendor and mac_address:
            vendor = lookup_vendor(mac_address)

        hostname: str | None = None
        hostnames_el = host_el.find("hostnames")
        if hostnames_el is not None:
            hn_el = hostnames_el.find("hostname")
            if hn_el is not None:
                hostname = hn_el.attrib.get("name")

        ports_list: list[dict[str, Any]] = []
        services_list: list[dict[str, Any]] = []
        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                port_state_el = port_el.find("state")
                port_state = (
                    port_state_el.attrib.get("state", "unknown")
                    if port_state_el is not None
                    else "unknown"
                )
                if port_state != "open":
                    continue
                port_num = int(port_el.attrib.get("portid", "0"))
                protocol = port_el.attrib.get("protocol", "tcp")
                ports_list.append(
                    {"port_number": port_num, "protocol": protocol, "state": port_state}
                )
                svc_el = port_el.find("service")
                if svc_el is not None:
                    conf_raw = svc_el.attrib.get("conf", "5")
                    try:
                        conf = min(1.0, max(0.0, float(conf_raw) / 10.0))
                    except ValueError:
                        conf = 0.5
                    services_list.append(
                        {
                            "port_number": port_num,
                            "protocol": protocol,
                            "name": svc_el.attrib.get("name", "unknown"),
                            "product": svc_el.attrib.get("product"),
                            "version": svc_el.attrib.get("version"),
                            "extrainfo": svc_el.attrib.get("extrainfo"),
                            "confidence": conf,
                        }
                    )

        os_estimate: str | None = None
        os_confidence: float = 0.0
        os_el = host_el.find("os")
        if os_el is not None:
            osmatch = os_el.find("osmatch")
            if osmatch is not None:
                os_estimate = osmatch.attrib.get("name")
                try:
                    os_confidence = float(osmatch.attrib.get("accuracy", "0")) / 100.0
                except ValueError:
                    os_confidence = 0.0

        traceroute_hops: list[str] = []
        trace_el = host_el.find("trace")
        if trace_el is not None:
            for hop_el in trace_el.findall("hop"):
                hop_ip = hop_el.attrib.get("ipaddr")
                if hop_ip:
                    traceroute_hops.append(hop_ip)

        hosts.append(
            {
                "ip_address": ip_address,
                "mac_address": mac_address,
                "vendor": vendor,
                "hostname": hostname,
                "os_estimate": os_estimate,
                "os_confidence": round(os_confidence, 2),
                "status": "active",
                "discovery_source": "nmap",
                "ports": ports_list,
                "services": services_list,
                "traceroute_hops": traceroute_hops,
            }
        )

    return hosts


def _execute_nmap_subprocess(
    args: list[str],
    timeout_sec: int,
    cancel_event: threading.Event | None = None,
) -> tuple[list[dict[str, Any]], str]:
    """Run Nmap writing XML to a temp file to avoid Windows stdout pipe deadlocks."""
    tmp_fd, tmp_xml_path = tempfile.mkstemp(prefix="aegismap_", suffix=".xml")
    os.close(tmp_fd)

    exec_args = list(args)
    for idx in range(len(exec_args) - 1):
        if exec_args[idx] == "-oX" and exec_args[idx + 1] == "-":
            exec_args[idx + 1] = tmp_xml_path
            break

    stderr_chunks: list[str] = []

    def _drain_stderr(pipe) -> None:
        try:
            for line in pipe:
                stderr_chunks.append(line)
        except Exception:
            pass

    proc = subprocess.Popen(
        exec_args,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        encoding="cp850" if os.name == "nt" else "utf-8",
        errors="replace",
        shell=False,
    )
    drain_thread = threading.Thread(target=_drain_stderr, args=(proc.stderr,), daemon=True)
    drain_thread.start()

    try:
        start = time.monotonic()
        while proc.poll() is None:
            if cancel_event is not None and cancel_event.is_set():
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                raise NmapExecutionError("Scan cancelled by operator.")

            if time.monotonic() - start > timeout_sec:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                raise NmapExecutionError(f"Nmap scan exceeded timeout of {timeout_sec}s.")
            time.sleep(0.2)

        drain_thread.join(timeout=2)
        xml_content = Path(tmp_xml_path).read_text(encoding="utf-8", errors="replace")
        stderr_text = "".join(stderr_chunks).strip()
        if proc.returncode != 0 and not xml_content.strip():
            raise NmapExecutionError(f"Nmap exited with code {proc.returncode}: {stderr_text}")

        return parse_nmap_xml(xml_content), xml_content
    finally:
        try:
            Path(tmp_xml_path).unlink(missing_ok=True)
        except OSError:
            pass


def run_nmap_host_sweep(
    target_cidr: str,
    timeout_sec: int = 30,
    cancel_event: threading.Event | None = None,
) -> tuple[list[dict[str, Any]], str]:
    """Stage 1: Fast host liveness sweep (-sn -T4) across the authorized CIDR."""
    nmap_bin = settings.NMAP_PATH or shutil.which("nmap")
    if not nmap_bin:
        raise NmapExecutionError("Nmap executable not found on system PATH.")
    network = validate_cidr(target_cidr)
    args = [
        nmap_bin,
        "-sn",
        "-PE",
        "-PS80,443,22,445,3389",
        "-PA80,443",
        "-T4",
        "--max-retries",
        "1",
        "--host-timeout",
        "3s",
        "-oX",
        "-",
        str(network),
    ]
    return _execute_nmap_subprocess(args, timeout_sec=timeout_sec, cancel_event=cancel_event)


def run_nmap_scan(
    target_cidr: str,
    profile: str,
    custom_options: dict[str, Any] | None = None,
    timeout_sec: int = 300,
    cancel_event: threading.Event | None = None,
    live_targets: list[str] | None = None,
) -> tuple[list[dict[str, Any]], str]:
    """Execute Nmap safely via subprocess argument array and return parsed hosts + raw XML."""
    nmap_bin = settings.NMAP_PATH or shutil.which("nmap")
    if not nmap_bin:
        raise NmapExecutionError("Nmap executable not found on system PATH.")

    args = build_nmap_args(
        target_cidr=target_cidr,
        profile=profile,
        custom_options=custom_options,
        nmap_path=nmap_bin,
        live_targets=live_targets,
    )
    return _execute_nmap_subprocess(args, timeout_sec=timeout_sec, cancel_event=cancel_event)
