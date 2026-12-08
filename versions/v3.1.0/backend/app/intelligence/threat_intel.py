"""OSINT, IPinfo, DNS/Web Security, and Malware Reputation Analysis Engine."""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import ssl
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

TARGET_CLEAN_RE = re.compile(r"^[A-Za-z0-9._:/-]+$")
HTML_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def normalize_target(raw: str) -> dict[str, Any]:
    """Parse an IP, domain name, or website URL into normalized host + metadata."""
    cleaned = (raw or "").strip()
    if not cleaned:
        raise ValueError("Target cannot be empty.")

    kind = "domain"
    port: int | None = None
    use_tls = False

    if "://" in cleaned:
        parsed = urllib.parse.urlparse(cleaned)
        host = (parsed.hostname or "").strip()
        port = parsed.port
        use_tls = parsed.scheme.lower() == "https"
        kind = "url"
    else:
        host_part = cleaned.split("/", 1)[0]
        if ":" in host_part and host_part.count(":") == 1:
            host, port_str = host_part.split(":", 1)
            port = int(port_str) if port_str.isdigit() else None
        else:
            host = host_part

    host = host.strip().rstrip(".")
    if not host or not TARGET_CLEAN_RE.match(host):
        raise ValueError(f"Invalid target hostname or IP '{raw}'.")

    try:
        ip_obj = ipaddress.IPv4Address(host)
        kind = "ip" if kind != "url" else "url"
        is_private = ip_obj.is_private and not ip_obj.is_global
        return {
            "raw": raw.strip(),
            "host": str(ip_obj),
            "kind": kind,
            "ip_address": str(ip_obj),
            "domain": None,
            "is_private": is_private,
            "port": port,
            "use_tls": use_tls,
        }
    except ValueError:
        return {
            "raw": raw.strip(),
            "host": host.lower(),
            "kind": kind,
            "ip_address": None,
            "domain": host.lower(),
            "is_private": False,
            "port": port,
            "use_tls": use_tls,
        }


def fetch_ipinfo(ip_address: str, timeout: float = 3.5) -> dict[str, Any] | None:
    """Query ipinfo.io for public IP geolocation, ASN/org, and hostname."""
    try:
        ip_obj = ipaddress.IPv4Address(ip_address)
        if ip_obj.is_private and not ip_obj.is_global:
            return None
    except ValueError:
        return None

    url = f"https://ipinfo.io/{ip_address}/json"
    req = urllib.request.Request(url, headers={"User-Agent": "AegisMap/3.1", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            return {
                "ip": data.get("ip", ip_address),
                "hostname": data.get("hostname"),
                "city": data.get("city"),
                "region": data.get("region"),
                "country": data.get("country"),
                "org": data.get("org"),
                "loc": data.get("loc"),
                "timezone": data.get("timezone"),
                "bogon": bool(data.get("bogon", False)),
            }
    except Exception:
        return None


def check_dnsbl(ip_address: str | None, domain: str | None = None) -> list[dict[str, Any]]:
    """Query public DNSBL zones (Spamhaus ZEN/DBL, SpamCop), filtering rate-limit codes."""
    results: list[dict[str, Any]] = []

    if ip_address:
        try:
            ip_obj = ipaddress.IPv4Address(ip_address)
            if not (ip_obj.is_private and not ip_obj.is_global):
                rev = ".".join(reversed(ip_address.split(".")))
                for zone in ("zen.spamhaus.org", "bl.spamcop.net"):
                    query = f"{rev}.{zone}"
                    listed = False
                    code = None
                    note = "Not listed"
                    try:
                        ans = socket.gethostbyname(query)
                        # Spamhaus 127.255.255.x indicates open-resolver query limit, NOT a listing
                        if ans.startswith("127.255.255."):
                            note = f"Query rate-limited by {zone} ({ans})"
                        elif ans.startswith("127.0.0."):
                            listed = True
                            code = ans
                            note = f"Listed in {zone} ({ans})"
                    except OSError:
                        pass
                    results.append({"provider": zone, "target": ip_address, "listed": listed, "code": code, "detail": note})
        except ValueError:
            pass

    if domain:
        query = f"{domain}.dbl.spamhaus.org"
        listed = False
        code = None
        note = "Not listed"
        try:
            ans = socket.gethostbyname(query)
            if ans.startswith("127.255.255."):
                note = f"Query rate-limited by dbl.spamhaus.org ({ans})"
            elif ans.startswith("127.0.1."):
                listed = True
                code = ans
                note = f"Domain listed in Spamhaus DBL ({ans})"
        except OSError:
            pass
        results.append({"provider": "dbl.spamhaus.org", "target": domain, "listed": listed, "code": code, "detail": note})

    return results


def check_urlhaus(host: str, timeout: float = 3.5) -> dict[str, Any]:
    """Query abuse.ch URLhaus API v1 for known malware distribution associated with `host`."""
    url = "https://urlhaus-api.abuse.ch/v1/host/"
    body = urllib.parse.urlencode({"host": host}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"User-Agent": "AegisMap/3.1", "Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            status = data.get("query_status", "unknown")
            urls_count = int(data.get("url_count") or len(data.get("urls") or []))
            blacklists = data.get("blacklists") or {}
            listed = status == "ok" and urls_count > 0
            return {
                "provider": "abuse.ch URLhaus",
                "status": status,
                "listed": listed,
                "urls_count": urls_count,
                "blacklists": blacklists,
                "detail": (
                    f"{urls_count} malware URL(s) recorded on URLhaus"
                    if listed
                    else "No malware URLs recorded on URLhaus"
                ),
            }
    except Exception as exc:
        return {
            "provider": "abuse.ch URLhaus",
            "status": "unavailable",
            "listed": False,
            "urls_count": 0,
            "blacklists": {},
            "detail": f"URLhaus lookup unavailable: {exc}",
        }


def check_http_security_headers(host: str, port: int = 443, use_tls: bool = True) -> dict[str, Any]:
    """Perform a read-only GET / to inspect web title, TLS cert, and security headers."""
    conn = None
    try:
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(host, port=port, timeout=2.5, context=ctx)
        else:
            conn = http.client.HTTPConnection(host, port=port, timeout=2.5)

        conn.request("GET", "/", headers={"User-Agent": "AegisMap/3.1", "Connection": "close"})
        resp = conn.getresponse()
        body = resp.read(8192).decode("utf-8", errors="replace")
        title_m = HTML_TITLE_RE.search(body)
        title = re.sub(r"\s+", " ", title_m.group(1)).strip()[:100] if title_m else None

        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        sec_headers = {
            "strict-transport-security": hdrs.get("strict-transport-security"),
            "content-security-policy": hdrs.get("content-security-policy"),
            "x-frame-options": hdrs.get("x-frame-options"),
            "x-content-type-options": hdrs.get("x-content-type-options"),
        }

        tls_info: dict[str, Any] = {}
        if use_tls and conn.sock is not None:
            try:
                cert = conn.sock.getpeercert(binary_form=False) or {}
                for rdn in cert.get("subject", ()):
                    for k, v in rdn:
                        if k == "commonName":
                            tls_info["cn"] = str(v)
                for rdn in cert.get("issuer", ()):
                    for k, v in rdn:
                        if k in ("organizationName", "commonName"):
                            tls_info["issuer"] = str(v)
                            break
                if cert.get("notAfter"):
                    tls_info["not_after"] = cert["notAfter"]
            except Exception:
                pass

        return {
            "reachable": True,
            "port": port,
            "tls": use_tls,
            "status_code": resp.status,
            "title": title,
            "server": hdrs.get("server"),
            "security_headers": sec_headers,
            "tls_cert": tls_info,
        }
    except Exception:
        return {"reachable": False, "port": port, "tls": use_tls}
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def analyze_target(raw_target: str) -> dict[str, Any]:
    """Run full OSINT, DNS, IPinfo, Port/HTTP/TLS, and Malware Reputation analysis."""
    from backend.app.discovery.ping_matrix import tcp_liveness_probe

    target = normalize_target(raw_target)
    host = target["host"]
    resolved_ips: list[str] = []
    ptr_hostname: str | None = None

    if target["ip_address"]:
        resolved_ips = [target["ip_address"]]
    else:
        try:
            _name, _aliases, addrs = socket.gethostbyname_ex(host)
            resolved_ips = list(dict.fromkeys(addrs))
        except OSError:
            resolved_ips = []

    primary_ip = resolved_ips[0] if resolved_ips else None
    if primary_ip:
        try:
            hn, _a, _i = socket.gethostbyaddr(primary_ip)
            if hn and hn != primary_ip:
                ptr_hostname = hn
        except OSError:
            pass

    ipinfo = fetch_ipinfo(primary_ip) if primary_ip else None

    probe_target = primary_ip or host
    tcp_alive, rtt_ms, tcp_method, open_ports = tcp_liveness_probe(probe_target)

    web_info: dict[str, Any] = {"reachable": False}
    if target["kind"] == "url":
        p = target["port"] or (443 if target["use_tls"] else 80)
        web_info = check_http_security_headers(host, port=p, use_tls=target["use_tls"])
    elif 443 in open_ports:
        web_info = check_http_security_headers(host, port=443, use_tls=True)
    elif 80 in open_ports:
        web_info = check_http_security_headers(host, port=80, use_tls=False)

    dnsbl_hits = check_dnsbl(primary_ip, target["domain"])
    urlhaus_res = check_urlhaus(host)

    # Threat scoring
    threat_score = 0
    reasons: list[str] = []

    if urlhaus_res.get("listed"):
        threat_score += 75
        reasons.append(f"URLhaus reports {urlhaus_res['urls_count']} malware distribution URL(s) for {host}.")

    for bl in dnsbl_hits:
        if bl.get("listed"):
            threat_score += 35
            reasons.append(f"Listed on blacklist {bl['provider']} ({bl['code']}).")

    if web_info.get("reachable") and not web_info.get("tls"):
        threat_score += 10
        reasons.append("Web service reachable over unencrypted HTTP without TLS.")

    if web_info.get("reachable"):
        missing_hdrs = [k for k, v in (web_info.get("security_headers") or {}).items() if not v]
        if len(missing_hdrs) >= 3:
            threat_score += 10
            reasons.append(f"Missing HTTP security headers: {', '.join(missing_hdrs)}.")

    threat_score = min(100, threat_score)
    if threat_score >= 60:
        verdict = "MALICIOUS"
    elif threat_score >= 25:
        verdict = "SUSPICIOUS"
    else:
        verdict = "CLEAN"
        if not reasons:
            reasons.append("No malware or blacklist indicators detected across queried threat feeds.")

    return {
        "target": target["raw"],
        "host": host,
        "kind": target["kind"],
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "verdict": verdict,
        "threat_score": threat_score,
        "reasons": reasons,
        "dns": {
            "resolved_ips": resolved_ips,
            "ptr_hostname": ptr_hostname,
        },
        "ipinfo": ipinfo,
        "connectivity": {
            "reachable": tcp_alive,
            "method": tcp_method,
            "rtt_ms": rtt_ms,
            "open_ports": open_ports,
        },
        "web": web_info,
        "reputation": {
            "urlhaus": urlhaus_res,
            "dnsbl": dnsbl_hits,
        },
    }
