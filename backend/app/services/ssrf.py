"""SSRF / DNS-rebinding-safe URL validation and fetching.

Rules: http(s) only; limited ports; no credentials in URL; every resolved address must be globally routable
(private, loopback, link-local, metadata, CGNAT, multicast, reserved all refused); the validated address is
*pinned* for the connection (no second resolution => no rebinding window); every redirect hop is re-validated;
hop, byte and time limits apply. The only exception is the synthetic lab: allow-listed *.test hostnames resolve
to the lab server and nowhere else."""
from __future__ import annotations

import ipaddress
import socket
import time
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urljoin, urlsplit

import httpx

from ..config import get_settings

ALLOWED_PORTS = {80, 443, 8080, 8443}
METADATA_HOSTS = {"metadata.google.internal", "metadata", "instance-data"}


class SSRFBlocked(Exception):
    def __init__(self, reason: str, code: str = "BLOCKED"):
        super().__init__(reason)
        self.reason, self.code = reason, code


def is_public_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        a = a.ipv4_mapped
    if isinstance(a, ipaddress.IPv6Address) and (a.sixtofour or a.teredo):
        return False
    if a in ipaddress.ip_network("100.64.0.0/10"):  # CGNAT
        return False
    return a.is_global and not (a.is_multicast or a.is_reserved or a.is_link_local or a.is_loopback
                                or a.is_private or a.is_unspecified)


def _numeric_host_to_ip(host: str) -> str | None:
    """Catch decimal / hex / octal / short-form IPv4 literals that the OS resolver would accept."""
    h = host.strip("[]")
    try:
        return str(ipaddress.ip_address(h))
    except ValueError:
        pass
    parts = h.split(".")
    if all(p and (p.isdigit() or p.lower().startswith("0x")) for p in parts):
        try:
            return socket.inet_ntoa(socket.inet_aton(h))
        except OSError:
            return "0.0.0.0"
    return None


Resolver = Callable[[str], list[str]]


def system_resolver(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise SSRFBlocked(f"DNS resolution failed: {e}", "DNS_FAILURE")
    return list(dict.fromkeys(i[4][0] for i in infos))


@dataclass
class Target:
    url: str
    scheme: str
    host: str
    port: int
    ips: list[str]
    lab: bool = False


def validate_url(url: str, resolver: Resolver | None = None) -> Target:
    s = get_settings()
    if len(url) > 2000:
        raise SSRFBlocked("URL too long")
    p = urlsplit(url)
    if p.scheme not in ("http", "https"):
        raise SSRFBlocked(f"Scheme '{p.scheme}' not permitted")
    if p.username or p.password:
        raise SSRFBlocked("Credentials in URL not permitted")
    host = (p.hostname or "").lower().rstrip(".")
    if not host:
        raise SSRFBlocked("Missing host")
    try:
        port = p.port or (443 if p.scheme == "https" else 80)
    except ValueError:
        raise SSRFBlocked("Invalid port")
    if host in METADATA_HOSTS or host.endswith(".internal") or host.endswith(".local") or host == "localhost":
        raise SSRFBlocked("Internal hostname refused")
    lit = _numeric_host_to_ip(host)
    if lit:
        if not is_public_ip(lit):
            raise SSRFBlocked(f"Non-public address {lit} refused")
        return Target(url, p.scheme, lit, port, [lit])
    if host.endswith(".test"):
        if s.lab_enabled and host in s.lab_hosts:
            return Target(url, p.scheme, host, port, [s.lab_host], lab=True)
        raise SSRFBlocked("'.test' host is not an allow-listed synthetic lab domain", "DNS_FAILURE")
    if port not in ALLOWED_PORTS:
        raise SSRFBlocked(f"Port {port} not permitted")
    ips = (resolver or system_resolver)(host)
    if not ips:
        raise SSRFBlocked("No addresses", "DNS_FAILURE")
    bad = [i for i in ips if not is_public_ip(i)]
    if bad:  # one non-public answer taints the host (rebinding via multi-record answers)
        raise SSRFBlocked(f"Host resolves to non-public address {bad[0]}")
    return Target(url, p.scheme, host, port, ips)


@dataclass
class FetchResult:
    ok: bool
    status: int | None = None
    final_url: str = ""
    chain: list[dict] = field(default_factory=list)
    headers: dict = field(default_factory=dict)
    body: bytes = b""
    error: str = ""
    error_code: str = ""
    truncated: bool = False
    remote_ip: str = ""
    elapsed_ms: int = 0


class HopError(Exception):
    def __init__(self, code: str, msg: str):
        super().__init__(msg)
        self.code, self.msg = code, msg


@dataclass
class Hop:
    status: int
    headers: dict
    body: bytes
    ip: str
    truncated: bool


def fetch_hop(url: str, resolver: Resolver | None = None, transport_factory=None, user_agent: str | None = None,
              extra_headers: dict | None = None) -> Hop:
    """ONE validated GET, redirects NOT followed, destination IP pinned (resolved exactly once).
    Used both by safe_fetch and by the browser route handler, so the browser never resolves DNS itself."""
    s = get_settings()
    try:
        t = validate_url(url, resolver)
    except SSRFBlocked as e:
        raise HopError(e.code, e.reason)
    ip = t.ips[0]
    p = urlsplit(url)
    port = s.lab_port if t.lab else t.port
    scheme = "http" if t.lab else t.scheme
    hostpart = ip if ":" not in ip else "[" + ip + "]"
    target = f"{scheme}://{hostpart}:{port}{p.path or '/'}" + (f"?{p.query}" if p.query else "")
    headers = {"Host": p.netloc, "User-Agent": user_agent or "NETRA-Inspector/0.1 (investigation-support; read-only)",
               "Accept": "text/html,application/xhtml+xml,*/*;q=0.5", **(extra_headers or {})}
    ext = {"sni_hostname": t.host} if scheme == "https" else {}
    try:
        transport = transport_factory() if transport_factory else None
        with httpx.Client(timeout=s.inspect_timeout_s, follow_redirects=False, verify=scheme == "https",
                          trust_env=False, transport=transport) as c:
            with c.stream("GET", target, headers=headers, extensions=ext) as r:
                body, trunc = bytearray(), False
                for chunk in r.iter_bytes():
                    body += chunk
                    if len(body) > s.inspect_max_bytes:
                        trunc = True
                        break
                return Hop(r.status_code, {k.lower(): v for k, v in r.headers.items()}, bytes(body), ip, trunc)
    except httpx.TimeoutException:
        raise HopError("TIMEOUT", "Timeout")
    except httpx.ConnectError as e:
        m = str(e)
        raise HopError("TLS_ERROR" if ("CERTIFICATE" in m.upper() or "SSL" in m.upper()) else "CONNECT_ERROR", m)
    except Exception as e:
        raise HopError("FETCH_ERROR", f"{type(e).__name__}: {e}")


def safe_fetch(url: str, resolver: Resolver | None = None, transport_factory=None, user_agent: str | None = None
               ) -> FetchResult:
    """Read-only GET with manual, validated redirects and IP pinning."""
    s = get_settings()
    res = FetchResult(ok=False)
    cur, seen = url, set()
    t0 = time.time()
    for _ in range(s.inspect_max_redirects + 1):
        if cur in seen:
            res.error, res.error_code = "Redirect loop", "REDIRECT_LOOP"
            return res
        seen.add(cur)
        try:
            h = fetch_hop(cur, resolver, transport_factory, user_agent)
        except HopError as e:
            res.error, res.error_code = e.msg, e.code
            res.chain.append({"url": cur, "status": None, "blocked": e.msg})
            return res
        res.chain.append({"url": cur, "status": h.status, "ip": h.ip, "location": h.headers.get("location", "")})
        if h.status in (301, 302, 303, 307, 308) and h.headers.get("location"):
            cur = urljoin(cur, h.headers["location"])
            continue
        res.ok, res.status, res.final_url, res.headers, res.body, res.remote_ip = True, h.status, cur, h.headers, h.body, h.ip
        res.truncated = h.truncated
        res.elapsed_ms = int((time.time() - t0) * 1000)
        return res
    res.error, res.error_code = "Too many redirects", "REDIRECT_LIMIT"
    return res
