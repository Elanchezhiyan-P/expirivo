"""SSRF guard for outbound connections made on behalf of administrators.

Hostnames are resolved here, every address is checked, and the connection is then
made to the checked IP (with the original Host header and TLS server name), so DNS
rebinding between check and connect is not possible. Redirects are followed by hand
and every hop is checked again.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

BLOCKED_MESSAGE = (
    "destination address is not allowed (private, loopback or link-local); see EXPIRIVO_ALLOW_PRIVATE_TARGETS"
)
MAX_BODY = 2 << 20


class BlockedAddressError(OSError):
    """The destination resolves to a non-public address."""


def is_blocked(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return (not ip.is_global) or ip.is_multicast or ip.is_unspecified


def resolve(host: str, port: int, allow_private: bool) -> list[str]:
    """Resolve ``host`` and return its addresses, raising if any is not allowed."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise OSError(f"cannot resolve {host}: {e.strerror or e}") from e
    ips: list[str] = []
    for info in infos:
        ip = info[4][0].split("%")[0]
        if not allow_private and is_blocked(ipaddress.ip_address(ip)):
            raise BlockedAddressError(BLOCKED_MESSAGE)
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise OSError(f"no address for {host}")
    return ips


@dataclass
class Response:
    status: int
    headers: httpx.Headers
    body: bytes

    def json(self):  # noqa: ANN201
        import json

        return json.loads(self.body)


def request(
    method: str,
    url: str,
    *,
    allow_private: bool = False,
    timeout: float = 20.0,
    json_body=None,
    data: dict | None = None,
    headers: dict | None = None,  # noqa: ANN001
    max_redirects: int = 3,
    max_bytes: int = MAX_BODY,
) -> Response:
    """Perform an HTTP request through the guard."""
    for _ in range(max_redirects + 1):
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("URL must start with http:// or https://")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        ip = resolve(parts.hostname, port, allow_private)[0]
        host_for_url = f"[{ip}]" if ":" in ip else ip
        pinned = urlunsplit((parts.scheme, f"{host_for_url}:{port}", parts.path or "/", parts.query, ""))
        hdrs = {"Host": parts.netloc.rpartition("@")[2], "User-Agent": "expirivo", **(headers or {})}
        with (
            httpx.Client(timeout=timeout, trust_env=False, follow_redirects=False) as client,
            client.stream(
                method,
                pinned,
                headers=hdrs,
                json=json_body,
                data=data,
                extensions={"sni_hostname": parts.hostname},
            ) as resp,
        ):
            body = bytearray()
            for chunk in resp.iter_bytes():
                body.extend(chunk)
                if len(body) > max_bytes:
                    break
            status, resp_headers = resp.status_code, resp.headers
        if status in (301, 302, 303, 307, 308) and "location" in resp_headers:
            url = urljoin(url, resp_headers["location"])
            method = "GET" if status in (301, 302, 303) else method
            json_body = data = None if method == "GET" else json_body
            continue
        return Response(status, resp_headers, bytes(body[:max_bytes]))
    raise OSError("too many redirects")
