"""Exit-IP and trace probes. Plain HTTP only, to fixed hosts from config, never user input.

`socks5_http_get` (in checks.py) does the SOCKS5 hop. This module adds a direct
request and parses the Cloudflare trace fields (ip=, warp=, ...).
"""
from __future__ import annotations

import ipaddress
import re
import socket

from .checks import ProbeError, socks5_http_get

HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
PATH_RE = re.compile(r"^/[A-Za-z0-9/_.\-?=&]{0,200}$")


def _check_target(host: str, path: str) -> None:
    if not HOST_RE.match(host):
        raise ProbeError("invalid probe host")
    if not PATH_RE.match(path):
        raise ProbeError("invalid probe path")


def http_get_direct(host: str, path: str, timeout: float = 5.0) -> bytes:
    _check_target(host, path)
    request = (
        f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
        "User-Agent: proxy-status-gui\r\nConnection: close\r\n\r\n"
    ).encode("ascii")
    with socket.create_connection((host, 80), timeout=timeout) as s:
        s.sendall(request)
        data = bytearray()
        while len(data) < 65536:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    return bytes(data)


def trace_fields(raw: bytes) -> dict[str, str]:
    """Parse key=value lines from a 200 OK trace response."""
    head, sep, body = raw.partition(b"\r\n\r\n")
    is_200 = head.startswith(b"HTTP/1.1 200") or head.startswith(b"HTTP/1.0 200")
    if not sep or not is_200:
        raise ProbeError("trace endpoint did not return HTTP 200")
    fields: dict[str, str] = {}
    for line in body.decode("utf-8", "replace").splitlines():
        key, eq, value = line.partition("=")
        if eq and key.strip():
            fields[key.strip()] = value.strip()
    return fields


def exit_ip_from_trace(raw: bytes) -> str:
    ip = trace_fields(raw).get("ip", "")
    try:
        ipaddress.ip_address(ip)
    except ValueError as exc:
        raise ProbeError("no valid ip in trace") from exc
    return ip


def direct_exit_ip(host: str, path: str) -> str:
    return exit_ip_from_trace(http_get_direct(host, path))


def socks_exit_ip(proxy_port: int, host: str, path: str) -> str:
    return exit_ip_from_trace(socks5_http_get("127.0.0.1", proxy_port, host, path, timeout=6.0))


def ipv6_connects(timeout: float = 3.0) -> bool:
    """True if a public IPv6 address is reachable directly (a possible proxy bypass)."""
    try:
        with socket.create_connection(("2606:4700:4700::1111", 80), timeout=timeout):
            return True
    except OSError:
        return False
