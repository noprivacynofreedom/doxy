"""Live status checks. Each check returns a CheckResult.

Checks take injected facts (SystemFacts) and an optional WARP fetcher so the
tests can run without ssh.exe, Clash, or the Pi.
"""
from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, asdict
from typing import Callable

from .config import Config
from .system import SSH, SystemFacts, OS


class ProbeError(Exception):
    """A network probe failed in a way the user should see as a plain message."""


@dataclass
class CheckResult:
    id: str
    title: str
    ok: bool
    detail: str
    explanation: str = ""   # one plain sentence, shown only when failing
    action: str | None = None  # id of a recovery action in actions.py

    def to_dict(self) -> dict:
        return asdict(self)


# ---------- low-level probes ----------

def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ProbeError("connection closed early")
        buf += chunk
    return buf


def socks5_http_get(proxy_host: str, proxy_port: int, target_host: str, path: str,
                    timeout: float = 8.0) -> bytes:
    """Send one plain HTTP GET through a SOCKS5 proxy (no auth). Returns raw response bytes."""
    if not target_host.replace(".", "").replace("-", "").isalnum() or len(target_host) > 253:
        raise ProbeError("invalid probe host")
    if not path.startswith("/") or any(c in path for c in " \r\n"):
        raise ProbeError("invalid probe path")
    host_b = target_host.encode("ascii")
    with socket.create_connection((proxy_host, proxy_port), timeout=timeout) as s:
        s.sendall(b"\x05\x01\x00")
        if _recv_exact(s, 2) != b"\x05\x00":
            raise ProbeError("SOCKS5 proxy refused the connection")
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + struct.pack(">H", 80))
        head = _recv_exact(s, 4)
        if head[1] != 0:
            raise ProbeError(f"SOCKS5 connect to {target_host} failed (code {head[1]})")
        atyp = head[3]
        if atyp == 1:
            _recv_exact(s, 6)
        elif atyp == 4:
            _recv_exact(s, 18)
        elif atyp == 3:
            _recv_exact(s, _recv_exact(s, 1)[0] + 2)
        else:
            raise ProbeError("unexpected SOCKS5 reply")
        request = (
            f"GET {path} HTTP/1.1\r\nHost: {target_host}\r\n"
            "User-Agent: proxy-status-gui\r\nConnection: close\r\n\r\n"
        ).encode("ascii")
        s.sendall(request)
        data = bytearray()
        while len(data) < 65536:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        return bytes(data)


def parse_trace_warp(raw: bytes) -> str:
    """Return 'on', 'off', 'plus' or raise ProbeError from a cdn-cgi/trace HTTP response."""
    head, sep, body = raw.partition(b"\r\n\r\n")
    is_200 = head.startswith(b"HTTP/1.1 200") or head.startswith(b"HTTP/1.0 200")
    if not sep or not is_200:
        raise ProbeError("trace endpoint did not return HTTP 200")
    for line in body.decode("utf-8", "replace").splitlines():
        key, _, value = line.partition("=")
        if key.strip() == "warp":
            value = value.strip().lower()
            if value in ("on", "off", "plus"):
                return value
            raise ProbeError("unknown warp value in trace")
    raise ProbeError("no warp= line in trace")


# ---------- checks ----------

def check_ssh_tunnel(cfg: Config, facts: SystemFacts) -> CheckResult:
    listeners = facts.listeners()
    owners = {
        (l.address, l.port): l.process.lower()
        for l in listeners if l.proto == "TCP"
    }
    socks_owner = owners.get(("127.0.0.1", cfg.socks_port), "")
    fwd_owner = owners.get(("127.0.0.1", cfg.warp_forward_port), "")
    ok = socks_owner == SSH and fwd_owner == SSH
    detail = (
        f"127.0.0.1:{cfg.socks_port} owner={socks_owner or 'none'}; "
        f"127.0.0.1:{cfg.warp_forward_port} owner={fwd_owner or 'none'}"
    )
    return CheckResult(
        id="ssh_tunnel",
        title="SSH tunnel to Raspberry Pi",
        ok=ok,
        detail=detail,
        explanation=(
            "The SSH tunnel to your Raspberry Pi is not running, so traffic cannot leave through the Pi."
            if not ok else ""
        ),
        action=None if ok else "start_ssh_tunnel",
    )


def check_warp_route(cfg: Config, fetch_trace: Callable[[], bytes]) -> CheckResult:
    try:
        state = parse_trace_warp(fetch_trace())
        ok = state == "on"
        detail = f"cloudflare trace says warp={state}"
    except (ProbeError, OSError) as exc:
        ok = False
        detail = f"probe failed: {exc}"
    return CheckResult(
        id="warp_route",
        title="Pi Cloudflare WARP route",
        ok=ok,
        detail=detail,
        explanation=(
            "Traffic through the Pi is not using Cloudflare WARP, so it may be stopped or unreachable on the Pi."
            if not ok else ""
        ),
        action=None if ok else "guide_pi_warp",
    )


def check_clash_port(cfg: Config, facts: SystemFacts) -> CheckResult:
    ok = facts.tcp_open("127.0.0.1", cfg.clash_mixed_port)
    return CheckResult(
        id="clash_port",
        title=f"Clash Verge mixed port 127.0.0.1:{cfg.clash_mixed_port}",
        ok=ok,
        detail="port accepts connections" if ok else "nothing is listening",
        explanation=(
            "Clash Verge is not listening on its proxy port, so apps set to use it cannot connect."
            if not ok else ""
        ),
        action=None if ok else "launch_clash_gui",
    )


def check_clash_service(cfg: Config, facts: SystemFacts) -> CheckResult:
    states = {name: facts.service_state(name) for name in cfg.clash_service_names}
    running = [n for n, s in states.items() if s == "RUNNING"]
    installed = [n for n, s in states.items() if s is not None]
    ok = bool(running)
    if ok:
        detail = f"running: {running[0]}"
    elif installed:
        detail = "installed but not running: " + ", ".join(f"{n}={s}" for n, s in states.items() if s)
    else:
        detail = "service not installed"
    return CheckResult(
        id="clash_service",
        title=f"Clash Verge {OS} service",
        ok=ok,
        detail=detail,
        explanation=(
            f"The Clash Verge {OS} service is not running, so Clash cannot start its core with the rights it needs."
            if not ok else ""
        ),
        action=None if ok else "guide_clash_service",
    )


def check_clash_core(cfg: Config, facts: SystemFacts) -> CheckResult:
    images = {i.lower() for i in cfg.clash_core_images}
    found = sorted(images & facts.running_images())
    ok = bool(found)
    return CheckResult(
        id="clash_core",
        title="Clash core process (mihomo)",
        ok=ok,
        detail=f"running: {found[0]}" if ok else "no mihomo core process found",
        explanation=(
            "The Clash core process is not running, so no traffic can be routed through Clash."
            if not ok else ""
        ),
        action=None if ok else "launch_clash_gui",
    )


def check_system_proxy(cfg: Config, facts: SystemFacts) -> CheckResult:
    enabled, server = facts.system_proxy()
    expected = f"127.0.0.1:{cfg.clash_mixed_port}"
    ok = enabled and server.strip().lower() == expected
    if ok:
        detail = f"enabled, points to {server}"
    else:
        detail = f"enabled={enabled}, server='{server or 'none'}'"
    return CheckResult(
        id="system_proxy",
        title=f"{OS} system proxy",
        ok=ok,
        detail=detail,
        explanation=(
            f"{OS} is not sending web traffic to Clash, so most apps bypass the proxy."
            if not ok else ""
        ),
        action=None if ok else "set_system_proxy_clash",
    )


def run_all_checks(cfg: Config, facts: SystemFacts, fetch_trace: Callable[[], bytes]) -> list[CheckResult]:
    pi = [check_ssh_tunnel(cfg, facts), check_warp_route(cfg, fetch_trace)] if cfg.has_pi else []
    return [
        *pi,
        check_clash_port(cfg, facts),
        check_clash_service(cfg, facts),
        check_clash_core(cfg, facts),
        check_system_proxy(cfg, facts),
    ]


def default_trace_fetcher(cfg: Config) -> Callable[[], bytes]:
    def fetch() -> bytes:
        return socks5_http_get(
            "127.0.0.1", cfg.warp_forward_port, cfg.warp_probe_host, cfg.warp_probe_path
        )
    return fetch
