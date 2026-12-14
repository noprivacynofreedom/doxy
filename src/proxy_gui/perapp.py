"""Read-only view of which apps use the proxy and which go direct.

Method: an app with an established TCP connection to the Clash port is
"via proxy". An app listed in config `direct_apps` (games, Steam) is always
shown as direct. Any other app with outside connections is "direct or other",
because the app cannot tell whether Clash TUN or a system route is carrying it.
"""
from __future__ import annotations

from dataclasses import dataclass

from .audit import _split_addr


@dataclass(frozen=True)
class Conn:
    pid: int
    remote_addr: str
    remote_port: int


def parse_established(text: str) -> list[Conn]:
    out: list[Conn] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0] != "TCP" or parts[3].upper() != "ESTABLISHED" or not parts[4].isdigit():
            continue
        try:
            addr, port = _split_addr(parts[2])
        except ValueError:
            continue
        out.append(Conn(int(parts[4]), addr, port))
    return out


def programs_summary(conns: list[Conn], pid_names: dict[int, str], limit: int = 4) -> list[tuple[str, int]]:
    """Programs with open connections to the internet (not this PC, not the home network), busiest first."""
    import ipaddress
    counts: dict[str, int] = {}
    for c in conns:
        try:
            ip = ipaddress.ip_address(c.remote_addr)
        except ValueError:
            continue
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast:
            continue
        name = pid_names.get(c.pid) or f"pid {c.pid}"
        counts[name] = counts.get(name, 0) + 1
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0].lower()))[:limit]


def classify_apps(conns: list[Conn], pid_names: dict[int, str], clash_port: int,
                  direct_apps: list[str]) -> list[dict]:
    direct_set = {a.lower() for a in direct_apps}
    via: dict[str, int] = {}
    other: dict[str, int] = {}
    for c in conns:
        name = pid_names.get(c.pid, "unknown")
        if c.remote_addr in ("127.0.0.1", "::1") and c.remote_port == clash_port:
            via[name] = via.get(name, 0) + 1
        elif c.remote_addr not in ("127.0.0.1", "::1"):
            other[name] = other.get(name, 0) + 1

    rows = []
    for name in sorted(set(via) | set(other), key=str.lower):
        if name.lower() in direct_set:
            route, why = "direct", "Game or Steam app, kept direct on purpose."
        elif name in via:
            route, why = "via proxy", "Connected to the Clash port."
        else:
            route, why = "direct or other", "Has outside connections but does not use the Clash port. It may still be using a system route."
        rows.append({"app": name, "route": route, "connections": via.get(name, 0) + other.get(name, 0), "why": why})
    return rows
