"""Parse listening sockets and classify how far each one is reachable.

Scopes:
- localhost      : bound to 127.0.0.1 / ::1 only (fine)
- lan            : bound to a private LAN address (visible to the home network)
- all-interfaces : bound to 0.0.0.0 / :: (visible on every interface)
- external       : bound to a non-private address (visible beyond LAN)
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, asdict

LOCALHOST_NAMES = {"localhost"}
ALL_IFACE = {"0.0.0.0", "::", "[::]", "*"}


@dataclass(frozen=True)
class Listener:
    proto: str
    address: str
    port: int
    pid: int
    process: str = "unknown"

    def to_dict(self) -> dict:
        return asdict(self)


def classify_scope(address: str) -> str:
    addr = address.strip()
    if addr in ALL_IFACE:
        return "all-interfaces"
    if addr.lower() in LOCALHOST_NAMES:
        return "localhost"
    bare = addr[1:-1] if addr.startswith("[") and addr.endswith("]") else addr
    try:
        ip = ipaddress.ip_address(bare)
    except ValueError:
        return "external"
    if ip.is_loopback:
        return "localhost"
    if ip.is_private and not ip.is_link_local:
        return "lan"
    return "external"


def flag_for_scope(scope: str) -> bool:
    """True when the port is reachable beyond localhost and the LAN."""
    return scope in ("all-interfaces", "external")


def _split_addr(local: str) -> tuple[str, int]:
    host, _, port = local.rpartition(":")
    if not port.isdigit():
        raise ValueError(f"bad local address: {local!r}")
    return host, int(port)


def parse_netstat(text: str) -> list[Listener]:
    """Parse output of `netstat -ano -p TCP` and `netstat -ano -p UDP` (Windows)."""
    out: list[Listener] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[0] not in ("TCP", "UDP"):
            continue
        if parts[0] == "TCP":
            if len(parts) < 5 or parts[3].upper() != "LISTENING" or not parts[4].isdigit():
                continue
            pid = int(parts[4])
        else:
            if not parts[3].isdigit():
                continue
            pid = int(parts[3])
        try:
            host, port = _split_addr(parts[1])
        except ValueError:
            continue
        out.append(Listener(parts[0], host, port, pid))
    return out


def attach_process_names(listeners: list[Listener], pid_to_name: dict[int, str]) -> list[Listener]:
    return [
        Listener(l.proto, l.address, l.port, l.pid, pid_to_name.get(l.pid, "unknown"))
        for l in listeners
    ]


def build_report(listeners: list[Listener]) -> list[dict]:
    rows = []
    seen = set()
    for l in sorted(listeners, key=lambda x: (x.port, x.proto, x.address)):
        key = (l.proto, l.address, l.port, l.pid)
        if key in seen:
            continue
        seen.add(key)
        scope = classify_scope(l.address)
        row = l.to_dict()
        row["scope"] = scope
        row["flagged"] = flag_for_scope(scope)
        row["note"] = (
            "Reachable from other devices on your network or beyond. Check whether this service needs that."
            if flag_for_scope(scope)
            else "Only this PC can reach this port."
        )
        rows.append(row)
    return rows
