"""Addresses on the map, shown only on request. Pure functions plus one local lookup.

They are shown above each device while the toggle is on, hide again by themselves, and are never saved or logged.
"""
from __future__ import annotations

import dataclasses
import socket

SHOW_FOR_S = 60.0
TUN_ADDRESS = "198.18.0.1"


def local_ip(make=socket.socket) -> str:
    """This PC's address on the local network. A UDP connect sends nothing; it only picks the route."""
    try:
        with make(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("192.0.2.1", 9))
            return sock.getsockname()[0]
    except OSError:
        return ""


def address_map(*, pc: str, core_port: int, hops: list[tuple], exit_ip: str) -> dict[str, str]:
    """Node key -> address text. `hops` is [(host, port text, optional real address behind it)] per route step;
    an empty host means unknown. A local forward shows the machine it really leads to."""
    found = {"pc": pc, "tun": TUN_ADDRESS, "core": f"127.0.0.1:{core_port}",
             "net": exit_ip}
    for index, (host, port, *via) in enumerate(hops):
        text = f"{host}:{port}" if host and port else host
        behind = via[0] if via else ""
        found[f"hop{index}"] = text + "\n> " + behind if text and behind else text
    return {key: text for key, text in found.items() if text}


def apply(nodes: list, found: dict[str, str]) -> list:
    """The same nodes, with an address line added under each title. An unknown address says so."""
    out = []
    for node in nodes:
        text = found.get(node.key)
        if text is None and node.kind in ("pc", "tun", "core", "hop", "net"):
            text = "address not known"
        out.append(dataclasses.replace(node, value=f"{node.value}\n{text}".strip()) if text else node)
    return out


def time_left(until: float, now: float) -> float:
    return max(0.0, until - now)
