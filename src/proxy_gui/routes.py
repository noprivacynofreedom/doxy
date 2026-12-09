"""Route chain: PC -> Pi direct (SSH SOCKS) -> Pi WARP -> optional Mullvad.

Each hop reports up / down / unknown and the exit IP it sees. Read-only.
Network calls are injected so tests run without a network.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Callable

from .checks import ProbeError
from .config import Config
from .probes import trace_fields


@dataclass
class Hop:
    id: str
    title: str
    status: str            # up | down | unknown
    exit_ip: str | None
    detail: str

    def to_dict(self) -> dict:
        return asdict(self)


def parse_mullvad_status(text: str | None) -> str:
    """Read the first line of `mullvad status`. Returns connected|disconnected|connecting|unknown."""
    if not text:
        return "unknown"
    first = next((line.strip().lower() for line in text.splitlines() if line.strip()), "")
    for word in ("connected", "disconnected", "connecting"):
        if first.startswith(word):
            return word
    return "unknown"


def _try(fn: Callable, default=None):
    try:
        return fn()
    except (ProbeError, OSError):
        return default


def build_route(cfg: Config,
                fetch_direct_ip: Callable[[], str],
                fetch_socks_ip: Callable[[int], str],
                fetch_warp_trace: Callable[[], bytes],
                mullvad_text: str | None,
                oracle_hop: Hop | None = None) -> dict:
    hops: list[Hop] = []

    direct_ip = _try(fetch_direct_ip)
    hops.append(Hop(
        "pc", "This PC (no proxy)", "up" if direct_ip else "unknown", direct_ip,
        "Your home internet address. Traffic sent without a proxy shows this.",
    ))

    chain_ok = True
    if cfg.has_pi:
        pi_ip = _try(lambda: fetch_socks_ip(cfg.socks_port))
        hops.append(Hop(
            "pi_direct", "Raspberry Pi via SSH tunnel", "up" if pi_ip else "down", pi_ip,
            "Traffic leaves through the Pi's own internet connection." if pi_ip
            else "The Pi route does not answer. Check the SSH tunnel.",
        ))

        warp_state, warp_ip = "unknown", None
        try:
            fields = trace_fields(fetch_warp_trace())
            warp_state = fields.get("warp", "unknown")
            warp_ip = fields.get("ip")
        except (ProbeError, OSError):
            pass
        warp_up = warp_state == "on"
        hops.append(Hop(
            "pi_warp", "Pi Cloudflare WARP", "up" if warp_up else "down",
            warp_ip if warp_up else None,
            "Traffic leaves through Cloudflare WARP on the Pi." if warp_up
            else f"WARP reports '{warp_state}'. Traffic is not using WARP.",
        ))
        chain_ok = warp_up

    if cfg.mullvad_enabled:
        m = parse_mullvad_status(mullvad_text)
        up = m == "connected"
        # When Mullvad is connected system-wide, the direct probe already exits through it.
        hops.append(Hop(
            "mullvad", "Mullvad (optional)", {"connected": "up", "disconnected": "down"}.get(m, "unknown"),
            direct_ip if up else None,
            f"Mullvad reports: {m}.",
        ))
        chain_ok = chain_ok and up

    if oracle_hop is not None:
        hops.append(oracle_hop)
        chain_ok = chain_ok and oracle_hop.status != "down"    # "not tested" does not fail the chain

    return {"hops": [h.to_dict() for h in hops], "chain_ok": chain_ok}
