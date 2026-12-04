"""One switch for how this PC connects: Proxy only, VPN only, VPN + Proxy, or Off.

"Proxy" means Doxy's core is running and the Windows system proxy points at it.
The plan and the current state are pure functions, so both can be tested.
"""
from __future__ import annotations

from .system import OS

MODES = {"proxy": "Proxy only", "vpn": "VPN only", "both": "Stacked", "off": "Off"}

ABOUT = {
    "proxy": f"Apps that use the {OS} proxy go through Doxy and your route. The VPN is off.",
    "vpn": f"The {OS} proxy is off, so this PC's traffic goes through the VPN. Doxy's route is not used.",
    "both": "Stacked: the VPN and your proxy route run together as one line, This PC > your route > VPN "
            f"> internet. Apps that use the {OS} proxy follow that line; the PC's VPN covers everything else.",
    "off": "Neither. This PC connects normally.",
}

STEP_WORDS = {
    "core_start": "Start Doxy's core",
    "proxy_on": f"Turn the {OS} system proxy on (pointing at Doxy)",
    "proxy_off": f"Turn the {OS} system proxy off",
    "vpn_connect": "Connect the VPN",
    "vpn_disconnect": "Disconnect the VPN",
}


def current(core_running: bool, proxy_ours: bool, vpn_status: str | None) -> str:
    """The mode really in effect now. "" while it cannot be told."""
    if vpn_status not in ("connected", "disconnected"):
        return ""
    proxied = core_running and proxy_ours
    if vpn_status == "connected":
        return "both" if proxied else "vpn"
    return "proxy" if proxied else "off"


def plan(mode: str, core_running: bool, proxy_ours: bool, vpn_status: str | None) -> list[str]:
    """Steps to reach `mode`. Each new protection comes up before an old one is taken away."""
    if mode not in MODES:
        raise ValueError(f"unknown mode: {mode}")
    wants_proxy = mode in ("proxy", "both")
    wants_vpn = mode in ("vpn", "both")
    connected = vpn_status == "connected"
    steps = []
    if wants_proxy and not core_running:
        steps.append("core_start")
    if wants_vpn and not connected:
        steps.append("vpn_connect")
    if wants_proxy and not proxy_ours:
        steps.append("proxy_on")
    if not wants_proxy and proxy_ours:
        steps.append("proxy_off")
    if not wants_vpn and vpn_status != "disconnected":
        steps.append("vpn_disconnect")
    return steps


def run(steps: list[str], do) -> tuple[bool, str]:
    """Run the steps in order. `do(step)` returns (ok, message). Stops at the first failure."""
    done = []
    for step in steps:
        ok, message = do(step)
        if not ok:
            said = f" Done before that: {', '.join(done)}." if done else " Nothing else was changed."
            return False, f"Stopped at '{STEP_WORDS[step]}': {message}{said}"
        done.append(STEP_WORDS[step])
    return True, ""
