"""Proof for the Oracle relay step: what the exit IP seen through the relay must show.

Pure rules, no network. The caller measures the exit IP through the relay (when the relay hop is on) and passes it in.
Nothing here claims more than the measurement shows: it can prove the relay is not in the path or that the exit is
not Oracle's own address, but it cannot prove the address belongs to Mullvad. That needs a Mullvad lookup, which
this module does not make.
"""
from __future__ import annotations

from . import hops
from .routes import Hop


def relay_facts(cfg) -> tuple[bool, str, bool]:
    """(relay_on, oracle_ip, route_is_relay) from profiles.json, for the hop named in config (oracle_relay_hop).
    Not named, missing, or disabled gives (False, "", False)."""
    name = getattr(cfg, "oracle_relay_hop", "")
    if not name:
        return False, "", False
    try:
        data = hops.load(hops.path_of(cfg))
    except (OSError, ValueError, KeyError, TypeError):
        return False, "", False
    hop = next((h for h in data["hops"] if h["name"] == name), None)
    if hop is None or not hop["enabled"]:
        return False, "", False
    return True, hop["server"], data.get("active") == name


def oracle_step(exit_ip: str | None, oracle_ip: str, home_ip: str | None, relay_on: bool) -> Hop:
    """One row for the Hop test: Oracle relay -> exit. status is up, down or unknown."""
    title = "Oracle relay → exit"
    if not relay_on:
        return Hop("oracle_exit", title, "unknown", None,
                   "Not tested: the Oracle relay hop is off or not named in your settings.")
    if not exit_ip:
        return Hop("oracle_exit", title, "unknown", None,
                   "Not tested: no exit address has been measured through the Oracle relay yet.")
    if exit_ip == oracle_ip:
        return Hop("oracle_exit", title, "down", exit_ip,
                   "The exit is Oracle's own address, so the Mullvad leg is not being used.")
    if home_ip and exit_ip == home_ip:
        return Hop("oracle_exit", title, "down", exit_ip,
                   "The exit is your home address, so the relay is not in the path.")
    return Hop("oracle_exit", title, "up", exit_ip,
               "The exit is neither Oracle's nor your home address. Mullvad itself is not checked by this test.")
