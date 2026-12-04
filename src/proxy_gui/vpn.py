"""Read and change the VPN on this PC through its own command-line tool (`mullvad`).

Only the commands built by `command()` can run: fixed argument lists, values checked,
never through a shell. Account, key and reset commands do not exist here.
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

from .system import CREATE_NO_WINDOW

TOOL = "mullvad"
ON_OFF = ("on", "off")
BLOCKERS = ("ads", "trackers", "malware", "adult-content", "gambling", "social-media")
_COUNTRY = re.compile(r"[a-z]{2}|any")
_CITY = re.compile(r"[a-z]{3}")

# name -> argv after the tool, with {} where the checked value goes
SIMPLE = {"connect": ["connect"], "disconnect": ["disconnect"], "reconnect": ["reconnect"]}
SWITCHES = {"multihop": (["relay", "set", "multihop"], ON_OFF),
            "lockdown": (["lockdown-mode", "set"], ON_OFF),
            "autoconnect": (["auto-connect", "set"], ON_OFF),
            "lan": (["lan", "set"], ("allow", "block")),
            "quantum": (["tunnel", "set", "quantum-resistant"], ON_OFF),
            "daita": (["tunnel", "set", "daita"], ON_OFF),
            "split": (["split-tunnel", "set"], ON_OFF)}


def command(action: str, *values) -> list[str]:
    """The argument list for one change. Raises ValueError for anything unexpected."""
    if action in SIMPLE and not values:
        return [TOOL, *SIMPLE[action]]
    if action in SWITCHES and len(values) == 1 and values[0] in SWITCHES[action][1]:
        return [TOOL, *SWITCHES[action][0], values[0]]
    if action in ("exit-location", "entry-location") and len(values) in (1, 2):
        if not _COUNTRY.fullmatch(values[0]) or (len(values) == 2 and not _CITY.fullmatch(values[1])):
            raise ValueError("not a location code")
        base = ["relay", "set", "location"] if action == "exit-location" else ["relay", "set", "entry", "location"]
        return [TOOL, *base, *values]
    if action == "dns-block" and all(v in BLOCKERS for v in values):
        return [TOOL, "dns", "set", "default", *[f"--block-{v}" for v in values]]
    if action in ("split-add", "split-remove") and len(values) == 1:
        path = values[0]
        if not path.lower().endswith(".exe") or any(c in path for c in '\r\n"'):
            raise ValueError("choose a program (.exe) file")
        if action == "split-add" and not Path(path).is_file():
            raise ValueError("that program file does not exist")
        return [TOOL, "split-tunnel", "app", action.split("-")[1], path]
    raise ValueError(f"unknown VPN change: {action}")


def run(argv: list[str], runner=subprocess.run) -> tuple[bool, str]:
    try:
        result = runner(argv, capture_output=True, text=True, encoding="utf-8", errors="replace",
                        timeout=40, shell=False, creationflags=CREATE_NO_WINDOW)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, type(exc).__name__
    return result.returncode == 0, (result.stdout or "") + (result.stderr or "")


def fields(text: str) -> dict[str, str]:
    """Lines of "Name: value" as a dictionary with lower-case names."""
    out = {}
    for line in text.splitlines():
        name, colon, value = line.partition(":")
        if colon and name.strip():
            out[name.strip().lower()] = value.strip()
    return out


def parse_relays(text: str) -> dict:
    """{country: {"name": str, "cities": {city: {"name": str, "hosts": [str], "ips": {host: str}}}}}"""
    countries: dict = {}
    country = city = None
    for line in text.splitlines():
        top = re.fullmatch(r"(\S.*?) \(([a-z]{2})\)\s*", line)
        mid = re.match(r"\s+(\S.*?) \(([a-z]{3})\) @", line)
        host = re.match(r"\s+([a-z]{2}-[a-z]{3}-\S+) \(([0-9.]*)", line)
        if top:
            country = countries[top.group(2)] = {"name": top.group(1), "cities": {}}
            city = None
        elif mid and country is not None:
            city = country["cities"][mid.group(2)] = {"name": mid.group(1), "hosts": [], "ips": {}}
        elif host and city is not None:
            city["hosts"].append(host.group(1))
            city["ips"][host.group(1)] = host.group(2)
    return countries


def hops(state: dict) -> list[tuple[str, str]]:
    """The VPN servers in use as (name, server address), entry first. Unreported parts stay empty.

    The status line reads "exit" or "exit via entry". Addresses come from the VPN's own server list.
    """
    relay = state.get("relay", "")
    names = re.findall(r"\b[a-z]{2}-[a-z]{3}-[a-z0-9-]+\b", relay)
    if not names:
        return []
    addresses = {host: ip for country in state.get("countries", {}).values()
                 for city in country["cities"].values() for host, ip in city.get("ips", {}).items()}
    exit_server = (names[0], addresses.get(names[0], ""))
    if " via " in relay and len(names) > 1:
        return [(names[1], addresses.get(names[1], "")), exit_server]
    return [("", ""), exit_server] if state.get("multihop") == "on" else [exit_server]


def _location(text: str) -> tuple[str, str]:
    """"country no" or "city osl, no" -> (country, city)."""
    codes = re.findall(r"\b[a-z]{2,3}\b", text.replace("country", " ").replace("city", " "))
    country = next((c for c in codes if len(c) == 2), "")
    city = next((c for c in codes if len(c) == 3 and c != "any"), "")
    return country, city


def read_state(runner=subprocess.run, relays: dict | None = None) -> dict:
    """Everything the VPN tab shows. Read-only commands."""
    def ask(*args) -> str:
        ok, text = run([TOOL, *args], runner)
        return text if ok else ""

    status_text = ask("status")
    first = next((l.strip() for l in status_text.splitlines() if l.strip()), "")
    relay, tunnel, dns = fields(ask("relay", "get")), fields(ask("tunnel", "get")), fields(ask("dns", "get"))
    split_text = ask("split-tunnel", "get")
    last = lambda text: text.strip().rsplit(" ", 1)[-1].lower() if text.strip() else ""
    truthy = lambda value: "on" if value.split()[:1] and value.split()[0].lower() in ("on", "true") else (
        "off" if value else "")
    return {
        "available": bool(status_text),
        "status": first.split()[0].lower() if first else "unknown",
        "where": fields(status_text).get("visible location", "").split(". IPv")[0],
        "relay": fields(status_text).get("relay", ""),
        "exit": _location(relay.get("location", "")),
        "entry": _location(relay.get("multihop entry", "")),
        "multihop": "on" if relay.get("multihop state", "").lower() == "enabled" else "off",
        "lan": last(ask("lan", "get")),
        "lockdown": last(ask("lockdown-mode", "get")),
        "autoconnect": last(ask("auto-connect", "get")),
        "quantum": truthy(tunnel.get("quantum resistance", "")),
        "daita": truthy(tunnel.get("daita", "")),
        "custom_dns": dns.get("custom dns", "") == "yes",
        "blockers": [b for b in BLOCKERS if dns.get("block " + b.replace("-", " "), "") == "true"],
        "split": "on" if "state: on" in split_text.lower() else ("off" if split_text else ""),
        "split_apps": [l.strip() for l in split_text.splitlines() if l.strip().lower().endswith(".exe")],
        "countries": relays if relays else parse_relays(ask("relay", "list")),
    }
