"""The "Auto" route: the ticked routes in order, and whether Auto is the route in use (data/auto.json).

The core does the switching with a fallback group: it uses the first route that answers and goes
back when an earlier one recovers. DIRECT is never a member, so a failure cannot expose this PC's
own address. If nothing answers, traffic fails.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
from pathlib import Path

NAME = "Auto"
CHECK_URL = "https://www.gstatic.com/generate_204"
CHECK_EVERY_S = 30


def path_of(cfg) -> Path:
    return Path(cfg.data_dir) / "auto.json"


def load(cfg) -> dict:
    """{"routes": [names, preferred first], "on": bool}. A missing or damaged file means Auto is not set up."""
    try:
        data = json.loads(path_of(cfg).read_text(encoding="utf-8"))
        routes = [name for name in data["routes"] if isinstance(name, str) and name not in ("DIRECT", NAME)]
        return {"routes": list(dict.fromkeys(routes)), "on": data["on"] is True}
    except (OSError, ValueError, KeyError, TypeError):
        return {"routes": [], "on": False}


def save(cfg, routes: list[str], on: bool) -> None:
    path = path_of(cfg)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps({"routes": routes, "on": on}, indent=2) + "\n", encoding="utf-8")
    os.replace(temp, path)


def set_on(cfg, on: bool) -> None:
    data = load(cfg)
    if data["on"] != on:
        save(cfg, data["routes"], on)


# Safest first. Judged from what is saved, not measured: Doxy cannot prove what a server logs.
SAFETY = (
    ("safest", "Ends at Mullvad after your own hops (from your Mullvad label)."),
    ("good", "Straight to Mullvad. Your internet provider can see you use Mullvad."),
    ("fair", "Ends at Cloudflare WARP, which hides your address but is not a privacy VPN."),
    ("weak", "Ends at a single server. Whoever runs it sees your traffic and your address."),
    ("exposed", "May leave from your own home internet, so sites could see your address."),
)
_MULLVAD = re.compile(r"[a-z]{2}-[a-z]{3}-(wg|ovpn)-\d{3}", re.I)


def _at_home(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return False


def level(name: str, setup: dict, hop_data: dict) -> int:
    """Index into SAFETY for a route. A chain is judged by where its last hop ends."""
    for chain in setup.get("chains", []):
        if chain["name"] == name:
            name = chain["hops"][-1]
    hop = next((h for h in hop_data.get("hops", []) if h["name"] == name), None)
    node = hop or next((s for s in setup.get("servers", []) if s["name"] == name), None)
    if node is None:
        return len(SAFETY) - 1
    if hop and hop.get("mullvad_exit"):
        return 0
    if _MULLVAD.search(name):
        return 1
    if "warp" in name.lower():
        return 2
    return 4 if _at_home(str(node.get("server", ""))) else 3


def ranked(names: list[str], setup: dict, hop_data: dict) -> list[str]:
    return sorted(names, key=lambda name: level(name, setup, hop_data))


def suggested(names: list[str], setup: dict, hop_data: dict) -> list[str]:
    """The safest route first, then one backup. Weak and exposed routes are never suggested."""
    return [name for name in ranked(names, setup, hop_data) if level(name, setup, hop_data) <= 2][:2]


def group(routes: list[str], known: list[str]) -> dict | None:
    """The core's group, or None when fewer than two ticked routes still exist."""
    members = [name for name in dict.fromkeys(routes) if name in known and name != "DIRECT"]
    if len(members) < 2 or NAME.lower() in {name.lower() for name in known}:
        return None
    return {"name": NAME, "type": "fallback", "proxies": members, "url": CHECK_URL,
            "interval": CHECK_EVERY_S, "lazy": False}
