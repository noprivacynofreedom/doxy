"""The setup edited in the window: servers, multihop chains, active route and direct rules.

Saved as routing.json in the data folder. When it exists, the core is built from it
and no Clash profile is needed. Server passwords are not supported, so this file
holds no secrets.
"""
from __future__ import annotations

import copy
import ipaddress
import json
import os
import re
from pathlib import Path

from . import autoroute, wireguard
from .config import Config

TYPES = ("socks5", "http")          # typed in by hand; wireguard comes from a .conf file
RULE_KINDS = ("PROCESS-NAME", "DOMAIN-SUFFIX", "IP-CIDR")
MAX_HOPS = 5
# what machine a server is, for its picture on the map only; Doxy cannot detect this and never guesses
MACHINES = {"": "Not set", "homerelay": "home relay device", "rdp": "Windows PC (Remote Desktop)", "server": "Server",
            "cloud": "Cloud (for example WARP)"}
RESERVED = {"ROUTE", "DIRECT", "REJECT", "GLOBAL", "PASS", "COMPATIBLE"}
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,31}")
_HOST = re.compile(r"(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*")
_RULE_VALUE = re.compile(r"[^,\r\n\t\"'#]{1,200}")


def setup_path(cfg: Config) -> Path:
    return Path(cfg.data_dir) / "routing.json"


def _check_name(name, seen: set[str]) -> None:
    if not isinstance(name, str) or not _NAME.fullmatch(name) or name.upper() in RESERVED:
        raise ValueError(f"Not a usable name: {name!r}. Use up to 32 letters, numbers, spaces, . _ -")
    if name.lower() in seen:
        raise ValueError(f"The name {name!r} is used twice.")
    seen.add(name.lower())


def _check_host(host) -> None:
    if isinstance(host, str):
        try:
            ipaddress.ip_address(host)
            return
        except ValueError:
            # All digits and dots means a mistyped IP address, not a host name.
            if _HOST.fullmatch(host) and not re.fullmatch(r"[0-9.]+", host):
                return
    raise ValueError(f"Not a valid server address: {host!r}")


def check_rule(rule) -> None:
    kind, _, value = str(rule).partition(",")
    if kind not in RULE_KINDS or not _RULE_VALUE.fullmatch(value):
        raise ValueError(f"Not a valid direct rule: {rule!r}")
    if kind == "IP-CIDR":
        if "/" not in value:
            raise ValueError("An address range needs a /, for example 192.168.1.0/24")
        ipaddress.ip_network(value, strict=False)


def _for_core(server: dict) -> dict:
    """A saved server without the parts that are only for Doxy's screen."""
    return {key: value for key, value in server.items() if key != "icon"}


def validate(data: dict) -> dict:
    seen: set[str] = set()
    for s in data["servers"]:
        if s.get("icon", "") not in MACHINES:
            raise ValueError(f"Unknown machine kind: {s.get('icon')!r}")
        if s.get("type") == "wireguard":
            wireguard.check(_for_core(s))
        elif set(_for_core(s)) != {"name", "type", "server", "port"}:
            raise ValueError("A server needs exactly: name, type, server, port.")
        elif s["type"] not in TYPES:
            raise ValueError(f"Server type must be one of: {', '.join(TYPES)}")
        _check_name(s["name"], seen)
        _check_host(s["server"])
        if type(s["port"]) is not int or not 1 <= s["port"] <= 65535:
            raise ValueError("Port must be a number from 1 to 65535.")
    servers = {s["name"] for s in data["servers"]}
    for c in data["chains"]:
        _check_name(c["name"], seen)
        hops = c["hops"]
        if not 2 <= len(hops) <= MAX_HOPS or len(set(hops)) != len(hops) or not set(hops) <= servers:
            raise ValueError(f"A chain needs 2 to {MAX_HOPS} different servers from your list.")
    if data["active"] != "DIRECT" and data["active"] not in servers | {c["name"] for c in data["chains"]}:
        raise ValueError(f"The route in use, {data['active']!r}, is not in your list.")
    for rule in data["direct_rules"]:
        check_rule(rule)
    targets = servers | {c["name"] for c in data["chains"]}
    for entry in data.get("route_rules", []):
        if set(entry) != {"match", "via"} or entry["via"] not in targets:
            raise ValueError(f"A route rule must point at a server or chain in your list: {entry!r}")
        check_rule(entry["match"])
    if not isinstance(data.get("block_plain_http", False), bool):
        raise ValueError("block_plain_http must be true or false")
    return data


def _repoint(data: dict, old: str, new: str) -> None:
    for entry in data.get("route_rules", []):
        if entry["via"] == old:
            entry["via"] = new


def _refuse_if_routed(data: dict, name: str) -> None:
    if any(entry["via"] == name for entry in data.get("route_rules", [])):
        raise ValueError(f"{name} is used by a route rule. Remove that rule first.")


def load(path: Path) -> dict:
    return validate(json.loads(Path(path).read_text(encoding="utf-8")))


def save(path: Path, data: dict) -> None:
    """Validate, then replace the file in one step so a bad edit cannot corrupt it."""
    validate(data)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    if os.name != "nt":
        os.chmod(temp, 0o600)   # it can hold keys
    os.replace(temp, path)


def first_setup(cfg: Config) -> dict:
    """Starting point: any existing direct rules, plus (with homerelay_host set) the two local ports of the SSH tunnel."""
    rules: list[str] = []
    if cfg.rules_path and Path(cfg.rules_path).is_file():
        from .core import extract_prepend_rules
        for line in extract_prepend_rules(Path(cfg.rules_path).read_text(encoding="utf-8", errors="replace")):
            parts = line.split(",")
            if (len(parts) >= 3 and parts[2] == "DIRECT" and parts[0] in RULE_KINDS
                    and parts[1] != "127.0.0.0/8"):  # always added by build_core_config
                rules.append(f"{parts[0]},{parts[1]}")
    if not cfg.has_homerelay:
        return validate({"servers": [], "chains": [], "active": "DIRECT", "direct_rules": rules})
    servers = [
        {"name": "HOME-DIRECT", "type": "socks5", "server": "127.0.0.1", "port": cfg.socks_port},
        {"name": "HOME-WARP", "type": "socks5", "server": "127.0.0.1", "port": cfg.warp_forward_port},
    ]
    active = cfg.route_choice if cfg.route_choice in ("HOME-DIRECT", "HOME-WARP", "DIRECT") else "HOME-WARP"
    return validate({"servers": servers, "chains": [], "active": active, "direct_rules": rules})


def put_server(data: dict, server: dict, old_name: str = "") -> dict:
    """Add a server, or replace `old_name`. A rename follows into chains and the active route."""
    out = copy.deepcopy(data)
    names = [s["name"] for s in out["servers"]]
    if old_name:
        out["servers"][names.index(old_name)] = server
        for chain in out["chains"]:
            chain["hops"] = [server["name"] if h == old_name else h for h in chain["hops"]]
        if out["active"] == old_name:
            out["active"] = server["name"]
        _repoint(out, old_name, server["name"])
    else:
        out["servers"].append(server)
    return validate(out)


def remove_server(data: dict, name: str) -> dict:
    used = [c["name"] for c in data["chains"] if name in c["hops"]]
    if used:
        raise ValueError(f"{name} is a hop in: {', '.join(used)}. Change or remove that chain first.")
    if data["active"] == name:
        raise ValueError(f"{name} is the route in use. Pick another route first.")
    _refuse_if_routed(data, name)
    out = copy.deepcopy(data)
    out["servers"] = [s for s in out["servers"] if s["name"] != name]
    return validate(out)


def put_chain(data: dict, chain: dict, old_name: str = "") -> dict:
    out = copy.deepcopy(data)
    if old_name:
        index = [c["name"] for c in out["chains"]].index(old_name)
        out["chains"][index] = chain
        if out["active"] == old_name:
            out["active"] = chain["name"]
        _repoint(out, old_name, chain["name"])
    else:
        out["chains"].append(chain)
    return validate(out)


def remove_chain(data: dict, name: str) -> dict:
    if data["active"] == name:
        raise ValueError(f"{name} is the route in use. Pick another route first.")
    _refuse_if_routed(data, name)
    out = copy.deepcopy(data)
    out["chains"] = [c for c in out["chains"] if c["name"] != name]
    return validate(out)


def chain_warnings(data: dict, hops: list[str]) -> list[str]:
    """A later hop's address is reached from the hop before it, not from this PC."""
    servers = {s["name"]: s for s in data["servers"]}
    notes = []
    for number, name in enumerate(hops[1:], start=2):
        before = servers[hops[number - 2]]
        if servers[name]["type"] == "wireguard" and before["type"] in ("socks5", "http"):
            notes.append(f"Hop {number} ({name}) is WireGuard, which needs UDP. Hop {number - 1} "
                         f"({before['name']}) is {before['type']}: an SSH tunnel and HTTP proxies do not "
                         "carry UDP, so this chain will probably not connect. Put WireGuard first instead.")
        host = servers[name]["server"]
        try:
            local = ipaddress.ip_address(host).is_private
        except ValueError:
            local = host.lower() == "localhost"
        if local:
            notes.append(f"Hop {number} ({name}) uses {host}. That address is looked up from hop "
                         f"{number - 1}'s side, not from this PC, so this chain may not connect.")
    return notes


def build_core_config(data: dict, port: int, controller: tuple[int, str] | None = None,
                      unprotect=None, extra: list[dict] | None = None, active: str = "",
                      auto: dict | None = None) -> str:
    """The full core config as JSON, which the core reads as YAML. Local-only listener.
    `extra` are ready proxies from the hop manager (profiles.json); `active` may name one of them."""
    validate(data)
    extra = extra or []
    taken = {s["name"].lower() for s in data["servers"]} | {c["name"].lower() for c in data["chains"]}
    clash = [p["name"] for p in extra if p["name"].lower() in taken]
    if clash:
        raise ValueError(f"The hop name {clash[0]!r} is already used in the route setup. Rename one of them.")
    servers = {s["name"]: wireguard.core_proxy(s, unprotect) if s["type"] == "wireguard" else _for_core(s)
               for s in data["servers"]}
    proxies = [dict(servers[s["name"]]) for s in data["servers"]]
    for chain in data["chains"]:
        previous = chain["hops"][0]
        for number, hop in enumerate(chain["hops"][1:], start=2):
            name = chain["name"] if number == len(chain["hops"]) else f"{chain['name']} (hop {number})"
            proxies.append({**servers[hop], "name": name, "dialer-proxy": previous})
            previous = name
    proxies += extra
    known = {p["name"] for p in proxies}
    for p in extra:
        if p.get("dialer-proxy") and p["dialer-proxy"] not in known:
            raise ValueError(f"{p['name']} chains through {p['dialer-proxy']!r}, which is not a hop or a server "
                             "in your route setup.")
    rules = ["IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",  # this PC's own services never leave it
             "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve"]  # link-local cannot be reached through a hop
    def line(match: str, target: str) -> str:
        return f"{match},{target}" + (",no-resolve" if match.startswith("IP-CIDR,") else "")

    rules += [line(rule, "DIRECT") for rule in data["direct_rules"]]
    if data.get("block_plain_http"):
        rules.append("DST-PORT,80,REJECT")  # after direct rules, before anything that uses a proxy
    rules += [line(entry["match"], entry["via"]) for entry in data.get("route_rules", [])]
    rules.append("MATCH,ROUTE")
    # One selector, so the route can be switched live. The route in use is listed first.
    choices = ["DIRECT"] + [s["name"] for s in data["servers"]] + [c["name"] for c in data["chains"]]
    choices += [p["name"] for p in extra]
    first = active or data["active"]
    if first not in choices:        # the chosen route is switched off or gone: block, never fall back to another
        choices.append("REJECT")
        first = "REJECT"
    backup = autoroute.group(auto["routes"], choices) if auto else None
    if backup:
        choices.append(backup["name"])
        if auto["on"]:
            first = backup["name"]
    choices.sort(key=lambda name: name != first)
    config = {
        "mixed-port": port, "bind-address": "127.0.0.1", "allow-lan": False,
        "mode": "rule", "log-level": "info", "tun": {"enable": False},
        "profile": {"store-selected": False},
        "proxies": proxies,
        "proxy-groups": [{"name": "ROUTE", "type": "select", "proxies": choices}] + ([backup] if backup else []),
        "rules": rules,
    }
    if controller:
        config["external-controller"] = f"127.0.0.1:{controller[0]}"
        config["secret"] = controller[1]
    return json.dumps(config, indent=2)
