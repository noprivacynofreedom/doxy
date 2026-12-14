"""The hop chain manager's data: hops saved in profiles.json and compiled into core proxies.

A hop is one node (Shadowsocks, WireGuard, SOCKS5, SSH, or V2Ray VMess/VLESS). "detour" names the hop this one is reached through, so one
tunnel nests inside another: PC > detour > hop. Keys and passwords are sealed with Windows data protection before they
are stored. Nothing here puts a secret in an error message, in describe() or in redacted().
"""
from __future__ import annotations

import copy
import ipaddress
import json
import os
import re
import subprocess
import sys
import uuid
from pathlib import Path

from . import routing, wireguard
from .config import Config

PROTOCOLS = ("shadowsocks", "vmess", "vless", "wireguard", "socks5", "ssh")
LABELS = {"shadowsocks": "Shadowsocks", "wireguard": "WireGuard", "socks5": "SOCKS5", "ssh": "SSH",
          "vmess": "V2Ray (VMess)", "vless": "V2Ray (VLESS)"}
CIPHERS = ("2022-blake3-aes-256-gcm", "aes-256-gcm", "chacha20-ietf-poly1305")
VMESS_CIPHERS = ("auto", "aes-128-gcm", "chacha20-poly1305", "none")
TRANSPORTS = ("tcp", "ws", "grpc")
FLOWS = ("", "xtls-rprx-vision")
V2RAY = ("vmess", "vless")
DEFAULT_MTU = 1280
SECRET_FIELD = {"shadowsocks": "key", "wireguard": "private_key", "socks5": "password", "ssh": "password",
                "vmess": "uuid", "vless": "uuid"}
COMMON = {"name", "protocol", "server", "port", "mtu", "enabled", "detour"}
EXTRA = {"shadowsocks": {"cipher", "key", "udp", "mullvad_entry", "mullvad_exit"},
         "wireguard": {"private_key", "public_key", "preshared_key", "ip", "dns", "vpn", "location",
                       "mullvad_entry", "mullvad_exit"},
         "socks5": {"username", "password", "remote_dns"},
         "ssh": {"username", "password"},
         "vmess": {"uuid", "cipher", "transport", "tls", "sni", "host", "path"},
         "vless": {"uuid", "transport", "tls", "sni", "host", "path", "flow", "reality_key", "short_id"}}
NO_WINDOW = 0x08000000
GAMING = "Gaming: Direct"      # built in: every hop off, traffic goes straight out


def empty() -> dict:
    return {"version": 1, "hops": [], "active": "", "presets": []}


def path_of(cfg: Config) -> Path:
    return Path(cfg.data_dir) / "profiles.json"


def _port(value) -> None:
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError("Port must be a number from 1 to 65535.")


def _secret_of(hop: dict) -> str:
    return SECRET_FIELD[hop["protocol"]] + "_protected"


def hop_of(plain: dict, seal=None, old: dict | None = None) -> dict:
    """Check one hop typed in the window and return the form that is stored. A left-blank secret keeps the old one."""
    seal = seal or (lambda text: "")
    protocol = plain.get("protocol")
    if protocol not in PROTOCOLS:
        raise ValueError(f"Protocol must be one of: {', '.join(LABELS.values())}.")
    unknown = set(plain) - COMMON - EXTRA[protocol]
    if unknown:
        raise ValueError(f"Unknown settings for {LABELS[protocol]}: {', '.join(sorted(unknown))}")
    routing._check_name(plain.get("name"), set())
    routing._check_host(plain.get("server"))
    _port(plain.get("port"))
    mtu = plain.get("mtu", DEFAULT_MTU)
    if type(mtu) is not int or not 576 <= mtu <= 1500:
        raise ValueError("MTU must be a number from 576 to 1500 (1280 for nested tunnels).")
    hop = {"name": plain["name"], "protocol": protocol, "server": plain["server"], "port": plain["port"],
           "mtu": mtu, "enabled": bool(plain.get("enabled", True)), "detour": plain.get("detour", "") or ""}
    secret_name = SECRET_FIELD[protocol]
    secret = plain.get(secret_name, "")
    stored = _secret_of(hop)
    if not isinstance(secret, str):
        raise ValueError("A key or password must be text.")
    for label in ("mullvad_entry", "mullvad_exit"):     # map labels: what this hop reaches (a relay, then Mullvad)
        if protocol in ("shadowsocks", "wireguard"):
            text = plain.get(label, "")
            if not isinstance(text, str) or len(text) > 60 or any(ord(c) < 32 for c in text):
                raise ValueError("The Mullvad labels must be short text on one line.")
            if text:
                hop[label] = text
    if protocol == "shadowsocks":
        if plain.get("cipher") not in CIPHERS:
            raise ValueError(f"Cipher must be one of: {', '.join(CIPHERS)}.")
        hop.update(cipher=plain["cipher"], udp=bool(plain.get("udp", True)))
        if not secret and not (old and old.get(stored)):
            raise ValueError("Shadowsocks needs a key.")
    elif protocol in V2RAY:
        _v2ray(plain, hop, secret, bool(old and old.get(stored)))
    elif protocol == "wireguard":
        wireguard._key(plain.get("public_key", ""), "peer public key")
        hop["public_key"] = plain["public_key"]
        if secret:
            wireguard._key(secret, "private key")
        elif not (old and old.get(stored)):
            raise ValueError("WireGuard needs a private key.")
        if plain.get("preshared_key"):
            wireguard._key(plain["preshared_key"], "preshared key")
            hop["preshared_key_protected"] = seal(plain["preshared_key"])
        elif old and old.get("preshared_key_protected"):
            hop["preshared_key_protected"] = old["preshared_key_protected"]
        location = plain.get("location", "")
        if not isinstance(location, str) or len(location) > 60 or any(ord(c) < 32 for c in location):
            raise ValueError("The location label must be short text on one line.")
        hop["vpn"], hop["location"] = bool(plain.get("vpn", False)), location
        try:
            hop["ip"] = str(ipaddress.IPv4Address(plain.get("ip", "")))
            hop["dns"] = [str(ipaddress.ip_address(a)) for a in plain.get("dns", [])]
        except ValueError:
            raise ValueError("The tunnel address and DNS must be IP addresses.") from None
    else:
        username = plain.get("username", "")
        if not isinstance(username, str) or len(username) > 64 or any(c in username for c in ",\r\n\"'"):
            raise ValueError("The user name is not usable.")
        if protocol == "ssh" and not username:
            raise ValueError("SSH needs a user name.")
        if protocol == "socks5":
            if secret and not username:
                raise ValueError("A password needs a user name.")
            hop["remote_dns"] = bool(plain.get("remote_dns", True))
        hop["username"] = username
    if secret:
        hop[stored] = seal(secret)
    elif old and old.get(stored):
        hop[stored] = old[stored]
    return hop


def _v2ray(plain: dict, hop: dict, secret: str, saved: bool) -> None:
    """Fill in a VMess or VLESS hop. Certificates are always checked: there is no switch to turn that off."""
    protocol = hop["protocol"]
    if secret:
        try:
            uuid.UUID(secret)
        except ValueError:
            raise ValueError("The ID (UUID) looks like 12345678-1234-1234-1234-123456789abc.") from None
    elif not saved:
        raise ValueError(f"{LABELS[protocol]} needs the ID (UUID).")
    transport, tls = plain.get("transport", "tcp"), bool(plain.get("tls", True))
    if transport not in TRANSPORTS:
        raise ValueError(f"Transport must be one of: {', '.join(TRANSPORTS)}.")
    text = {key: plain.get(key, "") or "" for key in ("sni", "host", "path")}
    for key in ("sni", "host"):
        if text[key]:
            routing._check_host(text[key])
    path = text["path"]
    if not isinstance(path, str) or len(path) > 200 or any(ord(c) < 32 for c in path):
        raise ValueError("The path must be short text on one line.")
    hop.update(transport=transport, tls=tls, **text)
    if protocol == "vmess":
        cipher = plain.get("cipher", "auto")
        if cipher not in VMESS_CIPHERS:
            raise ValueError(f"Cipher must be one of: {', '.join(VMESS_CIPHERS)}.")
        if cipher == "none" and not tls:
            raise ValueError("Cipher none without TLS would send everything unencrypted.")
        hop["cipher"] = cipher
        return
    if not tls:
        raise ValueError("VLESS does not encrypt by itself: switch TLS on.")
    flow, key, short = plain.get("flow", "") or "", plain.get("reality_key", "") or "", plain.get("short_id", "") or ""
    if flow not in FLOWS:
        raise ValueError("Flow must be empty or xtls-rprx-vision.")
    if flow and transport != "tcp":
        raise ValueError("The xtls-rprx-vision flow only works with the tcp transport.")
    if key and not re.fullmatch(r"[A-Za-z0-9_-]{43}", key):
        raise ValueError("The REALITY public key should be 43 letters, numbers, - or _.")
    if short and (not key or len(short) % 2 or not re.fullmatch(r"[0-9a-fA-F]{2,16}", short)):
        raise ValueError("The REALITY short ID is up to 16 hex characters and needs the public key.")
    hop.update(flow=flow, reality_key=key, short_id=short)


def validate(data: dict) -> dict:
    """Check a whole saved file. Never trusts it: the file is on disk and could have been edited."""
    if not isinstance(data, dict) or set(data) - {"presets"} != {"version", "hops", "active"} or data["version"] != 1:
        raise ValueError("profiles.json is not in the expected form.")
    data.setdefault("presets", [])
    seen: set[str] = set()
    names = {h.get("name") for h in data["hops"]}
    for h in data["hops"]:
        plain = {k: v for k, v in h.items() if not k.endswith("_protected")}
        for k in h:
            if k.endswith("_protected"):
                plain[k[:-len("_protected")]] = ""
        hop_of(plain, old=h)
        routing._check_name(h["name"], seen)
        if h["detour"] == h["name"]:
            raise ValueError(f"{h['name']} cannot chain through itself.")
        # a detour that is not a hop names a server of the route setup (routing.json), for example HOME-DIRECT;
        # the core build checks that it exists
    for h in data["hops"]:        # no loops
        walk, step = {h["name"]}, h["detour"]
        by = {x["name"]: x for x in data["hops"]}
        while step:
            if step in walk:
                raise ValueError(f"{h['name']} chains back to itself.")
            walk.add(step)
            step = by[step]["detour"] if step in by else ""
    if data["active"] and data["active"] not in names | {"DIRECT"}:
        raise ValueError("The route in use is not in your list.")
    taken = {GAMING.lower()}
    for preset in data["presets"]:
        if set(preset) != {"name", "enabled", "active"} or not isinstance(preset["enabled"], list):
            raise ValueError("A saved preset is not in the expected form.")
        routing._check_name(preset["name"], taken)
        if not set(preset["enabled"]) <= names or preset["active"] not in names | {"", "DIRECT"}:
            raise ValueError(f"The preset {preset['name']!r} uses a hop that is not in your list.")
    return data


def _dependents(data: dict, name: str, enabled_only: bool = False) -> list[str]:
    return [h["name"] for h in data["hops"] if h["detour"] == name and (h["enabled"] or not enabled_only)]


def put_hop(data: dict, plain: dict, old_name: str = "", seal=None) -> dict:
    seal = seal or wireguard.protect
    out = copy.deepcopy(data)
    names = [h["name"] for h in out["hops"]]
    old = out["hops"][names.index(old_name)] if old_name else None
    hop = hop_of(plain, seal, old)
    if old_name:
        out["hops"][names.index(old_name)] = hop
        for h in out["hops"]:
            if h["detour"] == old_name:
                h["detour"] = hop["name"]
        if out["active"] == old_name:
            out["active"] = hop["name"]
        for preset in out["presets"]:
            preset["enabled"] = [hop["name"] if n == old_name else n for n in preset["enabled"]]
            if preset["active"] == old_name:
                preset["active"] = hop["name"]
    else:
        out["hops"].append(hop)
    return validate(out)


def _keep_the_route(data: dict, name: str) -> None:
    if data["active"] == name:     # without this, traffic would quietly move to another route
        raise ValueError(f"{name} is the route in use. Pick another route first.")


def remove_hop(data: dict, name: str) -> dict:
    _keep_the_route(data, name)
    used = _dependents(data, name)
    if used:
        raise ValueError(f"{', '.join(used)} chains through {name}. Change its detour first.")
    out = copy.deepcopy(data)
    out["hops"] = [h for h in out["hops"] if h["name"] != name]
    for preset in out["presets"]:
        preset["enabled"] = [n for n in preset["enabled"] if n != name]
        if preset["active"] == name:
            preset["active"] = ""
    return validate(out)


def move_hop(data: dict, name: str, step: int) -> dict:
    out = copy.deepcopy(data)
    order = [h["name"] for h in out["hops"]]
    i, j = order.index(name), order.index(name) + step
    if 0 <= j < len(order):
        out["hops"][i], out["hops"][j] = out["hops"][j], out["hops"][i]
    return out


def set_enabled(data: dict, name: str, on: bool) -> dict:
    if not on:
        _keep_the_route(data, name)
        used = _dependents(data, name, enabled_only=True)
        if used:
            raise ValueError(f"{', '.join(used)} chains through {name}. Turn that off first.")
    out = copy.deepcopy(data)
    for h in out["hops"]:
        if h["name"] == name:
            h["enabled"] = on
    return out


def set_active(data: dict, name: str) -> dict:
    out = copy.deepcopy(data)
    out["active"] = name
    return validate(out)


def save_preset(data: dict, name: str) -> dict:
    """Remember which hops are on and which route is in use. A preset holds names only, never a key."""
    out = copy.deepcopy(data)
    out["presets"] = [p for p in out["presets"] if p["name"] != name]
    out["presets"].append({"name": name, "enabled": [h["name"] for h in out["hops"] if h["enabled"]],
                           "active": out["active"]})
    return validate(out)


def remove_preset(data: dict, name: str) -> dict:
    out = copy.deepcopy(data)
    out["presets"] = [p for p in out["presets"] if p["name"] != name]
    return out


def apply_preset(data: dict, name: str) -> dict:
    """Switch the hops and the route to a preset's. The map and the core config both read the result."""
    if name == GAMING:
        enabled, active = [], "DIRECT"
    else:
        found = [p for p in data["presets"] if p["name"] == name]
        if not found:
            raise ValueError(f"There is no preset called {name!r}.")
        enabled, active = found[0]["enabled"], found[0]["active"]
    out = copy.deepcopy(data)
    for h in out["hops"]:
        h["enabled"] = h["name"] in enabled
    out["active"] = active
    on = {h["name"] for h in out["hops"] if h["enabled"]}
    for h in out["hops"]:
        if h["enabled"] and h["detour"] in {x["name"] for x in out["hops"]} and h["detour"] not in on:
            raise ValueError(f"{h['name']} chains through {h['detour']}, which this preset leaves off.")
    return validate(out)


def chain_names(data: dict, final: str) -> list[str]:
    """From the PC outward: the detours first, then the hop itself. Empty when the name is not a hop."""
    by = {h["name"]: h for h in data["hops"]}
    if final not in by:
        return []
    chain = [final]
    while by[chain[0]]["detour"] in by:
        chain.insert(0, by[chain[0]]["detour"])
        if len(chain) > len(by):
            break
    if by[chain[0]]["detour"]:
        chain.insert(0, by[chain[0]]["detour"])      # a server of the route setup, for example HOME-DIRECT
    return chain


def node_check(ping) -> tuple[str, str] | None:
    """(words, status) for a hop on the map, from the core's own delay test through that hop. None until tested.
    A number is proof the hop answered; None is a failed test. Nothing here reads or sends a key."""
    if ping is None:
        return "no answer", "bad"
    if isinstance(ping, int) and not isinstance(ping, bool):
        return f"answers {ping} ms", "ok"
    return None


def exit_words(hop: dict) -> str:
    """One plain line for the hop card: what the map shows after this hop, from its labels. No keys."""
    if hop.get("mullvad_exit"):
        return (f"then a VPN (on the relay):  entry {hop.get('mullvad_entry') or 'on the relay'}"
                f"   >   exit {hop['mullvad_exit']}   (typed label, not verified)")
    if hop.get("vpn"):
        return f"drawn as a VPN:  entry {hop['server']}   >   exit {hop.get('location') or 'location not set'}"
    return ""


def route_in_use(live_route: str, data: dict, setup: dict | None) -> str:
    """The route the map should draw. While the core is still starting it has not named one, so use the saved choice
    (the hop chain card's, else the route setup's) instead of a blank "proxy" stop."""
    return live_route or data.get("active") or (setup or {}).get("active", "")


def route_choices(data: dict) -> list[tuple[str, str]]:
    """(name, words) for each hop that can be the route in use. The words say what it goes THROUGH, so a route
    through the home relay to exit relay never reads like the home relay route or the exit relay machine alone."""
    out = []
    for h in data["hops"]:
        if not h["enabled"]:
            continue
        through = chain_names(data, h["name"])[:-1]
        words = f"{h['name']}   (goes through {' > '.join(through)})" if through else f"{h['name']}   (direct from this PC)"
        out.append((h["name"], words))
    return out


def kind_of(data: dict, name: str) -> str:
    """The protocol of a hop in plain words, or "route setup" for a server that is not a hop."""
    for h in data["hops"]:
        if h["name"] == name:
            return LABELS[h["protocol"]]
    return "route setup"


def map_names(data: dict, final: str) -> list[str]:
    """The chain for the map, PC outward, without the hops that are drawn as a VPN (entry and exit)."""
    flagged = {h["name"] for h in data["hops"] if h.get("vpn")}
    return [n for n in chain_names(data, final) if n not in flagged]


def vpn_stops(data: dict, final: str) -> list[tuple[str, str]]:
    """(title, text) for each VPN hop in the chain: its entry server address, then its exit location label.
    The text is shown on the map only after the eye is clicked. Holds no key."""
    by = {h["name"]: h for h in data["hops"]}
    out: list[tuple[str, str]] = []
    for name in chain_names(data, final):
        h = by.get(name)
        if h is None:
            continue
        if h.get("mullvad_exit"):
            out += [("VPN entry node", (h.get("mullvad_entry") or "entry on the relay") + "\ntyped label, not verified"),
                    ("VPN exit node", h["mullvad_exit"] + "\ntyped label, not verified")]
        if h.get("vpn"):
            out += [("VPN entry node", f"Entry\n{h['server']}"), ("VPN exit node", h.get("location") or "location not set")]
    return out


def plain_from_entry(entry: dict, unseal=None) -> dict:
    """A WireGuard server entry (routing.json form, keys sealed) as a hop form. Opens the keys only to seal them again."""
    unseal = unseal or wireguard.unprotect
    out = {"name": entry["name"], "protocol": "wireguard", "server": entry["server"], "port": entry["port"],
           "mtu": entry.get("mtu", DEFAULT_MTU), "public_key": entry["public-key"], "ip": entry["ip"],
           "dns": list(entry.get("dns", [])), "private_key": unseal(entry["private-key-protected"])}
    if entry.get("pre-shared-key-protected"):
        out["preshared_key"] = unseal(entry["pre-shared-key-protected"])
    return out


def describe(hop: dict) -> str:
    """One line for the screen. Names no key or password, and says only that one is saved."""
    text = f"{LABELS[hop['protocol']]}  {hop['server']}:{hop['port']}  MTU {hop['mtu']}"
    if hop["detour"]:
        text += f"  through {hop['detour']}"
    return text + ("" if hop["enabled"] else "  (off)") + "  · key saved" * bool(hop.get(_secret_of(hop)))


def redacted(hop: dict) -> dict:
    return {k: v for k, v in hop.items() if not k.endswith("_protected")}


def compile_proxies(data: dict, unseal=None) -> list[dict]:
    """The core's proxy entries for the hops that are on, in list order. This is the only place secrets are opened."""
    unseal = unseal or wireguard.unprotect
    on = {h["name"] for h in data["hops"] if h["enabled"]}
    out = []
    for h in data["hops"]:
        if h["name"] not in on:
            continue
        if h["detour"] in {x["name"] for x in data["hops"]} and h["detour"] not in on:
            raise ValueError(f"{h['name']} chains through {h['detour']}, which is switched off.")
        base = {"name": h["name"], "server": h["server"], "port": h["port"]}
        secret = unseal(h[_secret_of(h)]) if h.get(_secret_of(h)) else ""
        if h["protocol"] == "shadowsocks":
            proxy = {**base, "type": "ss", "cipher": h["cipher"], "password": secret, "udp": h["udp"]}
        elif h["protocol"] == "wireguard":
            proxy = {**base, "type": "wireguard", "ip": h["ip"], "public-key": h["public_key"],
                     "private-key": secret, "allowed-ips": ["0.0.0.0/0", "::/0"], "mtu": h["mtu"], "udp": True}
            if h.get("preshared_key_protected"):
                proxy["pre-shared-key"] = unseal(h["preshared_key_protected"])
            if h["dns"]:
                proxy.update({"dns": h["dns"], "remote-dns-resolve": True})
        elif h["protocol"] == "socks5":
            proxy = {**base, "type": "socks5"}
            if h["username"]:
                proxy["username"] = h["username"]
            if secret:
                proxy["password"] = secret
            proxy["udp"] = True
        elif h["protocol"] in V2RAY:
            proxy = _v2ray_proxy(base, h, secret)
        else:
            proxy = {**base, "type": "ssh", "username": h["username"]}
            if secret:
                proxy["password"] = secret
        if h["detour"]:
            proxy["dialer-proxy"] = h["detour"]
        out.append(proxy)
    return out


def _v2ray_proxy(base: dict, h: dict, secret: str) -> dict:
    proxy = {**base, "type": h["protocol"], "uuid": secret, "udp": True, "tls": h["tls"], "network": h["transport"]}
    if h["protocol"] == "vmess":
        proxy.update(alterId=0, cipher=h["cipher"])
    elif h["flow"]:
        proxy["flow"] = h["flow"]
    if h["tls"]:
        proxy["skip-cert-verify"] = False
        name = h["sni"] or h["host"]
        if name:
            proxy["servername"] = name
    if h.get("reality_key"):
        proxy["reality-opts"] = {"public-key": h["reality_key"], "short-id": h["short_id"]}
        proxy["client-fingerprint"] = "chrome"
    if h["transport"] == "ws":
        proxy["ws-opts"] = {"path": h["path"] or "/", **({"headers": {"Host": h["host"]}} if h["host"] else {})}
    elif h["transport"] == "grpc":
        proxy["grpc-opts"] = {"grpc-service-name": h["path"]}
    return proxy


def load(path: Path) -> dict:
    path = Path(path)
    if not path.is_file():
        return empty()
    return validate(json.loads(path.read_text(encoding="utf-8")))


def lock_down(path: Path, runner=subprocess.run) -> bool:
    """Only the current user may open the file. Windows: inherited rights removed, one grant added."""
    if sys.platform != "win32":
        try:
            os.chmod(path, 0o600)
        except OSError:
            return False
        return True
    user = os.environ.get("USERNAME", "")
    if not user:
        return False
    done = runner(["icacls.exe", str(path), "/inheritance:r", "/grant:r", f"{user}:(F)"],
                  capture_output=True, text=True, creationflags=NO_WINDOW if os.name == "nt" else 0)
    return done.returncode == 0


def save(path: Path, data: dict, runner=subprocess.run, restrict: bool | None = None) -> None:
    """Validate, lock the temp file to this user, then replace the real file in one step."""
    validate(data)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".tmp")
    temp.write_text("", encoding="utf-8")
    if restrict is None or restrict:
        if not lock_down(temp, runner):
            temp.unlink(missing_ok=True)
            raise ValueError("profiles.json could not be made private to your account, so nothing was saved.")
    temp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.replace(temp, path)
