"""WireGuard profiles: read a .conf file and keep its keys protected.

On Windows, keys are encrypted with data protection (DPAPI) for the signed-in user. That protects the saved file
from other Windows users and from being copied to another PC.
On Linux there is no such built-in service, so keys are only encoded and the files are readable by your account
alone (the same protection as ~/.ssh or a wg-quick config).
Neither protects against programs running as you.
Commands in a .conf file (PostUp and friends) are never run.
"""
from __future__ import annotations

import base64
import binascii
import ctypes
import ipaddress
import sys

UI_FORBIDDEN = 0x1
IGNORED_COMMANDS = ("preup", "postup", "predown", "postdown")


_PLAIN = b"plain:"   # Linux: marked, so a Windows-sealed key is recognised as one that cannot open here


def _crypt(data: bytes, protecting: bool) -> bytes:
    if sys.platform != "win32":
        if protecting:
            return _PLAIN + data
        if not data.startswith(_PLAIN):
            raise ValueError("This key was saved on Windows and cannot be opened here. Import the profile again.")
        return data[len(_PLAIN):]
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_char))]

    crypt32, kernel32 = ctypes.WinDLL("crypt32"), ctypes.WinDLL("kernel32")
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    function = crypt32.CryptProtectData if protecting else crypt32.CryptUnprotectData
    function.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                         ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
    function.restype = wintypes.BOOL
    buffer = ctypes.create_string_buffer(data, len(data))
    source = Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
    result = Blob()
    if not function(ctypes.byref(source), None, None, None, None, UI_FORBIDDEN, ctypes.byref(result)):
        raise ValueError("Windows could not " + ("encrypt the key." if protecting else
                         "decrypt the key. It only opens for the Windows user who imported it."))
    try:
        return ctypes.string_at(result.data, result.size)
    finally:
        kernel32.LocalFree(result.data)


def protect(text: str) -> str:
    return base64.b64encode(_crypt(text.encode("utf-8"), True)).decode("ascii")


def unprotect(sealed: str) -> str:
    try:
        raw = base64.b64decode(sealed, validate=True)
    except binascii.Error as exc:
        raise ValueError("The saved key is damaged. Import the profile again.") from exc
    return _crypt(raw, False).decode("utf-8")


def _key(value: str, what: str) -> str:
    try:
        ok = len(base64.b64decode(value, validate=True)) == 32
    except binascii.Error:
        ok = False
    if not ok:
        raise ValueError(f"The {what} in this file is not a WireGuard key.")  # never echo the value
    return value


def _sections(text: str) -> list[tuple[str, dict]]:
    found: list[tuple[str, dict]] = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line.startswith("[") and line.endswith("]"):
            found.append((line[1:-1].strip().lower(), {}))
        elif "=" in line and found:
            name, _, value = line.partition("=")
            found[-1][1][name.strip().lower()] = value.strip()
    return found


def parse(text: str, name: str, protect=None) -> tuple[dict, list[str]]:
    """A server entry for the setup, plus the names of command lines that were ignored."""
    seal = protect or globals()["protect"]
    sections = _sections(text)
    interfaces = [body for kind, body in sections if kind == "interface"]
    peers = [body for kind, body in sections if kind == "peer"]
    if len(interfaces) != 1 or len(peers) != 1:
        raise ValueError("The file needs one [Interface] section and exactly one [Peer] section.")
    mine, peer = interfaces[0], peers[0]
    host, colon, port = peer.get("endpoint", "").rpartition(":")
    if not colon or not host or not port.isdigit():
        raise ValueError("The file has no usable Endpoint (address:port).")
    entry = {"name": name, "type": "wireguard", "server": host.strip("[]"), "port": int(port),
             "public-key": _key(peer.get("publickey", ""), "peer public key"),
             "private-key-protected": seal(_key(mine.get("privatekey", ""), "private key"))}
    if peer.get("presharedkey"):
        entry["pre-shared-key-protected"] = seal(_key(peer["presharedkey"], "preshared key"))
    for address in filter(None, (a.strip() for a in mine.get("address", "").split(","))):
        ip = ipaddress.ip_interface(address).ip
        entry["ip" if ip.version == 4 else "ipv6"] = str(ip)
    if "ip" not in entry:
        raise ValueError("The file has no IPv4 Address line.")
    allowed = [a.strip() for a in peer.get("allowedips", "0.0.0.0/0, ::/0").split(",") if a.strip()]
    entry["allowed-ips"] = [str(ipaddress.ip_network(a, strict=False)) for a in allowed]
    dns = [str(ipaddress.ip_address(a.strip())) for a in mine.get("dns", "").split(",")
           if a.strip() and a.strip()[0].isdigit() or ":" in a]
    if dns:
        entry["dns"] = dns
    if mine.get("mtu", "").isdigit():
        entry["mtu"] = int(mine["mtu"])
    ignored = [original for original in ("PreUp", "PostUp", "PreDown", "PostDown") if original.lower() in mine]
    return entry, ignored


REQUIRED = {"name", "type", "server", "port", "ip", "public-key", "private-key-protected", "allowed-ips"}
OPTIONAL = {"ipv6", "pre-shared-key-protected", "dns", "mtu"}


def check(entry: dict) -> None:
    """Validate the WireGuard-only parts of a saved server."""
    if not REQUIRED <= set(entry) <= REQUIRED | OPTIONAL:
        raise ValueError("This WireGuard server has missing or unknown settings. Import it again.")
    _key(entry["public-key"], "peer public key")
    for field in ("private-key-protected", "pre-shared-key-protected"):
        if field in entry and not (isinstance(entry[field], str) and entry[field]):
            raise ValueError("A saved WireGuard key is empty. Import the profile again.")
    ipaddress.IPv4Address(entry["ip"])
    if "ipv6" in entry:
        ipaddress.IPv6Address(entry["ipv6"])
    for network in entry["allowed-ips"]:
        ipaddress.ip_network(network)
    for address in entry.get("dns", []):
        ipaddress.ip_address(address)
    if "mtu" in entry and not (type(entry["mtu"]) is int and 576 <= entry["mtu"] <= 9000):
        raise ValueError("MTU must be a number from 576 to 9000.")


def core_proxy(entry: dict, unseal=None) -> dict:
    """The entry as the core wants it. This is the only place the keys are opened."""
    unseal = unseal or unprotect
    out = {k: entry[k] for k in ("name", "type", "server", "port", "ip", "public-key", "allowed-ips")}
    out.update({k: entry[k] for k in ("ipv6", "mtu") if k in entry})
    out["private-key"] = unseal(entry["private-key-protected"])
    if "pre-shared-key-protected" in entry:
        out["pre-shared-key"] = unseal(entry["pre-shared-key-protected"])
    out["udp"] = True
    if entry.get("dns"):
        out["dns"], out["remote-dns-resolve"] = entry["dns"], True  # look names up inside the tunnel
    return out
