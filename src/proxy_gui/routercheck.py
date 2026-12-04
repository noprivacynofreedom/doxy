"""Router exposure check (UPnP), read-only. Asks the router, over UPnP on the home network, which ports it forwards in from
the internet, and compares them with the list the owner accepted. Nothing is changed on the router, no password is
used, and only private addresses are ever contacted.

What it cannot see: the router's firewall level and DMZ switch (not part of UPnP). The result says so.
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlsplit

from .hoptest import Result

FILE = "router-known.json"
SSDP = ("239.255.255.250", 1900)
SEARCH = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\n"
          "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n").encode()
WAN_SERVICES = ("WANIPConnection", "WANPPPConnection")
MAX_ENTRIES = 64


def private_url(url: str) -> bool:
    """True only for http URLs on a private (home network) address: the router, never the internet."""
    try:
        parts = urlsplit(url)
        return parts.scheme == "http" and bool(parts.hostname) and ipaddress.ip_address(parts.hostname).is_private
    except ValueError:
        return False


def parse_location(reply: str) -> str:
    match = re.search(r"^location:\s*(\S+)", reply, re.I | re.M)
    return match.group(1) if match and private_url(match.group(1)) else ""


def parse_control(description: str, base: str) -> tuple[str, str]:
    """(control URL, service type) of the router's WAN connection service, or ("", "")."""
    try:
        root = ET.fromstring(description)
    except ET.ParseError:
        return "", ""
    for service in root.iter():
        if not service.tag.endswith("service"):
            continue
        fields = {child.tag.rpartition("}")[2]: (child.text or "").strip() for child in service}
        kind = fields.get("serviceType", "")
        if any(name in kind for name in WAN_SERVICES) and fields.get("controlURL"):
            parts = urlsplit(base)
            path = fields["controlURL"]
            url = path if path.startswith("http") else f"{parts.scheme}://{parts.netloc}/{path.lstrip('/')}"
            return (url, kind) if private_url(url) else ("", "")
    return "", ""


def parse_mapping(reply: str) -> dict:
    """One port mapping entry from a SOAP answer; {} when the answer is an error or has no entry."""
    try:
        root = ET.fromstring(reply)
    except ET.ParseError:
        return {}
    got = {el.tag.rpartition("}")[2]: (el.text or "").strip() for el in root.iter()}
    if "NewExternalPort" not in got:
        return {}
    return {"proto": got.get("NewProtocol", "").upper(), "external": got.get("NewExternalPort", ""),
            "internal": got.get("NewInternalPort", ""), "to": got.get("NewInternalClient", ""),
            "note": got.get("NewPortMappingDescription", "")[:40],
            "on": got.get("NewEnabled", "1") != "0"}


def key(entry: dict) -> str:
    return f"{entry['proto']}:{entry['external']}>{entry['to']}:{entry['internal']}"


def discover(timeout: float = 2.5) -> str:
    """The router's UPnP description URL, or ""."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(SEARCH, SSDP)
        while True:
            data, _ = sock.recvfrom(2048)
            found = parse_location(data.decode("latin-1"))
            if found:
                return found
    except OSError:
        return ""
    finally:
        sock.close()


def _get(url: str, data: bytes | None = None, headers: dict | None = None, timeout: float = 4.0) -> str:
    if not private_url(url):
        return ""
    request = urllib.request.Request(url, data=data, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as reply:
            return reply.read(65536).decode("utf-8", "replace")
    except (OSError, ValueError):
        return ""


def read_mappings(fetch=_get, find=discover) -> tuple[list[dict] | None, str]:
    """(entries, "") when the router answered, (None, reason) when it did not."""
    location = find()
    if not location:
        return None, "The router did not answer on UPnP. It may have UPnP off, which is the safer setting."
    control, kind = parse_control(fetch(location), location)
    if not control:
        return None, "The router answered, but not with a port-mapping service."
    entries: list[dict] = []
    for index in range(MAX_ENTRIES):
        body = ('<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
                's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
                f'<u:GetGenericPortMappingEntry xmlns:u="{kind}"><NewPortMappingIndex>{index}</NewPortMappingIndex>'
                '</u:GetGenericPortMappingEntry></s:Body></s:Envelope>').encode()
        entry = parse_mapping(fetch(control, body, {"Content-Type": 'text/xml; charset="utf-8"',
                                                    "SOAPAction": f'"{kind}#GetGenericPortMappingEntry"'}))
        if not entry:
            break
        entries.append(entry)
    return entries, ""


def load(folder: str | Path) -> list[str]:
    try:
        items = json.loads((Path(folder) / FILE).read_text(encoding="utf-8"))["accepted"]
    except (OSError, ValueError, KeyError, TypeError):
        return []
    return [i for i in items if isinstance(i, str)][:MAX_ENTRIES]


def save(folder: str | Path, entries: list[dict]) -> None:
    Path(folder).mkdir(parents=True, exist_ok=True)
    (Path(folder) / FILE).write_text(json.dumps({"version": 1, "accepted": [key(e) for e in entries]}, indent=2),
                                     encoding="utf-8")


def judge(entries: list[dict] | None, reason: str, accepted: list[str]) -> list[Result]:
    """Results for the screen and the map. A forward the owner has not accepted is a failure."""
    if entries is None:
        return [Result("The router", "Port forwards (UPnP)", "info", reason)]
    out = []
    new = [e for e in entries if e["on"] and key(e) not in accepted]
    if not entries:
        out.append(Result("The router", "Port forwards (UPnP)", "ok", "the router reports no forwarded ports"))
    elif new:
        names = ", ".join(f"{e['proto']} {e['external']} to {e['to']}" for e in new[:3])
        out.append(Result("The router", "Port forwards (UPnP)", "fail",
                          f"{len(new)} forward(s) you have not accepted: {names}. Anyone who can reach the router's "
                          "outside address can try that port."))
    else:
        out.append(Result("The router", "Port forwards (UPnP)", "ok",
                          f"{len(entries)} forward(s), all of them ones you accepted"))
    out.append(Result("The router", "Firewall level and DMZ", "info",
                      "not visible over UPnP. Check them in the router's own pages (Network Security)."))
    return out
