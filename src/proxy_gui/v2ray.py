"""Read a V2Ray share link (vmess:// or vless://) into a hop form. No network, and no error repeats the link."""
from __future__ import annotations

import base64
import json
import re
from urllib.parse import parse_qs, unquote, urlsplit


def _name(text: str, fallback: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9 _.-]+", " ", text)
    cleaned = re.sub(r"\s+", " ", cleaned).strip(" _.-")[:32].strip()
    return cleaned or fallback


def _transport(value: str) -> str:
    value = (value or "tcp").lower()
    value = "tcp" if value == "raw" else value
    if value not in ("tcp", "ws", "grpc"):
        raise ValueError("This link uses a connection type Doxy does not support (only TCP, WebSocket and gRPC).")
    return value


def _vmess(body: str) -> dict:
    try:
        data = json.loads(base64.b64decode(body + "=" * (-len(body) % 4), altchars=b"-_", validate=False))
        host, port, ident = str(data["add"]), int(data["port"]), str(data["id"])
    except (ValueError, KeyError, TypeError, UnicodeError, OverflowError, RecursionError):
        raise ValueError("This vmess link cannot be read. Copy the whole link again.") from None
    if str(data.get("aid") or "0") != "0":
        raise ValueError("This is an old style VMess link (alterId above 0). Ask for one with alterId 0.")
    transport = _transport(str(data.get("net") or ""))
    if transport == "tcp" and str(data.get("type") or "none") != "none":
        raise ValueError("This link uses TCP header disguise, which Doxy does not support.")
    tls = str(data.get("tls") or "").lower()
    if tls not in ("", "none", "tls"):
        raise ValueError("This link asks for a kind of encryption Doxy does not support for VMess.")
    sni, front = str(data.get("sni") or ""), str(data.get("host") or "")
    if tls == "tls" and transport != "ws":
        sni = sni or front          # the certificate is for this name, and only WebSocket keeps `host`
    return {"name": _name(str(data.get("ps") or ""), "VMess"), "protocol": "vmess", "server": host, "port": port,
            "uuid": ident, "cipher": str(data.get("scy") or "auto"), "transport": transport,
            "tls": tls == "tls", "sni": sni,
            "host": front if transport == "ws" else "",
            "path": str(data.get("path") or "") if transport != "tcp" else ""}


def _vless(link: str) -> dict:
    try:
        parts = urlsplit(link)
        host, port, ident = parts.hostname, parts.port, unquote(parts.username or "")
        query = {k: v[0] for k, v in parse_qs(parts.query).items()}
    except ValueError:
        raise ValueError("This vless link cannot be read. Copy the whole link again.") from None
    if not host or not port or not ident:
        raise ValueError("This vless link is missing the ID, server or port.")
    if query.get("allowInsecure", query.get("insecure", "0")) not in ("0", "false"):
        raise ValueError("This link turns certificate checking off, which would let others read your traffic.")
    security = query.get("security", "none")
    if security not in ("tls", "reality"):
        raise ValueError("This VLESS link has no TLS or REALITY, so it would not be encrypted.")
    if query.get("encryption", "none") != "none" or query.get("headerType", "none") != "none":
        raise ValueError("This link uses an option Doxy does not support.")
    transport = _transport(query.get("type", ""))
    path = query.get("serviceName", "") if transport == "grpc" else query.get("path", "") if transport == "ws" else ""
    out = {"name": _name(unquote(parts.fragment), "VLESS"), "protocol": "vless", "server": host, "port": port,
           "uuid": ident, "transport": transport, "tls": True,
           "sni": query.get("sni", "") or ("" if transport == "ws" else query.get("host", "")),
           "host": query.get("host", "") if transport == "ws" else "", "path": path, "flow": query.get("flow", "")}
    if security == "reality":
        if not query.get("pbk"):
            raise ValueError("This REALITY link has no public key (pbk).")
        out.update(reality_key=query["pbk"], short_id=query.get("sid", ""))
    return out


def parse_link(link: str) -> dict:
    """The hop form for one link; hops.hop_of still checks every value."""
    link = link.strip()
    scheme, _, body = link.partition("://")
    if scheme.lower() == "vmess" and body:
        return _vmess(body)
    if scheme.lower() == "vless" and body:
        return _vless(link)
    raise ValueError("Paste a link that starts with vmess:// or vless://")
