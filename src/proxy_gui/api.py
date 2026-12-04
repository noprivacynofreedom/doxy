"""Live data from Doxy's own core, plus tests that go through the proxy port.

The core's controller listens on 127.0.0.1 only and needs a random password that
is new on every start. Website and IP tests run only when asked.
"""
from __future__ import annotations

import http.client
import json
import secrets
import socket
import time
import urllib.error
import urllib.request
from collections import deque
from urllib.parse import quote, urlencode

PING_URL = "http://www.gstatic.com/generate_204"
SITES = [
    ("Google", "https://www.google.com/generate_204"),
    ("YouTube", "https://www.youtube.com/generate_204"),
    ("Claude", "https://claude.ai/"),
    ("ChatGPT", "https://chatgpt.com/"),
    ("GitHub", "https://github.com/"),
    ("Discord", "https://discord.com/"),
    ("Cloudflare", "https://www.cloudflare.com/cdn-cgi/trace"),
    ("Wikipedia", "https://www.wikipedia.org/"),
]
TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
# Asking by number connects over IPv4 only, so the exit address comes back as an IPv4 address. Through WARP the
# name would often be reached over IPv6 and answer with an IPv6 address.
TRACE_URL_V4 = "https://1.1.1.1/cdn-cgi/trace"
MODES = ("rule", "global", "direct")


def new_controller_credentials() -> tuple[int, str]:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    return port, secrets.token_hex(32)


class Controller:
    def __init__(self, port: int, secret: str):
        self.port, self._secret = port, secret

    def _request(self, method: str, path: str, body: dict | None = None, timeout: float = 3.0):
        # http.client talks straight to loopback; it never uses a system proxy.
        link = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            link.request(method, path, body=json.dumps(body) if body is not None else None,
                         headers={"Authorization": f"Bearer {self._secret}", "Content-Type": "application/json"})
            reply = link.getresponse()
            raw = reply.read()
        finally:
            link.close()
        if reply.status >= 300:
            raise OSError(f"core controller answered {reply.status}")
        return json.loads(raw) if raw else None

    def snapshot(self) -> dict:
        return {"connections": self._request("GET", "/connections"),
                "mode": str(self._request("GET", "/configs").get("mode", "")).lower(),
                "proxies": self._request("GET", "/proxies")["proxies"]}

    def delay(self, name: str, url: str = PING_URL, timeout_ms: int = 5000) -> int | None:
        """Round-trip time through one proxy or chain, in milliseconds. None if it failed."""
        query = urlencode({"timeout": timeout_ms, "url": url})
        try:
            reply = self._request("GET", f"/proxies/{quote(name, safe='')}/delay?{query}",
                                  timeout=timeout_ms / 1000 + 2)
        except (OSError, ValueError, http.client.HTTPException):
            return None
        return reply.get("delay") or None

    def compare(self, name: str, tries: int = 5, watch=None) -> dict:
        """Several pings in a row. One ping is too noisy to choose a route by.

        watch(number, total) is called as each one is sent; what it returns is called with the result."""
        results = []
        for number in range(1, tries + 1):
            answered = watch(number, tries) if watch else None
            results.append(self.delay(name))
            if answered:
                answered(results[-1])
        got = sorted(ms for ms in results if ms is not None)
        if not got:
            return {"median": None, "spread": None, "failed": tries, "tries": tries}
        return {"median": got[len(got) // 2], "spread": got[-1] - got[0],
                "failed": tries - len(got), "tries": tries}

    def close_connection(self, key: str) -> None:
        self._request("DELETE", f"/connections/{quote(key, safe='')}")

    def select(self, group: str, name: str) -> None:
        self._request("PUT", f"/proxies/{quote(group, safe='')}", {"name": name})

    def set_mode(self, mode: str, route: str = "") -> None:
        if mode not in MODES:
            raise ValueError("unknown mode")
        if mode == "global" and route:
            # The core's GLOBAL group starts on DIRECT. Point it at the chosen route first,
            # or "Global" would silently send everything out without the proxy.
            self.select("GLOBAL", route)
        self._request("PATCH", "/configs", {"mode": mode})


class TrafficMeter:
    """Turns the core's running totals into speeds and a short history for the graph."""

    def __init__(self, keep: int = 90):
        self.history: deque[tuple[float, float]] = deque(maxlen=keep)  # (down, up) bytes per second
        self.down = self.up = 0.0
        self.total_down = self.total_up = self.active = self.memory = 0
        self._last: tuple[float, int, int] | None = None
        # lane -> (down bytes/s, up bytes/s, open connections)
        self.lanes: dict[str, tuple[float, float, int]] = {}
        self._seen: dict[str, tuple[int, int]] = {}

    def update(self, data: dict, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        down, up = int(data.get("downloadTotal", 0)), int(data.get("uploadTotal", 0))
        self._split_lanes(data.get("connections") or [], now - self._last[0] if self._last else 0.0)
        if self._last and now > self._last[0]:
            span = now - self._last[0]
            self.down = max(0.0, (down - self._last[1]) / span)  # totals restart with the core
            self.up = max(0.0, (up - self._last[2]) / span)
            self.history.append((self.down, self.up))
        self._last = (now, down, up)
        self.total_down, self.total_up = down, up
        self.active = len(data.get("connections") or [])
        self.memory = int(data.get("memory", 0))

    def _split_lanes(self, items: list, span: float) -> None:
        """Bytes moved since the last look, split into through-a-proxy and straight-out."""
        sums = {"proxy": [0.0, 0.0, 0], "direct": [0.0, 0.0, 0]}
        seen = {}
        for item in items:
            chain = item.get("chains") or [""]
            lane = sums["direct" if chain[0] == "DIRECT" else "proxy"]  # first entry is the real exit
            key = str(item.get("id"))
            down, up = int(item.get("download", 0)), int(item.get("upload", 0))
            old = self._seen.get(key)
            if old and span > 0:
                lane[0] += max(0, down - old[0]) / span
                lane[1] += max(0, up - old[1]) / span
            lane[2] += 1
            seen[key] = (down, up)
        self._seen = seen
        self.lanes = {name: (v[0], v[1], v[2]) for name, v in sums.items()}


ENCRYPTED_PORTS = {"22", "443", "465", "853", "993", "995", "8443"}
PLAIN_PORTS = {"21", "23", "25", "80", "110", "143"}


def encryption_guess(port: str) -> str:
    """A guess from the port number only. Doxy never looks inside traffic."""
    if str(port) in ENCRYPTED_PORTS:
        return "likely"
    return "NO (plain)" if str(port) in PLAIN_PORTS else "unknown"


def human_bytes(value: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return ""


def _opener(proxy_port: int):
    proxy = f"http://127.0.0.1:{proxy_port}"
    return urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))


def site_test(url: str, proxy_port: int, timeout: float = 8.0) -> dict:
    """Open one page through the proxy port. Any answer from the site counts as reached."""
    request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Doxy connectivity test)"})
    started = time.monotonic()
    try:
        with _opener(proxy_port).open(request, timeout=timeout) as reply:
            status = reply.status
    except urllib.error.HTTPError as exc:
        status = exc.code
    except (OSError, ValueError, http.client.HTTPException) as exc:
        return {"ok": False, "ms": None, "detail": type(getattr(exc, "reason", exc)).__name__}
    ms = int((time.monotonic() - started) * 1000)
    if status in (502, 503, 504):  # the proxy's own "could not get there" answers
        return {"ok": False, "ms": ms, "detail": f"HTTP {status}"}
    return {"ok": True, "ms": ms, "detail": f"HTTP {status}"}


TIMING_HOST, TIMING_PATH = "www.cloudflare.com", "/cdn-cgi/trace"


def timing(proxy_port: int, trips: int = 6, timeout: float = 8.0, watch=None) -> dict | None:
    """Split delay into its two parts, through the proxy port, over HTTPS.

    first: a new secure connection plus one page. trip: typical page on that open
    connection (one round trip). setup: the difference, which is the price of opening it.
    """
    link = http.client.HTTPSConnection("127.0.0.1", proxy_port, timeout=timeout)
    link.set_tunnel(TIMING_HOST, 443)

    sent = 0

    def fetch() -> float:
        nonlocal sent
        sent += 1
        answered = watch(sent, trips + 1) if watch else None
        try:
            ms = one_page()
        except Exception:
            if answered:
                answered(None)
            raise
        if answered:
            answered(round(ms))
        return ms

    def one_page() -> float:
        started = time.perf_counter()
        link.request("GET", TIMING_PATH, headers={"User-Agent": "Doxy delay test"})
        reply = link.getresponse()
        reply.read()
        if reply.status >= 400:
            raise OSError(f"HTTP {reply.status}")
        return (time.perf_counter() - started) * 1000

    try:
        first = fetch()
        open_socket = link.sock
        later = []
        for _ in range(trips):
            later.append(fetch())
            if link.sock is not open_socket:
                return None  # the connection was reopened, so this was not one round trip
    except (OSError, ValueError, http.client.HTTPException):
        return None
    finally:
        link.close()
    later.sort()
    trip = round(later[len(later) // 2])
    return {"first": round(first), "trip": trip, "setup": max(0, round(first) - trip), "best": round(later[0])}


def ip_info(proxy_port: int, url: str | None = None, timeout: float = 8.0) -> dict:
    """Exit address as Cloudflare sees it, asked through the proxy port. IPv4 first (see TRACE_URL_V4); the
    name is only the fallback if the number cannot be reached, and may then answer with an IPv6 address."""
    for address in ([url] if url else [TRACE_URL_V4, TRACE_URL]):
        try:
            with _opener(proxy_port).open(address, timeout=timeout) as reply:
                text = reply.read(65536).decode("utf-8", "replace")
        except (OSError, ValueError, http.client.HTTPException):
            continue
        fields = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
        found = {k: fields[k] for k in ("ip", "loc", "colo", "warp") if k in fields}
        if found:
            return found
    return {}
