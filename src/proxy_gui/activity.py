"""What Doxy itself is sending right now, for the envelopes on the map and the words under it.

One entry per request Doxy really makes, started when it really starts. These are requests, not network
packets: each is carried by several packets that Doxy cannot see. Doxy knows when it sent one, whether a
reply came and how long that took, and nothing about where it is on the way.
"""
from __future__ import annotations

import itertools
import threading
import time
from collections import deque
from dataclasses import dataclass

LOST_S = 1.6    # how long a red "no reply" envelope stays, at the start of the road
FLY_S = 0.9     # one way across the map. Slowed down on purpose: real replies are often under 0.2 s
KEEP = 24

HTTP = "web request (HTTP over TCP)"
HTTPS = "web request (HTTPS: encrypted, over TCP)"
KINDS = {  # kind: (words for it, host it asks, how it travels)
    "ping": ("Ping", "www.gstatic.com", HTTP),
    "compare": ("Compare", "www.gstatic.com", HTTP),
    "delay": ("Measure delay", "www.cloudflare.com", HTTPS),
    "site": ("Website test", "", HTTPS),
    "ip": ("Exit address check", "www.cloudflare.com", HTTPS),
}


@dataclass
class Request:
    id: int
    kind: str
    route: str
    host: str
    name: str = ""             # website name, for website tests
    number: int = 1
    total: int = 1
    sent_at: float = 0.0
    done_at: float | None = None
    ms: int | None = None
    mapped: bool = True        # False: its path is not the one the map is drawing


class Activity:
    """Written from the worker threads that send the requests; read by the window."""

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self._items: deque = deque(maxlen=KEEP)
        self._ids = itertools.count(1)
        self._lock = threading.Lock()

    def sent(self, kind: str, route: str, number: int = 1, total: int = 1, name: str = "", host: str = "",
             mapped: bool = True) -> Request:
        request = Request(next(self._ids), kind, route, host or KINDS[kind][1], name, number, total, self.clock(),
                          mapped=mapped)
        with self._lock:
            self._items.append(request)
        return request

    def answered(self, request: Request, ms: int | None) -> None:
        """ms is the measured time, or None when no usable reply came."""
        request.ms = ms
        request.done_at = self.clock()

    def watcher(self, kind: str, route: str):
        """For senders of several requests in a row: watch(n, total) now, call the result with ms when done."""
        def watch(number: int, total: int):
            request = self.sent(kind, route, number, total)
            return lambda ms: self.answered(request, ms)
        return watch

    def recent(self) -> list[Request]:
        with self._lock:
            return list(self._items)


def flight(request: Request, now: float) -> tuple[str, float] | None:
    """("out" | "waiting" | "back" | "lost", how far along 0..1), or None when there is nothing to draw.
    "lost": no reply came. Doxy cannot tell where it stopped, so a red envelope waits at the start of the road."""
    out = min(1.0, max(0.0, (now - request.sent_at) / FLY_S))
    if request.done_at is None:
        return ("out", out) if out < 1.0 else ("waiting", 1.0)
    if request.ms is None:
        return ("lost", 0.0) if now - request.done_at < LOST_S else None     # no reply: nothing comes back
    leaves = max(request.done_at, request.sent_at + FLY_S)
    if now < leaves:
        return ("out", out) if out < 1.0 else ("waiting", 1.0)
    back = (now - leaves) / FLY_S
    return ("back", back) if back <= 1.0 else None


def explain(request: Request, on_map: bool = True) -> tuple[str, str]:
    """(what happened, the path and how it travels), in plain words."""
    words, _, travels = KINDS[request.kind]
    if request.kind == "site":
        what = f"{words}: {request.name}"
    elif request.kind == "ip":
        what = words
    else:
        what = f"{words} {request.route}"
    if request.total > 1:
        what += f", {'ping' if request.kind == 'compare' else 'page'} {request.number} of {request.total}"
    if request.done_at is None:
        result = "waiting for a reply"
    else:
        result = f"reply in {request.ms} ms" if request.ms is not None else "no reply (Doxy cannot tell where it stopped)"
    via = "" if request.route in ("", "DIRECT") else f"{request.route} → "
    count = "1 " if request.kind == "ping" else ""
    detail = f"Doxy → {via}{request.host}   ·   {count}{travels}"
    if not on_map:
        detail += "   ·   not on the map: it draws a different path"
    return f"{what}: {result}", detail
