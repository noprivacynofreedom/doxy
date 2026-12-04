"""The Route tab's live map: which traffic goes where, how it leaves, and how busy it is.

Read it left to right: rules (checked top to bottom) > destination > hops > internet.
Line thickness follows the open connections that matched. Colour follows real pings.
"""
from __future__ import annotations

import tkinter as tk
from dataclasses import dataclass

from .scene import MAP_BAD, MAP_OK, MAP_WAIT, VALUE, LABEL, PURPLE, VIOLET, _shade
from .ui import FG, MUTED, SMALL, STAGE, WARN

BLOCK = "REJECT"
ROW, BOX, HEAD = 64, 42, 30


@dataclass(frozen=True)
class Lane:
    key: str
    title: str
    detail: str
    target: str          # a server, chain, DIRECT or REJECT
    hops: tuple
    count: int = 0       # open connections that took this lane
    kinds: tuple = ()    # what each hop is (WireGuard, Shadowsocks, route setup ...), in the same order


def _hops(setup: dict, target: str, hop_data: dict | None = None) -> tuple:
    if target in ("DIRECT", BLOCK):
        return ()
    if hop_data:
        from . import hops as hop_module
        chain = hop_module.chain_names(hop_data, target)
        if chain:
            return tuple(chain)
    for chain in setup["chains"]:
        if chain["name"] == target:
            return tuple(chain["hops"])
    return (target,)


def _names(rules: list[str]) -> str:
    values = [r.partition(",")[2] for r in rules]
    return ", ".join(values[:3]) + (f" +{len(values) - 3} more" if len(values) > 3 else "")


def lanes(setup: dict, connections: list, active: str = "", hop_data: dict | None = None) -> list[Lane]:
    """In the order the core checks them. `active` is the route really in use, if known.
    `hop_data` is the hop chain card (profiles.json): a route that is a hop shows what it goes through."""
    active = active or setup["active"]
    out = [Lane("direct", f"Direct rules ({len(setup['direct_rules'])})",
                _names(setup["direct_rules"]) or "none; this PC's own addresses only", "DIRECT", ())]
    if setup.get("block_plain_http"):
        out.append(Lane("block", "Plain web (port 80)", "blocked before it can use a proxy", BLOCK, ()))
    grouped: dict[str, list[str]] = {}
    for entry in setup.get("route_rules", []):
        grouped.setdefault(entry["via"], []).append(entry["match"])
    for target, rules in grouped.items():
        out.append(Lane(f"via:{target}", f"Route rules ({len(rules)})", _names(rules), target,
                        _hops(setup, target, hop_data)))
    out.append(Lane("default", "Everything else", "the route in use", active, _hops(setup, active, hop_data)))

    counts = {lane.key: 0 for lane in out}
    for item in connections:
        exit_name = (item.get("chains") or [""])[0]
        rule = str(item.get("rule", "")).replace("-", "").lower()
        if rule in ("match", ""):
            key = "default"
        elif exit_name == "DIRECT":
            key = "direct"
        else:
            chosen = next((k for k in counts if k.startswith("via:") and k[4:] in (item.get("chains") or [])), None)
            key = chosen or "default"
        if key in counts:
            counts[key] += 1
    def kinds(names: tuple) -> tuple:
        if not hop_data:
            return ()
        from . import hops as hop_module
        return tuple(hop_module.kind_of(hop_data, n) for n in names)
    return [Lane(l.key, l.title, l.detail, l.target, l.hops, counts[l.key], kinds(l.hops)) for l in out]


def colour_for(target: str, pings: dict) -> str:
    if target == BLOCK:
        return MAP_BAD
    if target not in pings:
        return MAP_WAIT
    return MAP_BAD if pings[target] is None else MAP_OK


class RouteMap(tk.Canvas):
    def __init__(self, parent, on_target, on_lane):
        super().__init__(parent, height=200, bg=STAGE, highlightthickness=0)
        self.on_target, self.on_lane = on_target, on_lane
        self._args = None
        self._signature = ""
        self.bind("<Configure>", lambda e: self._draw(force=True))
        for tag, handler in (("target", on_target), ("lane", on_lane)):
            self.tag_bind(tag, "<Button-1>", self._click_handler(tag, handler))
            self.tag_bind(tag, "<Enter>", self._pointer("hand2"))
            self.tag_bind(tag, "<Leave>", self._pointer(""))

    def _click_handler(self, kind: str, handler):
        def clicked(_event):
            self._clicked(kind, handler)
        return clicked

    def _pointer(self, shape: str):
        def point(_event):
            self.configure(cursor=shape)
        return point

    def show(self, items: list[Lane], pings: dict, active: str, running: bool, note: str) -> None:
        self._args = (items, pings, active, running, note)
        self._draw()

    def _box(self, x, y, width, title, detail, outline, tag, strong=False):
        self.create_rectangle(x - 2, y - 2, x + width + 2, y + BOX + 2, outline=_shade(outline, 0.25), width=3,
                              tags=tag)
        self.create_rectangle(x, y, x + width, y + BOX, outline=outline, fill=_shade(PURPLE, 0.07), tags=tag)
        limit = max(6, int(width / 7.4))
        short = lambda text: text if len(text) <= limit else text[:limit - 1] + "…"
        self.create_text(x + 10, y + 13, text=short(title), anchor="w", font=LABEL,
                         fill="#F0F0FF" if strong else FG, tags=tag)
        self.create_text(x + 10, y + 30, text=short(detail), anchor="w", font=VALUE, fill=MUTED, tags=tag)

    def _draw(self, force: bool = False):
        if not self._args:
            return
        items, pings, active, running, note = self._args
        width = max(self.winfo_width(), 700)
        signature = repr((items, sorted(pings.items(), key=str), active, running, note, width))
        if not force and signature == self._signature:
            return
        self._signature = signature
        self.delete("all")
        self.configure(height=HEAD + ROW * len(items) + (22 if note else 6))
        left_w, mid_x, mid_w = width * 0.27, width * 0.36, width * 0.17
        hop_x, end_w = width * 0.58, width * 0.10
        end_x = width - end_w - 12
        for x, text in ((12, "WHICH TRAFFIC"), (mid_x, "GOES TO"), (hop_x, "THROUGH"), (end_x, "OUT")):
            self.create_text(x, 14, text=text, anchor="w", font=VALUE, fill=MUTED)
        for row, lane in enumerate(items):
            y = HEAD + ROW * row
            mid = y + BOX / 2
            colour = colour_for(lane.target, pings) if running else MAP_WAIT
            thick = 1 + min(4, lane.count)
            dash = () if lane.count or (lane.target in pings) else (3, 4)
            self._box(12, y, left_w, lane.title, lane.detail, PURPLE, (f"lane:{lane.key}", "lane"))
            self.create_line(12 + left_w + 3, mid, mid_x - 3, mid, fill=colour, width=thick, dash=dash, arrow="last")
            if lane.count:
                self.create_text((12 + left_w + mid_x) / 2, mid - 11, text=f"{lane.count} open", font=VALUE, fill=FG)
            blocked = lane.target == BLOCK
            ping = pings.get(lane.target, "untested")
            detail = "blocked" if blocked else ("not pinged" if ping == "untested"
                                                else ("ping failed" if ping is None else f"ping {ping} ms"))
            name = "BLOCKED" if blocked else lane.target
            is_active = lane.target == active
            self._box(mid_x, y, mid_w, ("▶ " if is_active else "") + name, detail,
                      MAP_BAD if blocked else (VIOLET if is_active else PURPLE),
                      (f"target:{lane.target}", "target"), strong=is_active)
            if blocked:
                self.create_text(mid_x + mid_w + 24, mid, text="✕", fill=MAP_BAD, font=LABEL)
                continue
            start = mid_x + mid_w + 3
            if lane.hops:
                step = (end_x - 24 - hop_x) / len(lane.hops)
                for index, hop in enumerate(lane.hops):
                    x = hop_x + step * index
                    self.create_line(start, mid, x - 3, mid, fill=colour, width=thick, dash=dash, arrow="last")
                    kind = lane.kinds[index] + " · " if index < len(lane.kinds) else ""
                    self._box(x, y, max(60, step - 24), hop, f"{kind}hop {index + 1} of {len(lane.hops)}", PURPLE,
                              (f"hop:{hop}", "hop"))
                    start = x + max(60, step - 24) + 3
            self.create_line(start, mid, end_x - 3, mid, fill=colour, width=thick, dash=dash, arrow="last")
            self._box(end_x, y, end_w, "INTERNET", "no proxy" if lane.target == "DIRECT" else "", PURPLE, "net")
        if note:
            self.create_text(12, HEAD + ROW * len(items) + 8, text=note, anchor="w", font=SMALL, fill=WARN)
    def _clicked(self, kind: str, handler):
        for name in self.gettags("current"):
            if name.startswith(kind + ":"):
                handler(name.split(":", 1)[1])
                return
