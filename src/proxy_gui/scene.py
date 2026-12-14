"""A live 3D wireframe map of where traffic goes. Standard library only.

Drawn in the style of the Nyx visualizers: dark stage, glowing purple wireframes, floor grid,
cube packets and monospace labels.

What the picture means (nothing here is decoration pretending to be data):
- Shape: monitor = this PC, icosahedron = Doxy, octahedron = proxy hop, globe = internet.
- Purple shapes are live. Red means a test through them failed. Grey means stopped or untested.
- Link: always one solid line. Green = a real test got through, grey = not tested. A step that is not
  communicating is faded with a small slash: red = failed, grey = off or unused.
- Cube packets move only on a lane that moved bytes in the last second. White packets travel
  towards this PC (download), violet away from it (upload). More bytes means more packets.
- The upper lane goes through the proxy. The lower lane goes straight out (direct rules).
- A test covers the whole proxy path, so all its links share one result.
"""
from __future__ import annotations

import math
import time
import tkinter as tk
from dataclasses import dataclass, replace

from .system import OS
from . import mapcard, pacing
from .api import human_bytes
from .ui import MUTED, STAGE

PURPLE, VIOLET = "#A855F7", "#C084FC"
DOWN_COLOUR, UP_COLOUR = "#4ADE80", "#E5484D"   # green comes in, red goes out; the SHAPE (not the colour) says which protocol
SHAPES = {"tcp": "square", "web": "square", "udp": "diamond", "dns": "triangle"}   # anything else is a diamond
                                                # eyes, and the cyan is also the brighter of the two
IDLE = "#46464E"
GRID_COLOUR, GRID_STRENGTH = PURPLE, 0.17
MAP_OK, MAP_WARN, MAP_BAD, MAP_WAIT = "#6FD1A6", "#E0A552", "#EF4444", "#6A6A78"
STATUS_COLOUR = {"ok": MAP_OK, "warn": MAP_WARN, "bad": MAP_BAD, "unknown": MAP_WAIT, "off": IDLE, "vpn": VIOLET}
MAP_LOCAL = "#6FB6FF"   # a step that never leaves this PC
TAG_COLOUR = {"hidden": MAP_OK, "seen": MAP_WARN, "readable": MAP_BAD, "unknown": "#9A9AA8", "local": MAP_LOCAL}
LABEL = ("Consolas", 10, "bold")
VALUE = ("Consolas", 9)
REST_MS = 250          # nothing to animate: just look again now and then
PITCH = math.radians(24)
CAMERA = 17.0
SIZE_FOR = 290         # shapes are sized as for a map this tall, whatever the map's real height
HEIGHT = 300           # the map itself: only as tall as what is drawn on it
ORIGIN_Y = 136         # where the middle of the row sits, in pixels from the top
VPN_EXTRA = 94         # the map grows downwards only while the VPN is connected
VPN_Y = -1.85
PACKETS = 48
SECOND_ROW = 236       # extra height for a long chain's second row
SECOND_Y = -4.15
NOTE_BELOW = 56
WRAP_LEVEL = 0.41
WRAP_OUT = 14
NAMES_Y = 14
ROW_WORDS_Y = 63
PACKET_SPEED = 90.0    # pixels a second
LOCK_CLEAR = 16.0      # packets pass behind a padlock
ENVELOPES = 12


# ---------- what to draw (pure, tested) ----------
@dataclass(frozen=True)
class Node:
    key: str
    kind: str      # pc, core, hop, net
    title: str
    value: str     # one short live number, or ""
    status: str
    eye: str = ""    # "hidden" or "shown": draw a clickable eye beside the value
    row: bool = False  # a VPN shield that sits in the row itself, not underneath it
    icon: str = ""     # what machine a server is: "homerelay", "rdp", "server", "cloud"
    note: str = ""     # a caption under the shape
    line: int = 0      # 1: on the second row of a long chain


@dataclass(frozen=True)
class Link:
    a: str
    b: str
    lane: str      # proxy or direct
    status: str
    down: float = 0.0   # bytes per second
    up: float = 0.0
    count: int = 0      # open connections
    tag: str = ""       # who can see this leg, in a few words
    tag_state: str = ""
    lock: str = ""      # "locked", "open", "plain" (open, unencrypted traffic), "unknown", or no lock
    row: bool = False   # a "direct" line drawn straight along the row: there is no route to go under
    mix: tuple = ()     # ((protocol, open connections), ...): which kinds of traffic ride this line


def path_status(running: bool, live) -> str:
    """Result of real tests for the proxy path. 'ok' is never assumed."""
    if not running:
        return "off"
    reached = [r["ok"] for r in live.sites.values()]
    if reached:
        if all(reached):
            return "ok"
        return "warn" if any(reached) else "bad"
    ping = live.pings.get(live.route, "untested")
    if ping == "untested":
        return "unknown"
    return "bad" if ping is None else "ok"


BYPASS = {  # how this PC connects when Windows is not sending it to Doxy: (status, words, tag colour)
    "normal": ("warn", "WINDOWS PROXY IS OFF\nyour route is not applied", "seen"),
    "other": ("warn", "WINDOWS USES ANOTHER PROXY\napps are sent there instead", "seen"),
    "broken": ("bad", "PROXY POINTS AT STOPPED DOXY\napps using it have no internet", "readable"),
}
VPN_WORDS = {  # the line from This PC into the VPN, by how the Windows proxy is set
    "droxy": ("vpn", "OTHER APPS USE THE VPN\nunless set to skip it", "unknown"),
    "normal": ("vpn", f"YOUR PC IS USING THE VPN\n{OS} proxy is off", "hidden"),
    "other": ("vpn", "WINDOWS USES ANOTHER PROXY\nthe VPN is also connected", "seen"),
    "broken": ("bad", "PROXY POINTS AT STOPPED DOXY\nproxy apps have no internet", "readable"),
}
USING = ("STAYS ON THIS PC\nonly apps using the proxy", "local")
STILL_USING = ("STAYS ON THIS PC\nsome apps still use Doxy", "local")
STANDBY = (f"STANDBY\n{OS} apps skip this", "unknown")
# A padlock is drawn from the same evidence as the words: closed only when that step is proven encrypted.
LOCK_FOR = {"hidden": "locked", "seen": "open", "readable": "plain", "unknown": "unknown"}
LOCK_COLOUR = {"locked": MAP_OK, "open": MAP_WARN, "plain": MAP_BAD, "unknown": "#9A9AA8",
               "local": MAP_LOCAL}   # "local" is drawn as a small computer, not a padlock


def build_state(running: bool, live, hops: list[str], tags: dict | None = None,
                pc_path: str = "droxy", vpn=False, recent_direct: bool = False,
                eye: str = "", first_down: bool = False) -> tuple[list[Node], list[Link]]:
    """pc_path: "droxy" when the Windows proxy points at Doxy, otherwise a key of BYPASS.

    vpn: False unless the VPN is connected; True, or [(title, value)] with the entry server first.
    The lower lanes show only what is in use.
    """
    status = path_status(running, live)
    meter = live.meter
    lanes = meter.lanes if running else {}
    proxy = lanes.get("proxy", (0.0, 0.0, 0))
    direct = lanes.get("direct", (0.0, 0.0, 0))
    ping = live.pings.get(live.route)
    split = live.timings.get(live.route)
    sites = live.sites
    delay = f"{split['trip']} ms trip · {split['first']} new" if split else (f"ping {ping} ms" if ping else "")
    nodes = [Node("pc", "pc", "This PC", "", "ok" if running else "off"),
             Node("core", "core", "Doxy", f"{meter.active} open" if running else "stopped",
                  "ok" if running else "off")]
    for index, name in enumerate(hops):
        last = index == len(hops) - 1
        nodes.append(Node(f"hop{index}", "hop", name, delay if running and last else "", status))
    reached = sum(1 for r in sites.values() if r["ok"])
    nodes.append(Node("net", "net", "Internet",
                      f"{reached}/{len(sites)} test sites" if running and sites else "", status))
    keys = [n.key for n in nodes]
    links = [Link("pc", "core", "proxy", "ok" if running else "off",
                  proxy[0] + direct[0], proxy[1] + direct[1], proxy[2] + direct[2])]
    if hops:
        links += [Link(a, b, "proxy", status, *proxy) for a, b in zip(keys[1:-1], keys[2:])]
    # The straight-out lane: used by direct rules, or by everything in Direct mode.
    # No test covers this lane. It counts as working only while data is really coming back on it.
    direct_status = "off" if not running else ("ok" if direct[0] > 0 else "unknown")
    links.append(Link("core", "net", "direct", direct_status, *direct))
    tags = tags or {}
    marked = []
    for index, link in enumerate(links):
        which = "direct" if link.lane == "direct" else \
            ("first" if index == 1 else ("exit" if index == len(links) - 2 and index > 1 else ""))
        if which in tags:
            link = replace(link, tag=tags[which][0], tag_state=tags[which][1],
                           lock=LOCK_FOR.get(tags[which][1], ""))
        if index and link.lane == "proxy" and not link.lock and running:
            link = replace(link, lock="unknown")   # a step in a chain that nothing here can prove
        marked.append(link)
    if first_down and running and hops and len(marked) > 2:   # the break is known: say where, claim no more
        marked[1] = replace(marked[1], status="bad", lock="",
                            tag="SSH TUNNEL IS NOT RUNNING\ntraffic stops at this step", tag_state="readable")
        for index in range(2, len(marked) - 1):
            marked[index] = replace(marked[index], status="off", lock="", tag="", tag_state="", down=0.0,
                                    up=0.0)
        nodes = [replace(n, status={"hop": "off", "net": "unknown"}.get(n.kind, n.status)) for n in nodes]
    # The straight-out lane is drawn only while something uses it, or when it is Doxy's only way out.
    lower = marked.pop()
    used = running and bool(direct[2])
    show_lower = used or (running and (recent_direct or not hops))
    if used and lower.tag_state != "readable":   # a plain-traffic warning is more important than the count
        lower = replace(lower, tag=f"{direct[2]} SKIPPING YOUR ROUTE\nprovider can see which sites",
                        tag_state="seen")
    elif not used:
        words = "DIRECT LIST JUST USED\nit skipped your route" if hops else "SKIP ROUTE\nDoxy goes straight out"
        lower = replace(lower, tag=words, tag_state="seen", lock="open")
    if used and not lower.lock:
        lower = replace(lower, lock="open")
    if not hops:
        lower = replace(lower, row=True)
        if used and lower.lock != "plain":
            lower = replace(lower, tag=f"{direct[2]} GOING STRAIGHT OUT\nprovider can see which sites")

    if pc_path == "droxy":
        if running:
            marked[0] = replace(marked[0], tag=USING[0], tag_state=USING[1], lock="local")
    elif running and (proxy[2] or direct[2]):
        marked[0] = replace(marked[0], tag=STILL_USING[0], tag_state=STILL_USING[1], lock="local")
    else:
        # Nothing is using Doxy: its path is only standing by, whatever its own tests found.
        values = {"core": "not in use" if running else "stopped", "hop": "standby"}
        nodes = [replace(n, value=values.get(n.kind, ""),
                         status={"pc": "ok", "net": "unknown"}.get(n.kind, "off")) for n in nodes]
        marked = [replace(k, status="off", tag="", tag_state="", lock="", down=0.0, up=0.0, count=0)
                  for k in marked]
        middle = min(1, len(marked) - 1)
        marked[middle] = replace(marked[middle], tag=STANDBY[0], tag_state=STANDBY[1])
        show_lower = running and not hops
        lower = replace(lower, status="off", tag="", tag_state="", lock="", down=0.0, up=0.0, count=0)

    if not vpn:
        if pc_path != "droxy":
            state, words, colour = BYPASS[pc_path]
            if show_lower and hops:   # no room for two lines under the row: say it on this PC's line
                show_lower = False
                if used:
                    words = words.split("\n")[0] + f"\n+{direct[2]} skip it through Doxy"
            marked.append(Link("pc", "net", "bypass", state, tag=words, tag_state=colour,
                               lock="" if state == "bad" else "open"))
        return nodes, marked + ([lower] if show_lower else [])

    # VPN connected: what the route does not carry goes through it. Nothing here is a test result.
    servers = [("VPN", "connected")] if vpn is True else list(vpn)
    ids = [f"vpn{index + 1}" if index else "vpn" for index in range(len(servers))]
    nodes += [Node(key, "vpn", title, value, "ok", eye if index == len(servers) - 1 else "")
              for index, (key, (title, value)) in enumerate(zip(ids, servers))]
    state, words, colour = VPN_WORDS[pc_path]
    marked.append(Link("pc", ids[0], "vpn", state, tag=words, tag_state=colour,
                       lock="" if state == "bad" else "locked"))   # the VPN reports the tunnel as connected
    for a, b in zip(ids, ids[1:]):
        marked.append(Link(a, b, "vpn", "vpn", tag="MULTIHOP\nentry passes to exit", tag_state="unknown",
                           lock="locked"))
    more = f"+{direct[2]} skipping your route" if show_lower and used else "sites see the VPN's address"
    plain = show_lower and lower.lock == "plain"
    marked.append(Link(ids[-1], "net", "vpn", "vpn", tag=f"VPN TUNNEL\n{more}", tag_state="unknown",
                       lock="plain" if plain else "open"))   # past the VPN only HTTPS protects it
    if show_lower:   # Doxy's own straight-out traffic joins the VPN; its words are on the VPN's lines
        if used:   # Doxy's measured traffic carries on through the VPN to the Internet
            marked = [replace(k, down=direct[0], up=direct[1]) if k.lane == "vpn" and k.a != "pc" else k
                      for k in marked]
        marked.append(replace(lower, b=ids[0], tag="", tag_state="", lock="", row=False,
                              status=lower.status if lower.status == "off" else "vpn"))
    return nodes, marked


SLASH_GREY = "#8A8A96"
FADED, UNTESTED = "#33333B", "#74748A"


def line_look(status: str) -> tuple[str, str | None]:
    """(colour of the line, colour of the slash through it or None)."""
    if status == "bad":
        return FADED, MAP_BAD
    if status == "off":
        return FADED, SLASH_GREY
    return {"ok": MAP_OK, "warn": MAP_WARN, "vpn": MAP_OK}.get(status, UNTESTED), None


def dots_level(rate: float) -> float:
    """The same idea as dots_for, but smooth: 0 below the floor, then 1 growing slowly up to 4. A fraction means
    the last dot is only partly there, so it grows in instead of popping in."""
    if rate < 200:
        return 0.0
    return min(4.0, 1.0 + math.log10(rate / 200))


def taper(position: float, length: float, ramp: float = 14.0) -> float:
    """0 at either end of a line, 1 once a dot is `ramp` pixels in: dots fade in and out at the ends."""
    return max(0.0, min(1.0, position / ramp, (length - position) / ramp))


def dots_for(rate: float) -> int:
    """No bytes, no dots. Then one dot, growing slowly with the rate."""
    if rate < 200:
        return 0
    return min(4, 1 + int(math.log10(rate / 200)))


# ---------- shapes and projection (pure) ----------
def project(point, width: float, height: float, scale: float) -> tuple[float, float, float]:
    x, y, z = point
    # the camera looks down: things farther back sit higher on screen
    y, z = y * math.cos(PITCH) + z * math.sin(PITCH), z * math.cos(PITCH) - y * math.sin(PITCH)
    k = CAMERA / (CAMERA + z)  # farther things are smaller
    return width / 2 + x * scale * k, ORIGIN_Y - y * scale * k, z


def _box(w, h, d, dy=0.0):
    points = [(sx * w, sy * h + dy, sz * d) for sx in (-1, 1) for sy in (-1, 1) for sz in (-1, 1)]
    edges = [(a, b) for a in range(8) for b in range(a + 1, 8)
             if sum(points[a][i] != points[b][i] for i in range(3)) == 1]
    return points, edges


def shape(kind: str) -> tuple[list, list]:
    """Corner points and the pairs of points joined by a line."""
    if kind == "hop":
        return shape("relay")
    if kind == "pc":
        screen, edges = _box(0.75, 0.48, 0.08, 0.18)
        base = [(-0.35, -0.62, 0.25), (0.35, -0.62, 0.25), (0.35, -0.62, -0.25), (-0.35, -0.62, -0.25),
                (0.0, -0.30, 0.0), (0.0, -0.62, 0.0)]
        return screen + base, edges + [(8, 9), (9, 10), (10, 11), (11, 8), (12, 13)]
    if kind == "core":  # icosahedron, as at the centre of the Nyx connection scene
        phi = (1 + math.sqrt(5)) / 2
        raw = []
        for a in (-1.0, 1.0):
            for b in (-phi, phi):
                raw += [(0.0, a, b), (a, b, 0.0), (b, 0.0, a)]
        scale = 0.78 / math.sqrt(1 + phi * phi)
        edges = [(i, j) for i in range(12) for j in range(i + 1, 12)
                 if abs(sum((raw[i][k] - raw[j][k]) ** 2 for k in range(3)) - 4) < 1e-6]
        return [tuple(v * scale for v in p) for p in raw], edges
    if kind == "homerelay":    # a small board with its pin header and chip
        points, edges = _box(0.72, 0.06, 0.46, -0.22)
        chip, chip_edges = _box(0.2, 0.07, 0.16, -0.09)
        edges += [(a + len(points), b + len(points)) for a, b in chip_edges]
        points += chip
        for x in (-0.55, -0.37, -0.19, -0.01, 0.17, 0.35):
            start = len(points)
            points += [(x, -0.16, -0.38), (x, 0.14, -0.38)]
            edges.append((start, start + 1))
        return points, edges
    if kind == "rdp":   # a Windows desktop: a screen with four panes, on a stand
        points, edges = _box(0.66, 0.46, 0.07, 0.14)
        for a, b in (((-0.34, 0.14), (0.34, 0.14)), ((0.0, -0.14), (0.0, 0.42)), ((-0.34, -0.14), (0.34, -0.14)),
                     ((-0.34, 0.42), (0.34, 0.42)), ((-0.34, -0.14), (-0.34, 0.42)), ((0.34, -0.14), (0.34, 0.42)),
                     ((0.0, -0.32), (0.0, -0.56)), ((-0.3, -0.56), (0.3, -0.56))):
            start = len(points)
            points += [(a[0], a[1], 0.09), (b[0], b[1], 0.09)]
            edges.append((start, start + 1))
        return points, edges
    if kind == "server":   # three units in a rack
        points, edges = [], []
        for y in (-0.4, 0.0, 0.4):
            unit, unit_edges = _box(0.5, 0.15, 0.3, y)
            edges += [(a + len(points), b + len(points)) for a, b in unit_edges]
            points += unit
        return points, edges
    if kind == "cloud":
        outline = [(-0.7, -0.3), (-0.74, 0.0), (-0.52, 0.18), (-0.34, 0.16), (-0.24, 0.44), (0.06, 0.52),
                   (0.3, 0.36), (0.36, 0.2), (0.6, 0.22), (0.74, 0.0), (0.68, -0.3)]
        count = len(outline)
        points = [(x, y, z) for z in (-0.16, 0.16) for x, y in outline]
        ring = [(i, (i + 1) % count) for i in range(count)]
        return points, ring + [(a + count, b + count) for a, b in ring] + [(i, i + count) for i in range(0, count, 2)]
    if kind == "tun":   # a network adapter: a flat box with its row of contacts
        points, edges = _box(0.62, 0.34, 0.24)
        for x in (-0.36, -0.12, 0.12, 0.36):
            start = len(points)
            points += [(x, -0.34, 0.24), (x, -0.52, 0.24)]
            edges.append((start, start + 1))
        return points, edges
    if kind == "vpn":   # a shield with some depth
        outline = [(-0.52, 0.46), (0.0, 0.62), (0.52, 0.46), (0.45, -0.08), (0.0, -0.6), (-0.45, -0.08)]
        points = [(x, y, z) for z in (-0.16, 0.16) for x, y in outline]
        ring = [(i, (i + 1) % 6) for i in range(6)]
        return points, ring + [(a + 6, b + 6) for a, b in ring] + [(i, i + 6) for i in range(6)]
    if kind == "relay":
        points = [(0.62, 0, 0), (-0.62, 0, 0), (0, 0.72, 0), (0, -0.72, 0), (0, 0, 0.62), (0, 0, -0.62)]
        return points, [(a, b) for a in range(6) for b in range(a + 1, 6) if a // 2 != b // 2]
    points, edges, steps, radius = [], [], 20, 0.74
    for latitude in (-45, 0, 45):            # rings round the globe
        start = len(points)
        lat = math.radians(latitude)
        for i in range(steps):
            lon = 2 * math.homerelay * i / steps
            points.append((radius * math.cos(lat) * math.cos(lon), radius * math.sin(lat),
                           radius * math.cos(lat) * math.sin(lon)))
        edges += [(start + i, start + (i + 1) % steps) for i in range(steps)]
    for meridian in range(3):                # rings through the poles
        start = len(points)
        lon = math.homerelay * meridian / 3
        for i in range(steps):
            a = 2 * math.homerelay * i / steps
            points.append((radius * math.cos(a) * math.cos(lon), radius * math.sin(a),
                           radius * math.cos(a) * math.sin(lon)))
        edges += [(start + i, start + (i + 1) % steps) for i in range(steps)]
    return points, edges


def fit(width: float, height: float, count: int = 5) -> tuple[float, float]:
    """(size of the shapes, how far to spread them). A wider window adds space, not bigger shapes. More than five
    shapes in the row make them smaller so the lines between stay long enough to see."""
    across, down = width / (14.2 + 3.0 * max(0, count - 5)), height / 4.1
    scale = min(across, down)
    return scale, across / scale


def screen_route(link: Link, path: list) -> list[tuple[float, float]]:
    """A lane on screen as straight runs with square corners: those stay crisp, which curves here do not.
    path is the lane already projected to screen points."""
    (ax, ay), (bx, by) = path[0][:2], path[-1][:2]
    low_a, low_b = link.a.startswith("vpn"), link.b.startswith("vpn")
    if link.lane == "wrap":
        level = ay + (by - ay) * WRAP_LEVEL     # between the first row's captions and the second's names
        corners = [(ax, ay), (ax + WRAP_OUT, ay), (ax + WRAP_OUT, level), (bx - WRAP_OUT, level),
                   (bx - WRAP_OUT, by), (bx, by)]
    elif link.lane == "proxy" or link.row or (low_a and low_b):
        corners = [(ax, ay), (bx, by)]
    elif link.lane == "direct" and low_b:          # Doxy down into the first shield
        middle = (ay + by) / 2
        corners = [(ax, ay), (ax, middle), (bx, middle), (bx, by)]
    elif low_b:                                    # down, then across into the shield
        corners = [(ax, ay), (ax, by), (bx, by)]
    elif low_a:                                    # across out of the shield, then up
        corners = [(ax, ay), (bx, ay), (bx, by)]
    else:                                          # under the row: down, across, up
        low = max(point[1] for point in path)
        corners = [(ax, ay), (ax, low), (bx, low), (bx, by)]
    # more points along each run, so packets move along it evenly; the corners stay exact
    lengths = [math.dist(a, b) for a, b in zip(corners, corners[1:])]
    total = sum(lengths) or 1.0
    out = [corners[0]]
    for (x1, y1), (x2, y2), length in zip(corners, corners[1:], lengths):
        pieces = max(1, round(24 * length / total))
        out += [(x1 + (x2 - x1) * i / pieces, y1 + (y2 - y1) * i / pieces) for i in range(1, pieces + 1)]
    return out


def label_point(route: list) -> tuple[float, float]:
    """The middle of the longest level run: where the words, the padlock and the slash belong."""
    runs, start = [], 0
    for i in range(1, len(route)):
        level = abs(route[i][1] - route[start][1]) < 0.6
        if not level:
            start = i
        elif i > start:
            runs.append((abs(route[i][0] - route[start][0]), start, i))
    if not runs:
        return route[len(route) // 2]
    _, first, last = max(runs)
    return (route[first][0] + route[last][0]) / 2, route[first][1]


def travelled(clock: float, offset: float, length: float) -> float:
    """How far along a line a packet is: the same speed in pixels on every line, short or long."""
    return (clock * PACKET_SPEED + offset) % (length or 1.0)


def at_distance(route: list, distance: float) -> tuple[float, float]:
    """The point this far along a route of straight runs."""
    for (x1, y1), (x2, y2) in zip(route, route[1:]):
        step = math.hypot(x2 - x1, y2 - y1)
        if distance <= step and step:
            t = distance / step
            return x1 + (x2 - x1) * t, y1 + (y2 - y1) * t
        distance -= step
    return route[-1][0], route[-1][1]


def positions(nodes: list[Node], stretch: float = 1.0) -> dict[str, tuple[float, float, float]]:
    row = [n for n in nodes if n.kind != "vpn" or n.row]
    span = (11.0 + 3.0 * max(0, len([n for n in row if not n.line]) - 5)) * stretch
    first = [n for n in row if not n.line]
    step = span / (max(len(first), len(row) - len(first)) - 1)
    where = {n.key: (-span / 2 + i * step, 0.0, 0.0) for i, n in enumerate(first)}
    where.update({n.key: (-span / 2 + i * step, SECOND_Y, 0.0)
                  for i, n in enumerate(n for n in row if n.line)})
    below = [n for n in nodes if n.kind == "vpn" and not n.row]
    for index, node in enumerate(below):   # centred under the row, entry on the left
        where[node.key] = ((index - (len(below) - 1) / 2) * 4.4 * stretch, VPN_Y, 0.0)
    return where


def lane_path(link: Link, where: dict, samples: int = 24) -> list[tuple[float, float, float]]:
    ax, ay, az = where[link.a]
    bx, by, bz = where[link.b]
    if link.lane == "wrap":      # out of the right of the first row, into the left of the second
        return [(ax + 0.95, ay, 0.0), (bx - 0.95, by, 0.0)]
    if link.lane == "proxy" or link.row:
        gap = 0.95 / max(0.001, abs(bx - ax))  # stop short of the shapes
        return [(ax + (bx - ax) * t, ay, az) for t in
                (gap + (1 - 2 * gap) * i / samples for i in range(samples + 1))]
    low_a, low_b = link.a.startswith("vpn"), link.b.startswith("vpn")
    if link.lane == "direct" and low_b:    # Doxy down into the first shield: one straight drop
        return [(ax + (bx - ax) * i / samples, -0.8 + (by + 0.62 + 0.8) * i / samples, 0.0)
                for i in range(samples + 1)]
    if low_a and low_b:                    # between two shields: straight along the bottom
        return [(ax + 0.75 + (bx - ax - 1.5) * i / samples, ay, 0.0) for i in range(samples + 1)]
    if low_a or low_b:                     # down from the row into a shield, or out of one back up
        x1, y1 = (ax + 0.75, ay) if low_a else (ax, -0.8)
        x2, y2 = (bx - 0.75, by) if low_b else (bx, -0.8)
        out = []
        for i in range(samples + 1):
            t = i / samples
            drop = math.sin(t * math.homerelay / 2) if low_b else 1 - math.cos(t * math.homerelay / 2)
            out.append((x1 + (x2 - x1) * t, y1 + (y2 - y1) * drop, 0.0))
        return out
    # direct lane: swings toward the viewer, so it reads as a separate road underneath
    out = []
    for i in range(samples + 1):
        t = i / samples
        bend = math.sin(math.homerelay * t)
        out.append((ax + (bx - ax) * t, -0.8 - 0.12 * bend, -0.8 * bend))
    return out


def kind_for(mix: tuple, n: int, towards_pc: bool) -> str:
    """Which protocol the n-th dot on a line stands for: the mix is shared out in proportion, the same way every frame."""
    pool = [kind for kind, count in mix for _ in range(max(1, min(count, 6)))]
    return pool[(n * 2 + (0 if towards_pc else 1)) % len(pool)] if pool else "tcp"


def _shade(colour: str, amount: float) -> str:
    """Blend toward the stage colour: far edges are dimmer, which gives depth. Also fakes glow."""
    a, b = (int(colour[i:i + 2], 16) for i in (1, 3, 5)), (int(STAGE[i:i + 2], 16) for i in (1, 3, 5))
    return "#" + "".join(f"{int(x * amount + y * (1 - amount)):02x}" for x, y in zip(a, b))


class SceneView(tk.Canvas):
    def __init__(self, parent):
        super().__init__(parent, height=HEIGHT, bg=STAGE, highlightthickness=0)
        self.nodes: list[Node] = []
        self.links: list[Link] = []
        self.clock = 0.0
        self.moving = True
        self._redraw_due = False
        self.on_eye = lambda: None          # the eye beside the VPN addresses was clicked
        self.on_node = lambda key: None     # a machine on the map was clicked (used while the route is being edited)
        self.is_editing = lambda: False     # while the route is edited, a click picks a route, not a card
        self.picked: str | None = None      # the machine whose "i" icon shows
        self.card_open = False
        self.revealed = False               # names and values on the card: hidden until [REVEAL]
        self._consumed = False
        self.bind("<Button-1>", self._clicked, add="+")
        self.flights = lambda: []           # Doxy's own requests on their way: (direction, 0..1)
        self._envelopes: list = []
        self._had_flights = False
        self.tag_bind("eye", "<Button-1>", lambda _e: self.on_eye())
        self._signature = ""
        self._structure = None
        self._queue: list[str] = []    # drawing commands, sent to Tk in one go per frame
        self._shown_dots: dict[int, tuple] = {}
        self._last_frame: float | None = None
        self._cost = 0.0
        self._tick_even = False
        self._timer = pacing.FineTimer()
        self.bind("<Destroy>", lambda e: self._timer.set(False))
        self._edges: dict[str, list] = {}
        self._locks: list = []
        self._eye: list = []
        self._dots: list[int] = []
        self.hold_until = 0.0              # no animation while the window is being moved or resized
        self._wh = (600, HEIGHT)           # size as last read: asking Tk for every point is very slow
        self.bind("<Configure>", self._resized)
        self.after(REST_MS, self._frame)

    # ---------- the info card ----------
    def _clicked(self, event) -> None:
        if self._consumed:              # the click was on the icon or the card itself
            self._consumed = False
            return
        key = self.node_at(event.x, event.y)
        self.on_node(key)
        if self.is_editing():
            return
        if key != self.picked:
            self.picked, self.card_open, self.revealed = key, False, False
        self._draw_card()

    def _hit(self, action) -> None:
        self._consumed = True
        action()
        self._draw_card()

    def _node_point(self, key: str):
        width, height, scale = self._size()
        where = positions(self.nodes, fit(width, SIZE_FOR, self._row_count())[1])
        if key not in where:
            return None
        x, y, _ = project(where[key], width, height, scale)
        return x, y, width, height

    def _draw_leaks(self) -> None:
        """A red wire through each leaking step; the lightning around it is drawn by _flash."""
        self.delete("leak")
        self._leak_keys = mapcard.leak_nodes(self.nodes, self.links) if self.nodes else []
        for key in self._leak_keys:
            spot = self._node_point(key)
            if spot is None:
                continue
            x, y = spot[0], spot[1]
            self.create_line(x - 70, y, x + 70, y, fill="#5A0E12", width=6, tags=("leak",))
            self.create_line(x - 70, y, x + 70, y, fill=MAP_BAD, width=2, tags=("leak",))
        self._flash(force=True)
        self._flow(force=True)

    def _flash(self, force: bool = False) -> None:
        """Red lightning leaking out of each hole. New bolts every 90 ms while the map moves; one still frame
        when motion is off."""
        keys = getattr(self, "_leak_keys", [])
        now = time.perf_counter()
        if not keys:
            self.delete("bolt")
            return
        if not force and (not self.moving or now - getattr(self, "_bolt_at", 0.0) < 0.22):
            return
        self._bolt_at = now
        self.delete("bolt")
        tick = int(now * 4.5) if self.moving else 7
        for n, key in enumerate(keys):
            spot = self._node_point(key)
            if spot is None:
                continue
            x, y = spot[0], spot[1]
            for strike in range(2):
                for k, line in enumerate(mapcard.bolt(tick * 7 + n * 31 + strike * 13, length=58.0, forks=1)):
                    flat = [v for px, py in line for v in (x + px, y + py)]
                    glow, core = ("#5A0E12", 5) if k == 0 else ("#3A0A0D", 3)
                    self.create_line(*flat, fill=glow, width=core, tags=("bolt", "leak"))
                    self.create_line(*flat, fill="#FF5A5A" if k == 0 else "#D9363E", width=1.5 if k == 0 else 1,
                                     tags=("bolt", "leak"))
        self.tag_raise("leak")
        if self.picked:
            self.tag_raise("mapcard")

    def _flow(self, force: bool = False) -> None:
        """LOCKED DOWN: purple lightning runs along the whole chain, end to end, one colour per link kind."""
        if not mapcard.sealed_chain(self.nodes, self.links) or not getattr(self, "_paths", None):
            if getattr(self, "_flowing", False):
                self.delete("flow")
                self._flowing = False
            return
        now = time.perf_counter()
        if not force and (not self.moving or now - getattr(self, "_flow_at", 0.0) < 0.06):
            return
        self._flow_at, self._flowing = now, True
        self.delete("flow")
        rnd = mapcard._Rand(int(now * 17))
        for index, link in enumerate(k for k in self.links if k.lane == "proxy" and k.status != "off"):
            route = self._paths.get((link.a, link.b, link.lane), [])
            if len(route) < 2:
                continue
            colour = mapcard.flow_colour(link)
            flat = [v for x, y in route for v in (x, y)]
            self.create_line(*flat, fill=_shade(colour, 0.35), width=5, tags=("flow",))
            length = sum(math.hypot(b[0] - a[0], b[1] - a[1]) for a, b in zip(route, route[1:]))
            if length < 10:
                continue
            bolt = []                  # lightning along the whole wire, new shape every frame
            for i in range(13):
                x, y = at_distance(route, length * i / 12)
                wobble = 0 if i in (0, 12) else (rnd.next() - 0.5) * 10
                bolt += [x + (rnd.next() - 0.5) * 2, y + wobble]
            self.create_line(*bolt, fill=_shade(colour, 0.55), width=4, tags=("flow",))
            self.create_line(*bolt, fill=colour, width=2, tags=("flow",))
            head = ((now * 160.0) + index * 53) % length      # a bright spark runs from this PC outwards
            hx, hy = at_distance(route, head)
            self.create_oval(hx - 3, hy - 3, hx + 3, hy + 3, fill="#F3E8FF", outline=colour, tags=("flow",))
        self.tag_raise("flow")
        self.tag_raise("on-top")
        if self.picked:
            self.tag_raise("mapcard")

    def _draw_card(self) -> None:
        self._draw_leaks()
        self.delete("mapcard")
        if not self.card_open and getattr(self, "_card_height", 0):
            self._card_height = 0
            self._rebuild_height()
        if not self.picked or not self.nodes:
            return
        spot = self._node_point(self.picked)
        if spot is None:
            self.picked = None
            return
        c = mapcard.CARD
        x, y, width, height = spot
        ix, iy = x + 30, y - 42
        self.create_rectangle(ix - 9, iy - 9, ix + 9, iy + 9, fill=c["header"],
                              outline=c["accent"], width=2 if self.card_open else 1, tags=("mapcard", "mapicon"))
        self.create_text(ix, iy, text="i", fill=c["accent"], font=LABEL, tags=("mapcard", "mapicon"))
        self.tag_bind("mapicon", "<Button-1>", lambda _e: self._hit(lambda: setattr(self, "card_open", not self.card_open)))
        if self.card_open:
            self._draw_card_body(ix + 16, iy - 9, width, height)
        self.tag_raise("mapcard")

    def _draw_card_body(self, left: float, top: float, width: float, height: float) -> None:
        c = mapcard.CARD
        header, level, rows = mapcard.rows(self.picked, self.nodes, self.links)
        w = 300
        if left + w > width - 4:
            left = max(4, left - w - 40)
        colour = {"ok": c["ok"], "warn": c["warn"], "bad": c["bad"]}
        tags = ("mapcard", "mapcardbody")
        frame = self.create_rectangle(left, top, left + w, top + 10, fill=c["body"], outline=c["accent"], tags=tags)
        self.create_rectangle(left + 1, top + 1, left + w - 1, top + 22, fill=c["header"], outline="", tags=tags)
        self.create_line(left + 1, top + 22, left + w - 1, top + 22, fill=c["line"], tags=tags)
        self.create_text(left + 8, top + 12, anchor="w", text=header, fill=c["accent"], font=LABEL, tags=tags)
        secret = any(r[2] for r in rows)
        badge = "[HIDE]" if self.revealed else "[REVEAL]"
        if secret:
            self.create_text(left + w - 30, top + 12, anchor="e", text=badge, font=VALUE, fill=c["muted"],
                             tags=("mapcard", "mapcardreveal"))
            self.tag_bind("mapcardreveal", "<Button-1>",
                          lambda _e: self._hit(lambda: setattr(self, "revealed", not self.revealed)))
        self.create_text(left + w - 10, top + 12, anchor="e", text="x", font=VALUE, fill=c["muted"],
                         tags=("mapcard", "mapcardclose"))
        self.tag_bind("mapcardclose", "<Button-1>", lambda _e: self._hit(lambda: setattr(self, "card_open", False)))
        self.tag_bind("mapcardbody", "<Button-1>", lambda _e: setattr(self, "_consumed", True))
        cursor = top + 30
        for name, value, hidden, row_level in rows:
            self.create_text(left + 8, cursor, anchor="nw", text=f"> {name}", fill=c["ok"], font=VALUE, tags=tags)
            text = mapcard.shown_value(value, hidden, self.revealed)
            item = self.create_text(left + 84, cursor, anchor="nw", text=text, width=w - 94, font=VALUE,
                                    fill=colour.get(row_level, c["muted"] if hidden and not self.revealed else c["text"]),
                                    tags=tags)
            box = self.bbox(item)
            cursor = (box[3] if box else cursor + 14) + 4
        self.coords(frame, left, top, left + w, cursor + 4)
        if cursor + 12 > height:               # the map grows to fit the whole card; it shrinks back on close
            self._card_height = int(cursor + 12)
            self.configure(height=self._card_height)

    def _rebuild_height(self) -> None:
        low = any(n.kind == "vpn" and not n.row for n in self.nodes)
        two = any(n.line for n in self.nodes)
        self.configure(height=HEIGHT + (SECOND_ROW if two else VPN_EXTRA if low else 0))

    def _resized(self, _event=None) -> None:
        """A new size only moves what is already drawn. Building it all again is what lagged."""
        if self._edges:
            self._request_redraw()
        else:
            self._rebuild()
        if getattr(self, "_card_due", None):          # wait for the size to settle; the map itself moves now
            self.after_cancel(self._card_due)
        self._card_due = self.after(200, self._draw_card)

    def show(self, nodes: list[Node], links: list[Link]) -> None:
        structure = (tuple((n.key, n.kind) for n in nodes), tuple((k.a, k.b, k.lane) for k in links))
        looks = repr((nodes, [(k.status, bool(k.count), k.tag, k.tag_state, k.lock) for k in links]))
        self.nodes, self.links = nodes, links
        if structure != self._structure:
            self._structure, self._signature = structure, looks
            self._rebuild()
        elif looks != self._signature:
            self._signature = looks
            self._restyle()
        if self.card_open:
            self._draw_card()      # live numbers on an open card

    def _restyle(self) -> None:
        """New colours and words on the items that are already there."""
        if not self._edges:
            return
        for index, (_, strands, cross, tag) in enumerate(self._link_items):
            link = self.links[index]
            self._link_items[index] = (link, strands, cross, tag)
            colour, slash_colour = line_look(link.status)
            self.itemconfigure(strands[0], fill=colour)
            for item in cross:
                self.itemconfigure(item, state="normal" if slash_colour else "hidden")
            self.itemconfigure(cross[1], fill=slash_colour or SLASH_GREY)
            self.itemconfigure(tag, text=link.tag, fill=TAG_COLOUR.get(link.tag_state, MUTED))
            self._style_lock(self._locks[index], "" if link.status in ("off", "bad") else link.lock)
        for node in self.nodes:
            entry = self._edges[node.key]
            entry[5] = node
            title, (mark, value) = entry[3], entry[4]
            self.itemconfigure(title, text=node.title.upper(), fill="#F0F0FF" if node.status != "off" else MUTED)
            self.itemconfigure(mark, fill=STATUS_COLOUR[node.status])
            self.itemconfigure(value, text=node.value)
            self.itemconfigure(self._notes[node.key], text=node.note)
        self._style_eye()
        self._view_key = None   # a lock or the eye may have changed shape: place everything again
        self._move()

    def set_animated(self, on: bool) -> None:
        """Off holds the picture still and removes the moving packets. Colours stay live."""
        self.moving = on
        self._last_frame = None
        self._move()

    def _request_redraw(self) -> None:
        """New sizes arrive far faster than the screen needs. Draw at most once per frame."""
        if not self._redraw_due:
            self._redraw_due = True
            self.after(pacing.FAST_MS, self._redraw_now)

    def _redraw_now(self) -> None:
        if self._redraw_due and self.winfo_exists():
            self._redraw_due = False
            self._move()

    # ----- drawing: items are created once, then only moved -----
    def _row_count(self) -> int:
        return len([n for n in self.nodes if (n.kind != "vpn" or n.row) and not n.line])

    def _size(self):
        width = max(self.winfo_width(), 600)
        height = HEIGHT   # the row keeps its size; the extra space for the VPN is added below it
        self._wh = (width, height)
        return width, height, fit(width, SIZE_FOR, self._row_count())[0]

    def node_at(self, x: float, y: float, reach: float = 55.0):
        """The key of the machine nearest a click, or None when the click is not near one."""
        if not self.nodes:
            return None
        width, height, scale = self._size()
        where = positions(self.nodes, fit(width, SIZE_FOR, self._row_count())[1])
        found = [(math.hypot(px - x, py - y), n.key) for n in self.nodes
                 for px, py, _ in [project(where[n.key], width, height, scale)]]
        near = min(found, default=(reach + 1, None))
        return near[1] if near[0] <= reach else None

    def _rebuild(self):
        if not self.nodes:
            return
        self.delete("all")
        low = any(n.kind == "vpn" and not n.row for n in self.nodes)
        two = any(n.line for n in self.nodes)
        self.configure(height=HEIGHT + (SECOND_ROW if two else VPN_EXTRA if low else 0))
        self._edges = {}
        self._notes: dict[str, int] = {}
        self._fills: dict[int, str] = {}
        self._view_key = None
        self._paths: dict = {}
        self._queue = []
        self._shown_dots = {}
        self._shown_tris = {}
        self._floor_lines = []
        step = 0.8
        for a in range(-9, 10):
            x = a * step
            for b in range(-3, 4):  # short pieces, so each can fade on its own
                z = b * step
                fade = GRID_STRENGTH * max(0.0, 1.0 - (abs(x) / 8.0) ** 2 - max(0.0, z) * 0.14)
                self._floor_lines.append((self.create_line(0, 0, 0, 0, fill=_shade(GRID_COLOUR, fade)),
                                          (x, -1.35, z), (x, -1.35, z + step)))
        for b in range(-3, 5):
            z = b * step
            for a in range(-9, 9):
                x = a * step
                fade = GRID_STRENGTH * max(0.0, 1.0 - ((x + step / 2) / 8.0) ** 2 - max(0.0, z) * 0.14)
                self._floor_lines.append((self.create_line(0, 0, 0, 0, fill=_shade(GRID_COLOUR, fade)),
                                          (x, -1.35, z), (x + step, -1.35, z)))
        self._link_items = []
        for link in self.links:
            colour, slash_colour = line_look(link.status)
            line = self.create_line(0, 0, 0, 0, fill=colour, width=2, capstyle="butt", joinstyle="miter")
            shown = "normal" if slash_colour else "hidden"
            slash = [self.create_oval(0, 0, 0, 0, fill=STAGE, outline=STAGE, state=shown),   # a gap in the line
                     self.create_line(0, 0, 0, 0, fill=slash_colour or SLASH_GREY, width=2, capstyle="round",
                                      state=shown)]
            tag = self.create_text(0, 0, fill=TAG_COLOUR.get(link.tag_state, MUTED), font=VALUE, text=link.tag,
                                   justify="center")
            self._link_items.append((link, (line,), slash, tag))
        self._side: dict[int, bool] = {}   # core edges: is each one in front of the heart right now?
        self._order: list[str] = []        # shapes, farthest from the camera first
        for node in self.nodes:
            first = self.create_line(0, 0, 0, 0, state="hidden")   # marks where this shape's items begin
            points, edges = shape(node.icon or node.kind)
            halos = [self.create_line(0, 0, 0, 0, width=4, capstyle="round", tags="halo") for _ in edges]
            lines = [self.create_line(0, 0, 0, 0, width=1, capstyle="round") for _ in edges]
            heart = []
            if node.kind == "core":  # solid octahedron inside the Doxy wireframe
                heart = [self.create_polygon(0, 0, 0, 0, 0, 0, outline="") for _ in range(8)]
            title = self.create_text(0, 0, text=node.title.upper(), font=LABEL,
                                     fill="#F0F0FF" if node.status != "off" else MUTED)
            mark = self.create_rectangle(0, 0, 0, 0, width=0, fill=STATUS_COLOUR[node.status])
            value = self.create_text(0, 0, text=node.value, font=VALUE, fill=MUTED, justify="center",
                                     anchor="n")
            note = self.create_text(0, 0, text=node.note, font=VALUE, fill=MUTED, justify="center", anchor="n")
            self._notes[node.key] = note
            self.addtag_withtag(f"shape-{node.key}", note)
            self._edges[node.key] = [points, edges, list(zip(halos, lines)), title, (mark, value), node, heart]
            for item in (first, *halos, *lines, *heart, title, mark, value):
                self.addtag_withtag(f"shape-{node.key}", item)
        self._locks = [self._make_lock() for _ in self.links]
        for items, link in zip(self._locks, self.links):
            self._style_lock(items, "" if link.status in ("off", "bad") else link.lock)
        self._eye = [self.create_rectangle(0, 0, 0, 0, fill=STAGE, outline="", tags="eye"),
                     self.create_line(0, 0, 0, 0, 0, 0, smooth=True, tags="eye"),
                     self.create_line(0, 0, 0, 0, 0, 0, smooth=True, tags="eye"),
                     self.create_oval(0, 0, 0, 0, outline="", tags="eye"),
                     self.create_line(0, 0, 0, 0, width=2, tags="eye")] \
            if any(n.eye for n in self.nodes) else []
        self._style_eye()
        for item in [part for lock in self._locks for part in lock] + self._eye:
            self.addtag_withtag("on-top", item)
        # a packet is a small cube seen as a diamond, with a short fading tail
        self._dots = [self.create_rectangle(0, 0, 0, 0, state="hidden", width=1) for _ in range(PACKETS)]
        self._tris = [self.create_polygon(0, 0, 0, 0, 0, 0, state="hidden", width=1) for _ in range(PACKETS)]   # diamonds and triangles
        self._shown_tris = {}
        self._ease: dict = {}
        self._envelopes = [(self.create_rectangle(0, 0, 0, 0, width=1, state="hidden"),
                            self.create_line(0, 0, 0, 0, 0, 0, width=1, state="hidden"),
                            self.create_text(0, 0, font=LABEL, fill="#F0F0FF", anchor="w", state="hidden"))
                           for _ in range(ENVELOPES)]
        for trio in self._envelopes:
            for item in trio:
                self.addtag_withtag("on-top", item)
        for item in self._dots + self._tris:
            self.addtag_withtag("on-top", item)
        self._move()
        self._draw_card()

    def _place(self, item: int, *points: float) -> None:
        self._queue.append(f"{self._w} coords {item} " + " ".join(f"{v:.1f}" for v in points))

    def _paint(self, item: int, options: str) -> None:
        self._queue.append(f"{self._w} itemconfigure {item} {options}")

    def _flush(self) -> None:
        if self._queue:
            self.tk.eval("\n".join(self._queue))
            self._queue.clear()

    def _move(self, shapes: bool = True):
        if not self._edges:
            return
        width, height, scale = self._size()
        def see(point):
            return project(point, width, height, scale)

        stretch = fit(width, SIZE_FOR, self._row_count())[1]
        where = positions(self.nodes, stretch)
        view_key = (width, height)
        still = view_key == self._view_key  # nothing but the shapes and packets can have moved
        self._view_key = view_key
        for item, a, b in [] if still else self._floor_lines:
            (x1, y1, _), (x2, y2, _) = (see((p[0] * stretch, p[1], p[2])) for p in (a, b))
            self.coords(item, x1, y1, x2, y2)
        paths = self._paths if still else {}
        self._paths = paths
        for index, (link, strands, cross, tag) in [] if still else enumerate(self._link_items):
            path = screen_route(link, [see(p) for p in lane_path(link, where)])
            paths[(link.a, link.b, link.lane)] = path
            self.coords(strands[0], *[value for point in path for value in point])
            mx, my = label_point(path)
            self.coords(cross[0], mx - 7, my - 7, mx + 7, my + 7)
            self.coords(cross[1], mx - 5, my + 7, mx + 5, my - 7)
            self._place_lock(self._locks[index], mx, my, link.lock)
            # a row line's words sit in the clear band between the names and the shapes
            if link.lane == "wrap":     # in the clear band above the first shape of the second row
                bx, by, _ = see(where[link.b])
                self.coords(tag, bx, ROW_WORDS_Y + (by - ORIGIN_Y))
            elif link.lane == "proxy" or link.row:   # the band above its own row
                self.coords(tag, mx, ROW_WORDS_Y + (my - ORIGIN_Y))
            else:
                self.coords(tag, mx, my + 24)
        extra = max((n.value.count("\n") for n in self.nodes), default=0)   # lines past the first, in any value
        for key, (points, edges, lines, title, (mark, value), node, heart) in \
                (self._edges.items() if shapes or not still else []):
            ox, oy, oz = where[key]
            turn = 0.55 + self.clock * {"core": 0.28, "hop": 0.18, "net": 0.12}.get(node.kind, 0.0)
            if node.kind == "pc":
                turn = 0.12
            if node.kind in ("vpn", "tun"):
                turn = 0.3
            if node.status == "off":
                turn = 0.12 if node.kind == "pc" else 0.6
            if node.icon:
                turn = 0.3   # a machine picture has a front: it does not spin
            c, s = math.cos(turn), math.sin(turn)
            flat = [see((ox + x * c - z * s, oy + y, oz + x * s + z * c)) for x, y, z in points]
            colour = {"off": IDLE, "unknown": MAP_WAIT, "bad": MAP_BAD}.get(node.status, PURPLE)
            bright = {PURPLE: VIOLET}.get(colour, colour)
            shades = [bright, _shade(colour, 0.72), _shade(colour, 0.36)]
            halo = [_shade(colour, amount) for amount in (0.26, 0.15, 0.07)]
            middle = see((ox, oy, oz))[2]
            for (a, b), (under, item) in zip(edges, lines):
                depth = (flat[a][2] + flat[b][2]) / 2 - middle
                if heart:   # edges nearer than the centre go over the solid inside, the rest under it
                    self._stack_round_heart(under, item, depth < 0, heart)
                near = 0 if depth < -0.2 else (1 if depth < 0.25 else 2)
                for strand, shade in ((under, halo[near]), (item, shades[near])):
                    self._place(strand, flat[a][0], flat[a][1], flat[b][0], flat[b][1])
                    if self._fills.get(strand) != shade:  # recolour only when it changes
                        self._fills[strand] = shade
                        self._paint(strand, f"-fill {shade}")
            if heart:
                self._draw_heart(heart, see, (ox, oy, oz), -self.clock * 0.5, colour)
            if still:
                continue
            x = see((ox, oy, oz))[0]
            if node.kind == "vpn":   # names go under their own shield, not up with the row
                low = see((ox, oy, oz))[1]
                self.coords(title, x, low + 52)
                self.coords(value, x, low + 62)
                self.coords(mark, x - 9, low + 42, x + 9, low + 44)
                if node.eye:
                    self._place_eye(self.bbox(title)[2] + 20, low + 52)
                continue
            drop = see((ox, oy, oz))[1] - ORIGIN_Y if node.line else 0
            self.coords(title, x, NAMES_Y + drop)  # every name in a row on one straight line
            self.coords(value, x, NAMES_Y + 9 + drop)
            below = NAMES_Y + 27 + drop + 12 * extra   # under the last line of the value, on one straight line
            self.coords(mark, x - 9, below, x + 9, below + 2)
            self.coords(self._notes[key], x, see((ox, oy, oz))[1] + NOTE_BELOW)
        if not still:   # only a change of view can change which shape is nearer
            self._stack_shapes({key: see(where[key])[2] for key in self._edges})
        self._move_dots(paths)
        self._flush()
        self._move_envelopes(paths)

    # ----- envelopes: one per request Doxy itself is making -----
    def _road(self, paths: dict) -> list:
        """The drawn path from Doxy to the Internet: along the route, straight out when there is none, or
        down through the VPN's shields when that is where its straight-out traffic goes."""
        if any(n.key == "core" and n.status == "off" for n in self.nodes):
            return []                  # Doxy is not carrying anything: its requests have no road to fly along
        links = [k for k in self.links if k.a != "pc" and (k.lane == "proxy" or k.row) and k.status != "off"]
        if not links:
            links = [k for k in self.links if k.lane == "direct" and k.a == "core"]
            links += [k for k in self.links if k.lane == "vpn" and k.a != "pc"]
        road = []
        for link in links:
            road += paths.get((link.a, link.b, link.lane), [])
        return road

    def _move_envelopes(self, paths: dict) -> None:
        road = self._road(paths) if self.moving else []
        found = self.flights() if len(road) > 1 else []
        bunches: list = []                     # [x, y, kind, how many]: ones on top of each other are counted
        for kind, along in found:
            x, y = self._along(road, 1.0 - along if kind == "back" else along)
            for bunch in bunches:
                if bunch[2] == (kind == "back") and bunch[4] == (kind == "lost") and abs(bunch[0] - x) < 18:
                    bunch[3] += 1
                    break
            else:
                bunches.append([x, y, kind == "back", 1, kind == "lost"])
        for index, (box, flap, count) in enumerate(self._envelopes):
            if index >= len(bunches):
                for item in (box, flap, count):
                    self.itemconfigure(item, state="hidden")
                continue
            x, y, back, many, lost = bunches[index]
            fill, edge = ("#F0F0FF", VIOLET) if back else (PURPLE, "#F0F0FF")   # reply: white; request: purple
            if lost:
                fill, edge = ("#FF4D4D", "#FFFFFF")                              # sent, never answered: red
            self.coords(box, x - 9, y - 6, x + 9, y + 6)
            self.coords(flap, x - 9, y - 6, x, y + 1, x + 9, y - 6)
            self.coords(count, x + 12, y + 9)
            self.itemconfigure(box, state="normal", fill=fill, outline=edge)
            self.itemconfigure(flap, state="normal", fill=edge)
            self.itemconfigure(count, state="normal" if many > 1 else "hidden", text=f"×{many}" if many > 1 else "")

    # ----- what covers what: farther from the camera is drawn first -----
    def _stack_round_heart(self, under: int, line: int, front: bool, heart: list[int]) -> None:
        if self._side.get(line) == front:
            return                      # restack only when an edge crosses from back to front or the reverse
        self._side[line] = front
        if front:                       # glow first, then its line, both above every face of the heart
            self.tag_raise(under, heart[-1])
            self.tag_raise(line, under)
        else:
            self.tag_lower(line, heart[0])
            self.tag_lower(under, line)

    def _stack_shapes(self, away: dict[str, float]) -> None:
        order = sorted(away, key=lambda key: -away[key])
        if order == self._order:
            return
        self._order = order
        for key in order:
            self.tag_raise(f"shape-{key}")   # keeps the order inside the shape
        self.tag_raise("on-top")

    # ----- padlocks and the eye -----
    @staticmethod
    def _lock_points(x: float, y: float, state: str) -> dict:
        """Body rectangle and shackle line. Closed: both ends in the body. Open: one end lifted clear."""
        top = y - 1
        lift = 0 if state in ("locked", "unknown") else 5
        shackle = [x - 4, top, x - 4, top - 5, x - 3, top - 8, x, top - 9, x + 3, top - 8, x + 4, top - 5,
                   x + 4, top]
        if lift:   # the free end swings up and out; the other stays in the body
            shackle = [x - 4, top, x - 4, top - 7, x - 2, top - 11, x + 2, top - 12, x + 6, top - 11,
                       x + 8, top - 8, x + 8, top - lift]
        return {"back": (x - 12, y - 15, x + 13, y + 11), "body": (x - 6, top, x + 6, top + 9),
                "shackle": shackle}

    def _make_lock(self) -> list[int]:
        return [self.create_oval(0, 0, 0, 0, fill=STAGE, outline=""),
                self.create_line(0, 0, 0, 0, 0, 0, width=2, capstyle="round"),
                self.create_rectangle(0, 0, 0, 0, width=0),
                self.create_text(0, 0, text="?", font=LABEL, fill=STAGE)]

    def _style_lock(self, items: list[int], state: str) -> None:
        shown = "normal" if state else "hidden"
        colour = LOCK_COLOUR.get(state, IDLE)
        back, shackle, body, query = items
        self.itemconfigure(back, state=shown)
        self.itemconfigure(shackle, state=shown, fill=colour)
        self.itemconfigure(body, state=shown, fill=colour)
        self.itemconfigure(query, state="normal" if state == "unknown" else "hidden")

    def _place_lock(self, items: list[int], x: float, y: float, state: str) -> None:
        back, shackle, body, query = items
        if state == "local":   # a little screen on a stand
            self.coords(back, x - 12, y - 12, x + 13, y + 12)
            self.coords(body, x - 8, y - 7, x + 9, y + 4)
            self.coords(shackle, x, y + 4, x, y + 8, x - 5, y + 8, x + 6, y + 8)
            self.coords(query, x, y + 3)
            return
        points = self._lock_points(x, y, state)
        self.coords(back, *points["back"])
        self.coords(shackle, *points["shackle"])
        self.coords(body, *points["body"])
        self.coords(query, x, y + 3)

    def _style_eye(self) -> None:
        node = next((n for n in self.nodes if n.eye), None)
        if not self._eye or node is None:
            return
        colour = "#F0F0FF" if node.eye == "shown" else "#9A9AA8"
        _, upper, lower, pupil, slash = self._eye
        self.itemconfigure(upper, fill=colour)
        self.itemconfigure(lower, fill=colour)
        self.itemconfigure(pupil, fill=colour)
        self.itemconfigure(slash, fill=colour, state="normal" if node.eye == "shown" else "hidden")

    def _place_eye(self, x: float, y: float) -> None:
        if not self._eye:
            return
        area, upper, lower, pupil, slash = self._eye
        self.coords(area, x - 14, y - 10, x + 14, y + 10)   # the whole box takes the click
        self.coords(upper, x - 11, y, x, y - 8, x + 11, y)
        self.coords(lower, x - 11, y, x, y + 8, x + 11, y)
        self.coords(pupil, x - 3, y - 3, x + 3, y + 3)
        self.coords(slash, x - 8, y + 7, x + 8, y - 7)

    def _draw_heart(self, faces, see, centre, turn, colour):
        c, s = math.cos(turn), math.sin(turn)
        tips = [(0.26, 0, 0), (-0.26, 0, 0), (0, 0.3, 0), (0, -0.3, 0), (0, 0, 0.26), (0, 0, -0.26)]
        flat = [see((centre[0] + x * c - z * s, centre[1] + y, centre[2] + x * s + z * c)) for x, y, z in tips]
        triples = [(a, b, d) for a in (0, 1) for b in (2, 3) for d in (4, 5)]
        order = sorted(triples, key=lambda t: -sum(flat[i][2] for i in t))  # far faces first
        for rank, (item, face) in enumerate(zip(faces, order)):
            self._place(item, *[v for i in face for v in flat[i][:2]])
            shade = _shade(colour, 0.22 + 0.09 * rank)
            if self._fills.get(item) != shade:
                self._fills[item] = shade
                self._paint(item, f"-fill {shade}")

    @staticmethod
    def _along(path, t: float) -> tuple[float, float]:
        f = min(1.0, max(0.0, t)) * (len(path) - 1)
        i = min(int(f), len(path) - 2)
        return (path[i][0] + (path[i + 1][0] - path[i][0]) * (f - i),
                path[i][1] + (path[i + 1][1] - path[i][1]) * (f - i))

    def _move_dots(self, paths: dict):
        """Small squares riding on the line itself. White come towards This PC (download), violet go away
        (upload). More bytes a second means more of them; their speed never changes."""
        used = used_tris = 0
        for link in self.links if self.moving else []:   # animations off: no packets at all
            path = paths.get((link.a, link.b, link.lane))
            if not path or link.status in ("off", "bad"):
                continue
            length = sum(math.dist(a[:2], b[:2]) for a, b in zip(path, path[1:]))
            lock = label_point(path) if link.lock else None
            for rate, colour, towards_pc in ((link.down, DOWN_COLOUR, True), (link.up, UP_COLOUR, False)):
                key = (link.a, link.b, link.lane, towards_pc)
                level = self._eased(key, dots_level(rate))      # the amount eases toward its target: no jumps
                gap = max(60.0, length / 4)                      # dots keep one spacing, so adding one moves no other
                for n in range(math.ceil(level)):
                    if used >= len(self._dots):
                        break
                    here = (n + (0.0 if towards_pc else 0.5)) * gap
                    far = travelled(self.clock, here, length)
                    size = (1.5 + 1.5 * min(1.0, level - n)) * (0.4 + 0.6 * taper(far, length))
                    x, y = at_distance(path, length - far if towards_pc else far)
                    if lock and math.dist((x, y), lock) < LOCK_CLEAR:
                        continue
                    shape = SHAPES.get(kind_for(link.mix, n, towards_pc), "diamond")
                    if shape == "square":
                        square = self._dots[used]
                        self._place(square, x - size, y - size, x + size, y + size)
                        if self._shown_dots.get(used) != colour:
                            self._shown_dots[used] = colour
                            self._paint(square, f"-fill {colour} -outline {STAGE} -state normal")
                        used += 1
                    elif used_tris < len(self._tris):
                        s = size * 1.5
                        corners = (x, y - s, x + s, y, x, y + s, x - s, y) if shape == "diamond" \
                            else (x, y - s, x + s, y + s, x - s, y + s)
                        item = self._tris[used_tris]
                        self._place(item, *corners)
                        if self._shown_tris.get(used_tris) != colour:
                            self._shown_tris[used_tris] = colour
                            self._paint(item, f"-fill {colour} -outline {STAGE} -state normal")
                        used_tris += 1
        for index in [i for i in self._shown_dots if i >= used]:
            del self._shown_dots[index]
            self._paint(self._dots[index], "-state hidden")
        for index in [i for i in self._shown_tris if i >= used_tris]:
            del self._shown_tris[index]
            self._paint(self._tris[index], "-state hidden")

    def _eased(self, key, target: float) -> float:
        """Move a stored amount toward its target by the real time since the last frame (about half a second)."""
        now = self.clock
        value, before = self._ease.get(key, (target, now))
        value += (target - value) * (1.0 - math.exp(-max(0.0, now - before) / 0.5))
        self._ease[key] = (value, now)
        return value if abs(value - target) > 0.02 else target

    def has_packets(self) -> bool:
        return bool(self.moving and self.flights()) or any(
            link.status not in ("off", "bad") and (dots_for(link.down) or dots_for(link.up))
            for link in self.links)

    def _on_screen(self) -> bool:
        """False when hidden, minimised or scrolled out of view."""
        if not self.winfo_viewable() or self.winfo_toplevel().state() in ("withdrawn", "iconic"):
            return False
        holder = self.master
        while holder is not None and holder.winfo_class() != "Canvas":
            holder = holder.master
        if holder is None:
            return True
        top, bottom = holder.winfo_rooty(), holder.winfo_rooty() + holder.winfo_height()
        return self.winfo_rooty() + self.winfo_height() > top and self.winfo_rooty() < bottom

    def _frame(self):
        if not self.winfo_exists():
            return
        # envelopes also move over a path that is only standing by; one more frame clears the last of them
        flying = bool(self.flights())
        running = flying or self._had_flights or any(n.key == "core" and n.status == "ok" for n in self.nodes)
        self._had_flights = flying
        resting = time.perf_counter() < self.hold_until
        if getattr(self, "_leak_keys", None) and self._on_screen():
            self._flash()
        if self._on_screen():
            self._flow()
        if resting or not (self.moving and running and self._on_screen()):
            self._timer.set(False)
            self._last_frame = None
            self.after(REST_MS, self._frame)
            return
        started = time.perf_counter()
        front = pacing.in_front(self.winfo_id())
        self._timer.set(front)
        self.clock += pacing.step_seconds(started, self._last_frame)
        self._last_frame = started
        packets = self.has_packets()
        self._tick_even = not self._tick_even
        # while packets run at 60, the slowly turning shapes only need every second frame
        self._move(shapes=self._tick_even or not (packets and front))
        if self.picked:
            self.tag_raise("mapcard")
        self.update_idletasks()   # paint now, so the cost below includes painting
        self._cost = 0.8 * self._cost + 0.2 * (time.perf_counter() - started) * 1000
        spent = (time.perf_counter() - started) * 1000
        self.after(max(1, int(pacing.interval_ms(front, packets, self._cost) - spent)), self._frame)

    def summary(self) -> str:
        """One line of plain numbers under the picture."""
        total = {"proxy": (0.0, 0.0, 0), "direct": (0.0, 0.0, 0)}
        for link in self.links:
            if link.a == "core":
                total[link.lane] = (link.down, link.up, link.count)
        names = {"proxy": "Through your route", "direct": "Through Doxy, skipping your route"}
        key = "\nDots:  green = download, red = upload.  Square = TCP / web,  diamond = UDP,  triangle = DNS" \
              "\nPadlocks:  closed = encrypted on that step    open = can be seen    red open = " \
              "unencrypted traffic now    ? = not proven    computer = stays on this PC"
        return "     ".join(f"{names[name]}: {c} open, ↓ {human_bytes(d)}/s ↑ {human_bytes(u)}/s"
                            for name, (d, u, c) in total.items()) + key
