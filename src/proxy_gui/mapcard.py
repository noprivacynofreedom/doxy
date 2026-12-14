"""The small info card on the 3D map: click a machine, then its "i" icon.

Privacy first: the card leads with how the traffic is protected going in and coming out of this step, and whether
this step can open it (the "hole"). Names, addresses and live values stay hidden until you press [REVEAL], and are
hidden again when you pick another step or leave the tab. Pure functions here; scene.py draws them.
"""
from __future__ import annotations

from .api import human_bytes

LOCK_WORDS = {"locked": "encrypted", "open": "CAN BE SEEN", "plain": "UNENCRYPTED NOW", "unknown": "not proven",
              "local": "stays on this PC", "": "-"}
ROLE = {"pc": "this computer", "core": "Doxy on this PC", "hop": "proxy server / hop", "net": "the internet",
        "vpn": "VPN server"}
CARD = {"stage": "#07070B", "body": "#141118", "header": "#181220", "line": "#3A1F4F", "accent": "#A855F7",
        "text": "#EEEEEE", "muted": "#AAAAAA", "ok": "#6FD1A6", "bad": "#EF4444", "warn": "#E0A552"}


def _first_line(text: str) -> str:
    return text.split("\n")[0].strip().lower() if text else ""


def side(link) -> str:
    if link is None:
        return "-"
    words = LOCK_WORDS.get(link.lock, link.lock or "-")
    tag = _first_line(link.tag)
    return f"{words}" + (f" ({tag})" if tag else "")


def seal(node, inbound, outbound, exit_step: bool = False) -> tuple[str, str]:
    """("ok" | "warn" | "bad", words) for whether this step keeps the traffic sealed.
    exit_step: the way out of this step goes to the internet. Every chain ends in plain internet somewhere, so an
    open link there is the normal exit, not a hole."""
    if node.kind == "net":
        return "warn", "exit: past here only the site's own HTTPS protects you"
    if node.kind in ("pc", "core"):
        return "ok", "your own computer"
    if exit_step:
        if inbound is not None and inbound.lock in ("open", "plain"):
            return "bad", "HOLE: traffic arrives here readable"
        if inbound is not None and inbound.lock == "locked":
            if node.kind == "hop":
                return "warn", "sealed to here. This is the exit: this server sees which sites you visit"
            return "ok", "sealed all the way to here. This is the exit: sites see this server, not you"
        return "warn", "this is the exit, but the way in is not proven"
    locks = [link.lock for link in (inbound, outbound) if link is not None]
    if "plain" in locks:
        return "bad", "HOLE: unencrypted traffic passes this step"
    if "open" in locks:
        return "bad", "HOLE: traffic can be read on one side of this step"
    if inbound is not None and inbound.lock == "locked" and outbound is not None and outbound.lock == "locked":
        if node.kind == "hop":
            return "warn", "sealed on both sides, but a proxy server opens one layer to forward it"
        return "ok", "sealed in and out"
    return "warn", "not proven: nothing here can test this step"


def rows(key: str, nodes: list, links: list) -> tuple[str, str, list[tuple[str, str, bool, str]]]:
    """(header, badge colour level, rows). Each row: (label, value, secret, level)."""
    node = next((n for n in nodes if n.key == key), None)
    if node is None:
        return "", "warn", []
    def pick(found):
        main = [k for k in found if k.lane not in ("direct", "bypass")]
        return (main or found or [None])[0]
    inbound = pick([k for k in links if k.b == key])
    outbound = pick([k for k in links if k.a == key])
    kinds = {n.key: n.kind for n in nodes}
    exit_step = outbound is not None and kinds.get(outbound.b) == "net"
    level, sealed = seal(node, inbound, outbound, exit_step)
    index = [n.key for n in nodes].index(key) + 1
    header = f"{index:02d} // {'LEAK' if level == 'bad' else 'HEALTH'}"
    traffic = "-"
    if inbound is not None:
        traffic = f"down {human_bytes(inbound.down)}/s  up {human_bytes(inbound.up)}/s  {inbound.count} open"
    out = [
        ("role", ROLE.get(node.kind, node.kind), False, ""),
        ("e2e", sealed, False, level),
        ("entry", side(inbound), False, "bad" if inbound and inbound.lock in ("open", "plain") else ""),
        ("exit", side(outbound) + (" = the normal exit to the internet" if exit_step else ""), False,
         "bad" if outbound and outbound.lock in ("open", "plain") and not exit_step else ""),
        ("status", node.status, False, "bad" if node.status == "bad" else ""),
        ("traffic", traffic, False, ""),
        ("name", node.title, node.kind in ("hop", "vpn"), ""),
    ]
    if level == "bad":
        broken = [k for k in (inbound, outbound) if k is not None and k.lock in ("open", "plain")]
        where = "on the way in" if broken and broken[0] is inbound else "on the way out"
        out.insert(2, ("leak", f"the tunnel is not sealed {where}: " + (_first_line(broken[0].tag) or "who can read it is not known")
                       if broken else "see entry and exit", False, "bad"))
        out.insert(3, ("fix", "use an encrypted step here (WireGuard, Shadowsocks), or Chain mode > Nested", False, ""))
    if node.value:
        out.append(("live", node.value, node.kind in ("hop", "vpn", "net"), ""))
    if node.note:
        out.append(("note", node.note, True, ""))
    return header, level, out


def shown_value(value: str, secret: bool, revealed: bool) -> str:
    return value if revealed or not secret else "•••••• hidden"


def leak_nodes(nodes: list, links: list) -> list[str]:
    """Keys of the steps where the tunnel has a hole (drawn cracked and red on the map)."""
    return [n.key for n in nodes if rows(n.key, nodes, links)[1] == "bad"]


def cracks(key: str, size: float = 95.0) -> list[list[tuple[float, float]]]:
    """Branches that break out of a leaking step and end in nothing. Fixed per step, so they do not flicker.
    Points are offsets from the step's centre."""
    seed = sum(ord(ch) for ch in key) or 1
    out = []
    for i in range(6):
        seed = (seed * 1103515245 + 12345) & 0x7FFFFFFF
        angle = (i / 6.0) * 6.283 + (seed % 100) / 100.0 * 0.8
        x, y, path = 0.0, 0.0, [(0.0, 0.0)]
        import math
        for step in range(3):
            seed = (seed * 1103515245 + 12345) & 0x7FFFFFFF
            turn = ((seed % 100) / 100.0 - 0.5) * 0.9
            length = size * (0.38 - step * 0.08)
            x += math.cos(angle + turn) * length
            y += math.sin(angle + turn) * length * 0.75
            path.append((round(x, 1), round(y, 1)))
        out.append(path)
    return out


def bolt(seed: int, length: float = 95.0, forks: int = 2) -> list[list[tuple[float, float]]]:
    """One red lightning strike leaking out of a step: a jagged main bolt plus short forks, as offsets from the
    step's centre. A new seed each frame makes it flicker like an animated lightning effect."""
    import math
    rnd = _Rand(seed)
    angle = rnd.next() * 6.283

    def jag(x0, y0, x1, y1, rough, depth):
        if depth == 0:
            return [(x0, y0), (x1, y1)]
        mx, my = (x0 + x1) / 2, (y0 + y1) / 2
        nx, ny = -(y1 - y0), x1 - x0
        off = (rnd.next() - 0.5) * rough
        mx, my = mx + nx * off, my + ny * off
        return jag(x0, y0, mx, my, rough, depth - 1)[:-1] + jag(mx, my, x1, y1, rough, depth - 1)

    end = (math.cos(angle) * length, math.sin(angle) * length * 0.7)
    main = jag(0.0, 0.0, end[0], end[1], 0.45, 4)
    out = [main]
    for _ in range(forks):
        start = main[2 + int(rnd.next() * (len(main) - 4))]
        turn = angle + (rnd.next() - 0.5) * 1.6
        size = length * (0.25 + rnd.next() * 0.3)
        out.append(jag(start[0], start[1], start[0] + math.cos(turn) * size,
                       start[1] + math.sin(turn) * size * 0.7, 0.5, 3))
    return [[(round(x, 1), round(y, 1)) for x, y in line] for line in out]


class _Rand:
    def __init__(self, seed: int):
        self.state = (seed * 2654435761 + 1) & 0x7FFFFFFF or 1

    def next(self) -> float:
        self.state = (self.state * 1103515245 + 12345) & 0x7FFFFFFF
        return self.state / 0x7FFFFFFF


# Colour of the sealed-chain lightning on each kind of link, so the kinds can be told apart.
FLOW_COLOURS = (("WIREGUARD", "#A855F7"), ("SHADOWSOCKS", "#C084FC"), ("VLESS", "#7C3AED"), ("REALITY", "#7C3AED"),
                ("VMESS", "#8B5CF6"), ("MULLVAD", "#D8B4FE"), ("VPN", "#D8B4FE"))


def flow_colour(link) -> str:
    if link.lock == "local":
        return "#6FB6FF"
    tag = (link.tag or "").upper()
    return next((colour for word, colour in FLOW_COLOURS if word in tag), "#B794F6")


def sealed_chain(nodes: list, links: list) -> bool:
    """LOCKED DOWN: every step of the route is encrypted and proven, and no step has a hole."""
    route = [k for k in links if k.lane == "proxy" and k.status != "off"]
    if len(route) < 2 or any(k.status == "bad" for k in route):
        return False
    net = {n.key for n in nodes if n.kind == "net"}
    # the last link out to the internet is plain by nature (every chain ends there); only the steps before it count
    if any(k.lock not in ("locked", "local") for k in route if k.b not in net):
        return False
    return not leak_nodes(nodes, links)
