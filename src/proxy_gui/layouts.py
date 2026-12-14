"""One map layout per setup. Pure functions: what to draw for each view.

Auto shows what Doxy detects. A picked view that is not the current setup is a preview: it shows the order
only, with no results, padlocks, traffic or server names, so it can never be mistaken for what is happening.
"""
from __future__ import annotations

from dataclasses import replace

from .system import OS
from .scene import LOCK_FOR, Link, Node, build_state

VIEWS = {"auto": "Auto", "both": "Stacked", "proxy": "Proxy only", "vpn": "VPN only", "off": "Off",
         "chain": "Chain", "tun": "TUN"}
CHAIN_AUTO = 3       # servers from which Auto draws the chain layout
ONE_ROW = 5          # shapes that fit on one row with lines you can see between them
SHORT = {"local": "stays on PC", "locked": "encrypted", "open": "can be seen", "plain": "unencrypted",
         "unknown": "not proven", "": "not in use"}
TYPE_WORDS = {"socks5": "SOCKS5", "http": "HTTP", "wireguard": "WireGuard"}
MACHINE_WORDS = {"homerelay": "home relay device", "rdp": "Windows (RDP)", "server": "Server", "cloud": "Cloud"}


TUN_ACTIVE = ("on", "starting", "route-down", "core-down", "error", "unknown")   # service states that draw TUN


def current(proxy_ours: bool, vpn_connected: bool, tun: str = "") -> str:
    """The layout for how this PC is set right now. While Doxy's TUN service is running, or in trouble (its
    blocking may still be on), TUN is what is happening to every program."""
    if tun in TUN_ACTIVE:
        return "tun"
    if proxy_ours:
        return "both" if vpn_connected else "proxy"
    return "vpn" if vpn_connected else "off"


def shown(choice: str, now: str) -> tuple[str, bool]:
    """(layout to draw, is it only a preview)."""
    if choice == "auto":
        return now, False
    return choice, choice != now


def for_route(layout: str, hops: int) -> str:
    """Auto's choice once the route is known: a long chain gets its own layout."""
    return "chain" if layout in ("both", "proxy") and hops >= CHAIN_AUTO else layout


def machines(setup: dict | None, hops: list[str]) -> list[tuple[str, str]]:
    """(icon, caption) per server. UDP gets to a server only if it and all before it are WireGuard."""
    servers = {s["name"]: s for s in (setup or {}).get("servers", [])}
    out, udp = [], True
    for name in hops:
        server = servers.get(name)
        if server is None:
            out.append(("", ""))
            udp = False
            continue
        udp = udp and server["type"] == "wireguard"
        icon = server.get("icon", "")
        kind = f"{TYPE_WORDS.get(server['type'], server['type'])} · {'UDP' if udp else 'no UDP'}"
        out.append((icon, f"{MACHINE_WORDS[icon]}\n{kind}" if icon else kind))
    return out


def with_machines(nodes: list[Node], found: list[tuple[str, str]]) -> list[Node]:
    """Give the servers in any layout their machine pictures."""
    out = []
    for node in nodes:
        if node.kind == "hop":
            index = int(node.key[3:])
            if index < len(found):
                node = replace(node, icon=found[index][0], note=found[index][1] if found[index][0] else "")
        out.append(node)
    return out


def _wrap(nodes: list[Node], links: list[Link]) -> tuple[list[Node], list[Link]]:
    if len(nodes) <= ONE_ROW:
        return nodes, links
    first = (len(nodes) + 1) // 2
    nodes = [replace(node, line=int(index >= first)) for index, node in enumerate(nodes)]
    links = [replace(link, lane="wrap") if index == first - 1 else link for index, link in enumerate(links)]
    return nodes, links


def chain(running: bool, state, hops: list[str], tags: dict, found: list[tuple[str, str]],
          **options) -> tuple[list[Node], list[Link], list[str]]:
    """The route as numbered steps, from the same evidence as every other view.
    Returns nodes, links and the full words for each step."""
    nodes, links = build_state(running, state, hops, tags, pc_path="droxy",
                               first_down=options.get("first_down", False))
    links = [link for link in links if link.lane == "proxy"]
    nodes = with_machines(nodes, found)
    nodes = [replace(node, note=found[int(node.key[3:])][1]) if node.kind == "hop" and int(node.key[3:]) < len(found)
             else node for node in nodes]
    titles = {node.key: node.title for node in nodes}
    steps, numbered = [], []
    for number, link in enumerate(links, 1):
        short = "broken" if link.status == "bad" else SHORT.get(link.lock, "not proven")
        full = link.tag.replace("\n", ", ").lower() if link.tag else short
        steps.append(f"{number}  {titles[link.a]} → {titles[link.b]}: {full}")
        numbered.append(replace(link, tag=f"STEP {number}\n{short}"))
    nodes, numbered = _wrap(nodes, numbered)
    return nodes, numbered, steps


def live(layout: str, running: bool, state, hops: list[str], tags: dict, droxy_in_use: bool = False,
         **options) -> tuple[list[Node], list[Link]]:
    """The current setup. options are build_state's (pc_path, vpn, eye, recent_direct, first_down)."""
    lanes = state.meter.lanes if running else {}
    in_use = droxy_in_use or any(lanes.get(lane, (0, 0, 0))[2] for lane in ("proxy", "direct"))
    if layout in ("both", "proxy") or in_use or options.get("pc_path") == "broken":
        return build_state(running, state, hops, tags, **options)
    pc, net = Node("pc", "pc", "This PC", "", "ok"), Node("net", "net", "Internet", "", "ok")
    other = options.get("pc_path") == "other"
    if layout == "off":
        words = ("WINDOWS USES ANOTHER PROXY\napps are sent there instead" if other
                 else "WINDOWS PROXY IS OFF\nyour PC connects normally")
        return [pc, net], [Link("pc", "net", "bypass", "warn", tag=words, tag_state="seen", lock="open", row=True)]
    vpn = options.get("vpn") or True
    found = [("VPN", "connected")] if vpn is True else list(vpn)
    eye = options.get("eye", "")
    ids = [f"vpn{index + 1}" if index else "vpn" for index in range(len(found))]
    servers = [Node(key, "vpn", title, value, "ok", eye if index == len(found) - 1 else "", row=True)
               for index, (key, (title, value)) in enumerate(zip(ids, found))]
    first = ("WINDOWS USES ANOTHER PROXY\nthe VPN is also connected" if other
             else f"YOUR PC IS USING THE VPN\n{OS} proxy is off")
    words = [(first, "hidden", "locked")]
    words += [("MULTIHOP\nentry passes to exit", "unknown", "locked")] * (len(servers) - 1)
    words.append(("VPN TUNNEL\nsites see the VPN's address", "unknown", "open"))
    path = ["pc", *ids, "net"]
    links = [Link(a, b, "vpn", "vpn", tag=tag, tag_state=colour, lock=lock, row=True)
             for (a, b), (tag, colour, lock) in zip(zip(path, path[1:]), words)]
    return [pc, *servers, net], links


def _rate(value: float) -> str:
    for unit, size in (("MB/s", 1e6), ("KB/s", 1e3)):
        if value >= size:
            return f"{value / size:.1f} {unit}"
    return f"{value:.0f} B/s"


def tun_live(tun: dict, hops: list[str], tags: dict, skipping: str = "",
             programs: list | None = None) -> tuple[list[Node], list[Link]]:
    """Doxy's TUN service as it is: every program, the tunnel adapter, the service's core, the route, the
    internet. Colours follow the service's own state. No traffic numbers: Doxy does not see the TUN core's
    connections yet, and the map never invents them."""
    state = tun["state"]
    top = {"on": "ok", "starting": "unknown", "route-down": "ok"}.get(state, "bad")
    mid = {"on": "ok", "starting": "unknown", "route-down": "ok"}.get(state, "off")
    far = {"on": "ok", "starting": "unknown", "route-down": "bad"}.get(state, "off")
    names = hops or ["Route"]
    counted = "down_rate" in tun                  # the service's own counters answered
    down, up, active = tun.get("down_rate", 0.0), tun.get("up_rate", 0.0), int(tun.get("active", 0))
    note = (f"{active} open · {_rate(down)} down · {_rate(up)} up" if counted else "no live numbers")
    if programs and state == "on":
        note += "\n" + " · ".join(f"{name} {count}" for name, count in programs[:2])
    value = {"on": "on", "starting": "starting", "route-down": "on", "core-down": "core down",
             "error": "problem", "unknown": "not sure"}.get(state, "")
    nodes = [Node("pc", "pc", "All programs", "", "ok", note=skipping),
             Node("tun", "tun", "TUN adapter", value, top, note=note),
             Node("core", "core", "Doxy TUN", "blocking on" if state in ("on", "route-down") else "", mid),
             *[Node(f"hop{i}", "hop", name, "", far) for i, name in enumerate(names)],
             Node("net", "net", "Internet", "", far if state != "route-down" else "off")]
    first = {"on": ("ALL CAPTURED\nevery program", "local"),
             "starting": ("STARTING\nnot proven yet", "unknown"),
             "route-down": ("ALL CAPTURED\nevery program", "local")}.get(
        state, ("NO TUNNEL\neverything is blocked", "readable"))
    second = {"on": ("✓ KILL SWITCH ON\nno direct traffic", "local"),
              "starting": ("STARTING\nrules not set yet", "unknown"),
              "route-down": ("✓ KILL SWITCH ON\nno direct traffic", "local")}.get(
        state, ("? KILL SWITCH UNSURE\nno fresh answer", "unknown"))
    flow = (down, up, active) if state == "on" and counted else (0.0, 0.0, 0)
    links = [Link("pc", "tun", "proxy", top, *flow, tag=first[0], tag_state=first[1],
                  lock="local" if first[1] == "local" else ""),
             Link("tun", "core", "proxy", mid, *flow, tag=second[0], tag_state=second[1],
                  lock="local" if second[1] == "local" else "")]
    keys = ["core", *[f"hop{i}" for i in range(len(names))], "net"]
    for index, (a, b) in enumerate(zip(keys, keys[1:])):
        link = Link(a, b, "proxy", "off" if state == "route-down" and index else far, *flow)    # past the break: unproven
        which = "first" if index == 0 else ("exit" if index == len(keys) - 2 else "")
        if state == "on" and which in tags:
            # Only the first line fits between five shapes; home.py lists the full words under the map.
            link = replace(link, tag=tags[which][0].split("\n")[0], tag_state=tags[which][1],
                           lock=LOCK_FOR.get(tags[which][1], ""))
        elif state == "route-down" and index == 0:
            link = replace(link, tag="ROUTE NOT ANSWERING\ntraffic is blocked, not leaked", tag_state="readable")
        elif state == "on":
            link = replace(link, lock="unknown")      # a step nothing here can prove
        if not link.tag and link.status != "off":
            link = replace(link, tag="NOT PROVEN\nno check on this step", tag_state="unknown")
        links.append(link)
    return _wrap(nodes, links)


def preview(layout: str, hops: list[str], vpn_hops: int = 1) -> tuple[list[Node], list[Link]]:
    """The order traffic would take in a setup that is not in use. Every line is plain grey."""
    def node(key, kind, title, row=False):
        return Node(key, kind, title, "", "unknown", row=row)

    def line(a, b, lane, tag="", row=False):
        return Link(a, b, lane, "unknown", tag=tag, tag_state="unknown" if tag else "", row=row)

    pc, net = node("pc", "pc", "This PC"), node("net", "net", "Internet")
    titles = ["VPN entry", "VPN exit"] if vpn_hops > 1 else ["VPN"]
    ids = ["vpn", "vpn2"][:len(titles)]
    if layout == "off":
        return [pc, net], [line("pc", "net", "bypass", "STRAIGHT OUT\nno proxy, no VPN", row=True)]
    if layout == "vpn":
        servers = [node(key, "vpn", title, row=True) for key, title in zip(ids, titles)]
        path = ["pc", *ids, "net"]
        words = ["EVERYTHING\ninto the VPN"] + ["MULTIHOP"] * (len(ids) - 1) + ["VPN TUNNEL"]
        links = [line(a, b, "vpn", tag, row=True) for (a, b), tag in zip(zip(path, path[1:]), words)]
        return [pc, *servers, net], links
    if layout == "chain":
        names = hops if len(hops) > 1 else ["Server 1", "Server 2", "Server 3"]
        nodes = [pc, node("core", "core", "Doxy"),
                 *[node(f"hop{index}", "hop", name) for index, name in enumerate(names)], net]
        links = [line(a.key, b.key, "proxy", f"STEP {number}")
                 for number, (a, b) in enumerate(zip(nodes, nodes[1:]), 1)]
        return _wrap(nodes, links)
    hop_nodes = [node(f"hop{index}", "hop", name) for index, name in enumerate(hops)]
    droxy = node("core", "core", "Doxy")
    row = ["core", *[n.key for n in hop_nodes], "net"]
    onward = [line(a, b, "proxy") for a, b in zip(row, row[1:])] if hops else []
    if onward:
        onward = [line(a, b, "proxy", "YOUR ROUTE" if index == 0 else "ONWARD")
                  for index, (a, b) in enumerate(zip(row, row[1:]))]
    straight = "DIRECT LIST\nskips your route"
    if layout == "tun":
        nodes = [node("pc", "pc", "All apps"), node("tun", "tun", "TUN"), droxy, *hop_nodes, net]
        links = [line("pc", "tun", "proxy", "ALL CAPTURED"), line("tun", "core", "proxy", "BLOCKS THE REST")]
        links += onward or [line("core", "net", "proxy", "STRAIGHT OUT")]
        if hops:
            links.append(line("core", "net", "direct", straight))
        return nodes, links
    links = [line("pc", "core", "proxy", "PROXY APPS")] + onward
    nodes = [pc, droxy, *hop_nodes, net]
    if layout == "proxy":
        links.append(line("core", "net", "direct", straight if hops else "NO ROUTE\nstraight out"))
        return nodes, links
    # VPN + Proxy: the master order, the VPN underneath the route
    links.append(line("pc", ids[0], "vpn", "OTHER APPS\nuse the VPN"))
    links += [line(a, b, "vpn", "MULTIHOP") for a, b in zip(ids, ids[1:])]
    links.append(line(ids[-1], "net", "vpn", "VPN TUNNEL"))
    links.append(Link("core", ids[0], "direct", "unknown"))
    return nodes + [node(key, "vpn", title) for key, title in zip(ids, titles)], links


# ---------- the one map ----------
ROUTE_PARTS = {"HOME-WARP": (True, True), "HOME-DIRECT": (True, False)}   # which of home relay, WARP a known route uses


def _stops(hops: list[str], has_homerelay: bool = True) -> list[tuple[str, str, str, bool]]:
    """(key, title, icon, lit) for the machines between Doxy and the exit. Known routes use the home relay and Cloudflare WARP
    icons (a stop the route does not use stays grey); any other route shows one stop per server, in order."""
    names = [h for h in hops if h]
    if not has_homerelay and (not names or names == ["DIRECT"]):
        return []
    if has_homerelay and (len(names) == 1 and names[0].upper() in ROUTE_PARTS or not names or names == ["DIRECT"]):
        homerelay, warp = ROUTE_PARTS.get(names[0].upper(), (False, False)) if names else (False, False)
        return [("homerelay", "home relay device", "homerelay", homerelay), ("warp", "Cloudflare WARP", "cloud", warp)]
    return [(f"hop{i}", name, "", True) for i, name in enumerate(names)]


def _rows(nodes: list[Node], links: list[Link]) -> tuple[list[Node], list[Link]]:
    """More stops than fit on one line: the rest go on a second line, joined by one wrapping link."""
    keys = [n.key for n in nodes]
    if len(keys) <= ONE_ROW:
        return nodes, links
    first = (len(keys) + 1) // 2
    nodes = [replace(n, line=int(i >= first)) for i, n in enumerate(nodes)]
    ends = (keys[first - 1], keys[first])
    return nodes, [replace(k, lane="wrap") if (k.a, k.b) == ends else k for k in links]


def _vpn_steps(keys: list) -> dict:
    """The words for each line along the VPN: entry to exit inside the tunnel, then out to the Internet."""
    said = {(a, b): ("MULTIHOP\nentry hands on to exit", "hidden", "locked") for a, b in zip(keys, keys[1:])}
    said[(keys[-1], "net")] = ("VPN TUNNEL\nsites see the VPN's address", "unknown", "open")
    return said


def unified(*, running: bool, proxy_ours: bool, tun: dict, hops: list[str], vpn, tags: dict,
            flow: tuple = (0.0, 0.0, 0), skipping: str = "", programs: list | None = None,
            eye: str = "", show_all: bool = False, mix: tuple = (),
            route_vpn: list | None = None, wireguard_first: bool = False, homerelay: bool = True) -> tuple[list[Node], list[Link]]:
    """show_all draws the whole network, grey stops included: the topology view where the route is set.
    The only map: This PC > Doxy > route servers (home relay, Cloudflare WARP, or each server of a chain) > VPN > Internet,
    always in that order. What carries traffic right now is lit and moves; the rest is grey and says disconnected.
    A line that skips grey stops is drawn above the row. Only what the checks prove is coloured as working."""
    state = tun.get("state", "")
    tun_on = state in TUN_ACTIVE
    doxy_on = tun_on or (proxy_ours and running)
    stops = _stops(hops if doxy_on else [], homerelay)
    lit = [key for key, _, _, on in stops if on and doxy_on]
    chain_vpn = bool(route_vpn) and doxy_on      # VPN hops from the Route tab are stops of the route itself
    if chain_vpn:
        vpn = route_vpn
    vpn_on = bool(vpn)
    down, up, active = flow
    counted = tun_on and "down_rate" in tun
    if counted:
        down, up, active = tun.get("down_rate", 0.0), tun.get("up_rate", 0.0), int(tun.get("active", 0))
    core_note = skipping
    if counted and state == "on":
        core_note = f"{active} open · {_rate(down)} down · {_rate(up)} up"
        if programs:
            core_note += "\n" + " · ".join(f"{name} {count}" for name, count in programs[:2])
    core_ok = {"on": "ok", "starting": "unknown", "route-down": "ok"}.get(state, "bad") if tun_on else "ok"
    words = {"on": "TUN on", "starting": "TUN starting", "route-down": "TUN route down", "core-down": "TUN core down",
             "error": "TUN problem", "unknown": "TUN not sure"}
    core = Node("core", "core", "Doxy WireGuard" if wireguard_first and doxy_on and not tun_on else "Doxy",
                words.get(state, "TUN") if tun_on else ("tunnel on" if doxy_on else "disconnected"),
                core_ok if doxy_on else "off", note=core_note)
    nodes = [Node("pc", "pc", "This PC", "proxy on" if proxy_ours and doxy_on and not tun_on else "", "ok"), core]
    for key, title, icon, on in stops:
        nodes.append(Node(key, "hop", title, "on" if on and doxy_on else "disconnected",
                          "bad" if on and doxy_on and state == "route-down" else ("ok" if on and doxy_on else "off"),
                          icon=icon))
    multihop = isinstance(vpn, list) and len(vpn) > 1
    said_vpn = "multihop" if multihop else "connected"
    vpn_keys = []
    if not chain_vpn:
        nodes.append(Node("vpn", "vpn", "VPN", said_vpn if vpn_on else "disconnected", "ok" if vpn_on else "off",
                          eye if vpn_on else "", row=True))
        vpn_keys = ["vpn"]
    if (multihop or chain_vpn) and vpn_on:       # one stop per server, entry first: VPN > entry > exit > Internet
        for i, (title, value) in enumerate(vpn):
            where = str(value).splitlines()[0] if str(value) else ""
            nodes.append(Node(f"vpn{i + 1}", "vpn", title, where if eye == "shown" and where else "location hidden", "ok",
                          eye if chain_vpn and i == 0 else "", row=True))
            vpn_keys.append(f"vpn{i + 1}")
    nodes.append(Node("net", "net", "Internet", "", "ok"))
    # the live map draws only what is connected right now; the whole network, grey parts included, is the topology view
    if not show_all:
        nodes = [n for n in nodes if n.status != "off" or n.key == "net"]
    order = [n.key for n in nodes]
    first = tags.get("first", ("", ""))
    exit_ = tags.get("exit", ("", ""))
    unproven = ("NOT PROVEN\nno check on this step", "unknown", "unknown")

    def said(tag: tuple) -> tuple[str, str, str]:
        return (tag[0].split("\n")[0], tag[1], LOCK_FOR.get(tag[1], "")) if tag[0] else unproven

    top = ("ALL CAPTURED\nevery program", "local", "local") if tun_on else ("SOME APPS\nthose set to Doxy", "local", "local")
    path: list[str] = ["pc"]
    said_on: dict[tuple[str, str], tuple[str, str, str]] = {}
    if doxy_on and lit:
        path += ["core", *lit, *(vpn_keys if chain_vpn else []), "net"]
        said_on[("pc", "core")] = top
        said_on[("core", lit[0])] = said(first)
        for a, b in zip(lit, lit[1:]):
            said_on[(a, b)] = ("ON THE HOME\nhanded on", "local", "local") if a == "homerelay" else unproven
        if chain_vpn:
            said_on[(lit[-1], vpn_keys[0])] = ("INNER TUNNEL\nthe VPN rides inside the chain", "hidden", "locked")
            said_on.update(_vpn_steps(vpn_keys))
        else:
            said_on[(lit[-1], "net")] = said(exit_)
    elif doxy_on and vpn_on:
        path += ["core", *vpn_keys, "net"]
        said_on[("pc", "core")] = top
        said_on[("core", vpn_keys[0])] = ("DIRECT INTO THE VPN\nDoxy sends it out", "hidden", "locked")
        said_on.update(_vpn_steps(vpn_keys))
    elif doxy_on:
        path += ["core", "net"]
        said_on[("pc", "core")] = top
        d = tags.get("direct", ("SKIPS YOUR ROUTE\nprovider can see which sites", "seen"))
        said_on[("core", "net")] = (d[0].split("\n")[0], d[1], "open")
    elif vpn_on:
        path += [*vpn_keys, "net"]
        said_on[("pc", "vpn")] = (f"YOUR PC IS USING THE VPN\n{OS} proxy is off", "hidden", "locked")
        said_on.update(_vpn_steps(vpn_keys))
    else:
        path += ["net"]
        said_on[("pc", "net")] = ("NOT PROTECTED\nyour PC connects normally", "seen", "open")

    def live_link(a: str, b: str, text: tuple, status: str = "ok") -> Link:
        return Link(a, b, "proxy", status, down, up, active, tag=text[0], tag_state=text[1], lock=text[2], row=True, mix=mix)

    if tun_on and state != "on":
        stuck = {"starting": ("STARTING\nnot proven yet", "unknown", ""),
                 "route-down": ("ROUTE NOT ANSWERING\ntraffic is blocked, not leaked", "readable", "")}
        links = []
        if state in stuck:
            links = [live_link("pc", "core", top), live_link("core", order[2], stuck[state],
                                                             "bad" if state == "route-down" else "unknown")]
        else:
            links = [live_link("pc", "core", ("NO TUNNEL\neverything is blocked", "readable", ""), "bad")]
        used = {(k.a, k.b) for k in links}
        return _rows(nodes, links + [Link(a, b, "proxy", "off", row=True) for a, b in zip(order, order[1:]) if (a, b) not in used])
    # every line runs between two NEIGHBOURING stops, each with its own icon and words, like This PC > Doxy.
    # A route that skips grey stops is cut into one piece per neighbour pair; the pieces after the first say what is skipped.
    titles = {n.key: n.title for n in nodes}
    pairs, links = [], []
    for a, b in zip(path, path[1:]):
        i, j = order.index(a), order.index(b)
        for k in range(i, j):
            pairs.append((order[k], order[k + 1]))
            if k == j - 1:    # the piece that arrives at the next used stop carries the words about the whole step
                links.append(live_link(order[k], order[k + 1], said_on.get((a, b), ("", "", ""))))
            else:
                links.append(live_link(order[k], order[k + 1], ("SKIPPED", "unknown", "")))
    covered = {p for p in pairs}
    links += [Link(a, b, "proxy", "off", row=True) for a, b in zip(order, order[1:]) if (a, b) not in covered]
    return _rows(nodes, links)
