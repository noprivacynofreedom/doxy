"""Teaching under the map: for each weak link in the route that is carrying traffic now, say who can see what
and the safest fix. Built only from the lines the map draws, so it never talks about a step that is not in use."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Lesson:
    where: str      # the step, in plain words
    risk: str       # who can see what
    fix: str        # the safest thing to do about it


def _step(a: str, b: str, titles: dict) -> str:
    return f"{titles.get(a, a)} → {titles.get(b, b)}"


def lessons(nodes, links, vpn_on: bool, limit: int = 4) -> list[Lesson]:
    titles = {n.key: n.title for n in nodes}
    lit = [k for k in links if k.status not in ("off", "bad") and k.tag != "SKIPPED"]
    pairs = {(k.a, k.b): k for k in lit}
    found: list[Lesson] = []

    def add(a: str, b: str, risk: str, fix: str) -> None:
        found.append(Lesson(_step(a, b, titles), risk, fix))

    for k in lit:
        if k.b == "net" and k.a == "warp":
            add(k.a, k.b, "Cloudflare sees which sites you visit, and anything that is not HTTPS, in the clear.",
                "Route the home relay on through the VPN (home relay > VPN) so the end of the chain is the VPN, not Cloudflare.")
        elif k.b == "net" and k.a == "core":
            add(k.a, k.b, "Your internet provider and every site see this traffic and where it comes from.",
                "Put it on a route (your server or the VPN), or take the program off the direct list.")
        elif k.b == "net" and k.a == "pc":
            add(k.a, k.b, "Nothing hides this PC: your provider and every site see all of it.",
                "Turn on System proxy or TUN, and connect the VPN.")
        elif k.b == "net" and k.a.startswith("hop"):
            add(k.a, k.b, "The server at the end of your route sees every site, and whoever runs it can keep a log.",
                "End the route on a server you run yourself, then the VPN.")
        elif k.b == "net" and k.a.startswith("vpn") and vpn_on:
            add(k.a, k.b, "Sites see the VPN's address, not yours, but a login or a cookie still names you.",
                "Use a separate browser profile for anything private, and multihop for extra separation.")
        if k.lock == "plain":
            add(k.a, k.b, "Plain web (HTTP) traffic can be read by every machine it passes through.",
                "Use HTTPS only: turn on HTTPS-only mode in your browser.")
    if ("homerelay", "warp") in pairs and not vpn_on:
        found.append(Lesson("This PC → Cloudflare WARP", "Cloudflare sees the home relay's home address going in, and a WARP device ID.",
                            "Run the home relay's own connection through a VPN too, so Cloudflare never sees your home address."))
    if lit and not vpn_on:
        found.append(Lesson("Your browser", "Without a VPN, WebRTC, DNS and IPv6 can show your real address to a site, "
                            "even through a proxy. Time zone, fonts and screen size can name you too.",
                            "Run the UDP / WebRTC leak test, turn WebRTC off in the browser, and use TUN so no program can go round Doxy."))
    seen, unique = set(), []
    for item in found:
        if item not in seen:
            seen.add(item)
            unique.append(item)
    return unique[:limit]


def text(items: list[Lesson]) -> str:
    return "\n".join(f"⚠ {i.where}: {i.risk}\n    FIX: {i.fix}" for i in items)
