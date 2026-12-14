"""Who can see what on the current route, and where the weak spots are. Pure functions.

Rules for honesty:
- "hidden" needs evidence: ssh.exe owning the tunnel port, or Cloudflare answering warp=on.
- Without evidence the answer is "unknown", never "safe".
- It describes traffic that goes through Doxy. It does not read inside any traffic.
- A proxy cannot hide a browser fingerprint or a signed-in account, and this says so.
"""
from __future__ import annotations

from dataclasses import dataclass

# state -> (symbol, word). Always shown together, so colour is never the only signal.
STATES = {
    "hidden": ("✓", "hidden"),
    "seen": ("▲", "can see"),
    "readable": ("✕", "CAN READ"),
    "unknown": ("?", "not proven"),
    "na": ("·", "-"),
}
COLUMNS = ("Page contents", "Which sites", "Your home IP")


@dataclass(frozen=True)
class Facts:
    running: bool
    direct: bool              # Direct mode, or the route in use is DIRECT
    ssh_leg: bool             # ssh.exe is listening on the first hop's port on this PC
    warp: str                 # "on", "off", or "" when not checked
    plain_proxy: int = 0      # open connections on unencrypted ports through the proxy
    plain_direct: int = 0     # same, going straight out
    system_proxy: bool = True
    route_failed: bool = False
    unstable: str = ""        # words from a comparison, when pings failed or varied a lot
    leaks: tuple = ()         # (title, status, reason) from the network tests
    block_on: bool = False
    mullvad: bool = False     # Mullvad on this PC says connected
    mullvad_blocks_lan: bool = False
    wireguard_leg: bool = False   # the first hop is a WireGuard server
    route_ok: bool = False        # a real test got through the route in use


@dataclass(frozen=True)
class Row:
    observer: str
    cells: tuple              # (state, short note) for each column


@dataclass(frozen=True)
class Finding:
    level: str                # "readable", "seen", "unknown", "hidden"
    title: str
    detail: str


def _contents(plain: int) -> tuple:
    return ("readable", f"{plain} plain connection(s)") if plain else ("hidden", "if HTTPS")


def matrix(f: Facts) -> list[Row]:
    if not f.running:
        return []
    if f.direct and f.mullvad:
        carried = ("hidden", "inside the VPN")
        sites = ("unknown", "excluded apps skip it")
        return [Row("Home network", (carried, sites, ("na", ""))),
                Row("Internet provider", (carried, sites, ("seen", ""))),
                Row("VPN provider", (_contents(f.plain_direct + f.plain_proxy), ("seen", ""), ("seen", ""))),
                Row("Websites", (("na", ""), ("na", ""), ("unknown", "VPN address")))]
    if f.direct:
        contents = _contents(f.plain_direct + f.plain_proxy)
        return [Row("Home network", (contents, ("seen", ""), ("na", ""))),
                Row("Internet provider", (contents, ("seen", ""), ("seen", ""))),
                Row("Websites", (("na", ""), ("na", ""), ("seen", "")))]
    if f.wireguard_leg and f.route_ok and f.warp != "on":
        inside = ("hidden", "inside WireGuard")
        names = ("unknown", "DNS not proven")
        return [Row("Home network", (inside, names, ("na", ""))),
                Row("Internet provider", (inside, names, ("seen", ""))),
                Row("WireGuard server", (_contents(f.plain_proxy), ("seen", ""), ("seen", ""))),
                Row("Websites", (("na", ""), ("na", ""), ("unknown", "server's address")))]
    if f.warp == "on":
        home = (("hidden", "SSH + WARP"), ("unknown", "Home relay DNS unchecked"), ("na", "")) if f.ssh_leg \
            else (("unknown", ""), ("unknown", ""), ("na", ""))
        return [Row("Home network", home),
                Row("Internet provider", (("hidden", "inside WARP"), ("unknown", "Home relay DNS unchecked"), ("seen", ""))),
                Row("Cloudflare (WARP)", (_contents(f.plain_proxy), ("seen", ""), ("seen", ""))),
                Row("Websites", (("na", ""), ("na", ""), ("unknown", "usually hidden")))]
    if f.warp == "off":
        contents = _contents(f.plain_proxy)
        # the home relay's own traffic crosses the home network again on its way to the router
        return [Row("Home network", (contents, ("seen", "after the home relay"), ("na", ""))),
                Row("Internet provider", (contents, ("seen", ""), ("seen", ""))),
                Row("Websites", (("na", ""), ("na", ""), ("seen", "")))]
    unsure = ("unknown", "run full check")
    return [Row("Home network", (unsure, unsure, ("na", ""))),
            Row("Internet provider", (unsure, unsure, ("seen", ""))),
            Row("Websites", (("na", ""), ("na", ""), unsure))]


def link_tags(f: Facts) -> dict[str, tuple[str, str]]:
    """Words for the map, per leg: a headline, then what it means for you. Two short lines each."""
    if not f.running:
        return {}
    plain_words = ("✕ UNENCRYPTED TRAFFIC\ncan be read along the way", "readable")
    direct = plain_words if f.plain_direct else (
        ("? DIRECT, VPN IS ON\nnot proven for each app", "unknown") if f.mullvad
        else ("▲ SKIPS YOUR ROUTE\nprovider can see which sites", "seen"))
    if f.direct:
        return {"direct": direct}
    first = ("✓ ENCRYPTED WITH SSH\nthis PC to your SSH server", "hidden") if f.ssh_leg else (
        "? ENCRYPTION NOT PROVEN\non the way to the first stop", "unknown")
    if f.wireguard_leg and f.route_ok:
        first = ("✓ ENCRYPTED WITH WIREGUARD\nfrom this PC to your server", "hidden")
    if f.plain_proxy:   # WARP only carries it as far as Cloudflare; beyond that it is readable
        exit_tag = plain_words
    else:
        exit_tag = {"on": ("✓ GOES THROUGH WARP\nCloudflare can see the sites", "hidden"),
                    "off": ("▲ WARP IS OFF HERE\nprovider can see which sites", "seen")}.get(
            f.warp, ("? EXIT NOT CHECKED YET\npress Run full check", "unknown"))
    failed = [title for title, status, _ in f.leaks if status == "fail" and not title.startswith("Port forwards")]
    if failed:   # a test found a leak: the exit leg says so, in red, until the test passes
        more = f" (+{len(failed) - 1} more)" if len(failed) > 1 else ""
        exit_tag = ("✕ LEAK FOUND\n" + failed[0] + more, "readable")
    return {"first": first, "exit": exit_tag, "direct": direct}


def findings(f: Facts) -> list[Finding]:
    """Weak spots, worst first."""
    out: list[Finding] = []
    if not f.running:
        return out
    plain = f.plain_proxy + f.plain_direct
    if plain:
        out.append(Finding("readable", "Unencrypted connections open",
                           f"{plain} on a plain port. Anyone on their path could read or change them. See Connections."))
    if f.route_failed:
        out.append(Finding("readable", "The route is not getting through", "The latest test through it failed."))
    for title, status, reason in f.leaks:
        if status == "fail":
            out.append(Finding("readable", f"Leak test failed: {title}", reason))
    if not f.system_proxy:
        out.append(Finding("seen", "Most apps can bypass Doxy",
                           "System proxy is off. Only programs set to use Doxy are covered by this picture."))
    if f.unstable:
        out.append(Finding("seen", "Weak or unsteady link", f.unstable))
    if f.mullvad and f.mullvad_blocks_lan and not f.direct:
        out.append(Finding("readable", "The VPN is blocking your local network",
                           "The tunnel to the home relay cannot work. Allow local network sharing on the VPN tab."))
    if f.mullvad and not f.direct:
        out.append(Finding("unknown", "The VPN does not cover traffic through the home relay",
                           "It protects this PC's own internet traffic. The home relay's traffic leaves from the home relay."))
    if f.direct and not f.mullvad:
        out.append(Finding("seen", "No proxy in use", "Your provider sees which sites you visit. Sites see your home IP."))
    elif f.warp == "off":
        out.append(Finding("seen", "Exit is your own internet line",
                           "WARP is off on this route, so your provider and websites see what they would without it."))
    elif not f.warp:
        out.append(Finding("unknown", "Exit not checked", "Press Run full check to see whether WARP is really on."))
    if not f.direct and not f.ssh_leg and not (f.wireguard_leg and f.route_ok):
        out.append(Finding("unknown", "First leg not proven encrypted",
                           "ssh was not seen on this route's port. SOCKS5 and HTTP do not encrypt by themselves."))
    if not f.leaks:
        out.append(Finding("unknown", "DNS and IPv6 leaks not tested", "Run Network tests under Diagnostics."))
    if not f.block_on and not f.direct:
        out.append(Finding("unknown", "Plain web is allowed", "Setup has an Encryption guard that blocks port 80."))
    out.append(Finding("seen", "Browser fingerprint and sign-ins are not hidden",
                       "Websites can still recognise your browser, cookies and accounts through any route. "
                       "Doxy cannot test or change this."))
    return out
