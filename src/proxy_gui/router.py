"""Router and DNS overview. Read-only. The app stores no router credentials.

Changes to the router or DNS happen in the router's own admin page, after the
user confirms in the UI. The app opens that page; it never logs in for the user.
"""
from __future__ import annotations

from typing import Callable

from .config import Config


def router_overview(cfg: Config, tcp_open: Callable[[str, int], bool], dns_servers: list[str]) -> dict:
    router_ip = cfg.router_ip
    return {
        "router_ip": router_ip,
        "router_admin_reachable": tcp_open(router_ip, 80) or tcp_open(router_ip, 443),
        "pi_dns_reachable": cfg.has_pi and tcp_open(cfg.pi_host, 53),
        "pi_host": cfg.pi_host,
        "windows_dns_servers": dns_servers,
        "allowed_dns": list(cfg.allowed_dns),
    }


ROUTER_DNS_STEPS = (
    "Open the router admin page (use the button) and sign in yourself. The app does not store your password.",
    "Find the DHCP or DNS setting. Set the primary DNS to your Pi (see the Pi DNS address shown here).",
    "Save, then reconnect this computer.",
    "Click Re-check in this app. The DNS leak test should now pass.",
)
