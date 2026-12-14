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
        "homerelay_dns_reachable": cfg.has_homerelay and tcp_open(cfg.homerelay_host, 53),
        "homerelay_host": cfg.homerelay_host,
        "windows_dns_servers": dns_servers,
        "allowed_dns": list(cfg.allowed_dns),
    }


