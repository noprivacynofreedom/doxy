"""Leak tests. Each returns pass | fail | not_tested with a plain-language reason.

Inputs are gathered by the caller (probes/facts), so these functions are pure.
"""
from __future__ import annotations

from .system import OS

from dataclasses import asdict, dataclass


@dataclass
class LeakResult:
    id: str
    title: str
    status: str   # pass | fail | not_tested
    reason: str

    def to_dict(self) -> dict:
        return asdict(self)


def public_ip_test(home_ip: str | None, proxy_ip: str | None) -> LeakResult:
    title = "Public IP through Clash"
    if not home_ip or not proxy_ip:
        return LeakResult("public_ip", title, "not_tested", "Could not read one of the IP addresses.")
    if proxy_ip == home_ip:
        return LeakResult("public_ip", title, "fail",
                          "Traffic sent through Clash shows your home IP, so the proxy is not hiding it.")
    return LeakResult("public_ip", title, "pass",
                      "Traffic sent through Clash shows a different IP than your home connection.")


def dns_test(resolvers: list[str], allowed: list[str]) -> LeakResult:
    title = "DNS resolver"
    if not resolvers:
        return LeakResult("dns", title, "not_tested", f"{OS} reports no DNS servers.")
    if not allowed:
        return LeakResult("dns", title, "not_tested",
                          f"This computer asks {', '.join(resolvers)} for names. List the DNS servers you trust as "
                          '"allowed_dns" in config.json to have this checked.')
    allowed_set = set(allowed)
    bad = [r for r in resolvers if r not in allowed_set]
    if bad:
        return LeakResult("dns", title, "fail",
                          f"{OS} asks {', '.join(bad)} for names, which is not your home relay or router, so lookups may bypass your route.")
    return LeakResult("dns", title, "pass", "Name lookups go only to your home relay or router.")


def ipv6_test(ipv6_reachable: bool | None) -> LeakResult:
    title = "IPv6 leak"
    if ipv6_reachable is None:
        return LeakResult("ipv6", title, "not_tested", "The IPv6 probe could not run.")
    if ipv6_reachable:
        return LeakResult("ipv6", title, "fail",
                          "IPv6 connects directly, so some traffic could skip the proxy.")
    return LeakResult("ipv6", title, "pass", "No direct IPv6 connection was found.")


def webrtc_test() -> LeakResult:
    return LeakResult(
        "webrtc", "WebRTC leak", "not_tested",
        "WebRTC runs inside your browser, so this app cannot test it. Use a WebRTC leak test page in your browser.",
    )


def run_leak_tests(home_ip: str | None, proxy_ip: str | None, resolvers: list[str],
                   allowed_dns: list[str], ipv6_reachable: bool | None) -> list[dict]:
    return [
        public_ip_test(home_ip, proxy_ip).to_dict(),
        dns_test(resolvers, allowed_dns).to_dict(),
        ipv6_test(ipv6_reachable).to_dict(),
        webrtc_test().to_dict(),
    ]
