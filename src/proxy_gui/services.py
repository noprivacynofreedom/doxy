"""Data gathering for the desktop app.

Two kinds of checks:
- local: reads this PC only (ports, services, processes, registry). No packets leave the PC.
- network: sends requests through your own routes (SSH tunnel, WARP, Clash) to a
  Cloudflare trace page. Runs only when you press "Network tests".

Probes are injected through NetFns so tests run without any traffic.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Callable

from . import history, killswitch
from .checks import (
    CheckResult, ProbeError, check_clash_core, check_clash_port,
    check_ssh_tunnel, check_system_proxy, check_warp_route, default_trace_fetcher,
)
from . import chainproof
from .config import Config
from .leaks import run_leak_tests
from .perapp import classify_apps
from .probes import direct_exit_ip, ipv6_connects, socks_exit_ip
from .routes import build_route, parse_mullvad_status
from .system import SSH


@dataclass
class NetFns:
    direct_ip: Callable[[], str]
    socks_ip: Callable[[int], str]
    warp_trace: Callable[[], bytes]
    clash_ip: Callable[[], str]
    ipv6: Callable[[], bool]

    @classmethod
    def for_config(cls, cfg: Config) -> "NetFns":
        host, path = cfg.warp_probe_host, cfg.warp_probe_path
        return cls(
            direct_ip=lambda: direct_exit_ip(host, path),
            socks_ip=lambda port: socks_exit_ip(port, host, path),
            warp_trace=default_trace_fetcher(cfg),
            clash_ip=lambda: socks_exit_ip(cfg.clash_mixed_port, host, path),
            ipv6=ipv6_connects,
        )


def local_checks(cfg: Config, facts) -> list[CheckResult]:
    """Checks that read this PC only. WARP is network, so it is listed as not checked."""
    results = [check_ssh_tunnel(cfg, facts)] if cfg.has_homerelay else []
    results += [
        check_clash_port(cfg, facts),
        check_clash_core(cfg, facts),
        check_system_proxy(cfg, facts),
    ]
    if cfg.has_homerelay:
        results.append(CheckResult(
            id="warp_route", title="Home relay Cloudflare WARP route", ok=None,
            detail="Not checked. Press Network tests to check it.",
        ))
    return results


def network_snapshot(cfg: Config, facts, fns: NetFns) -> dict:
    """Runs every independent probe at once, so total time is the slowest probe, not the sum."""
    def safe(fn, *args):
        try:
            return fn(*args)
        except (ProbeError, OSError):
            return None

    with ThreadPoolExecutor(max_workers=7) as pool:
        f_direct = pool.submit(safe, fns.direct_ip)
        f_socks = pool.submit(safe, fns.socks_ip, cfg.socks_port)
        f_warp = pool.submit(fns.warp_trace) if cfg.has_homerelay else None   # may raise; re-raised by .result() below
        f_clash = pool.submit(safe, fns.clash_ip)
        f_ipv6 = pool.submit(safe, fns.ipv6)
        f_dns = pool.submit(facts.dns_servers)
        f_mull = pool.submit(facts.mullvad_status_text) if cfg.mullvad_enabled else None

        relay_on, exitrelay_ip, via_relay = chainproof.relay_facts(cfg)
        home = f_direct.result()
        exitrelay = chainproof.exitrelay_step(
            exit_ip=f_clash.result() if via_relay else None,     # the core's port exits through the active route
            exitrelay_ip=exitrelay_ip, home_ip=home, relay_on=relay_on,
        )
        route = build_route(
            cfg,
            fetch_direct_ip=lambda: f_direct.result(),
            fetch_socks_ip=lambda port: f_socks.result(),
            fetch_warp_trace=lambda: f_warp.result(),
            mullvad_text=f_mull.result() if f_mull else None,
            exitrelay_hop=exitrelay,
        )
        warp = check_warp_route(cfg, lambda: f_warp.result()).to_dict() if f_warp else None
        leaks = run_leak_tests(
            f_direct.result(), f_clash.result(), f_dns.result(), cfg.allowed_dns, f_ipv6.result(),
        )
    return {"route": route, "warp": warp, "leaks": leaks}


def _lan_setting(facts) -> str | None:
    """Mullvad's local network sharing: allow, block, or None if unreadable."""
    read = getattr(facts, "mullvad_lan_text", None)
    text = (read() if read else None) or ""
    word = text.strip().rsplit(" ", 1)[-1].lower()
    return word if word in ("allow", "block") else None


def local_snapshot(cfg: Config, facts) -> dict:
    checks = local_checks(cfg, facts)
    conns, names = facts.established()
    apps = classify_apps(conns, names, cfg.clash_mixed_port, cfg.direct_apps)
    ks = killswitch.get_state(cfg.data_dir)
    would_block = [a["app"] for a in apps if a["route"] == "via proxy"]
    return {
        "checks": [c.to_dict() for c in checks],
        "apps": apps,
        "killswitch": {**ks, "would_block": would_block},
        "mullvad": parse_mullvad_status(facts.mullvad_status_text()) if cfg.mullvad_enabled else None,
        "mullvad_lan": _lan_setting(facts) if cfg.mullvad_enabled else None,
        "history": history.read_recent(cfg.data_dir, 200),
        # local ports that ssh.exe itself is listening on: the evidence for "this leg is SSH"
        "ssh_ports": sorted({l.port for l in facts.listeners()
                             if l.proto == "TCP" and l.process.lower() == SSH}),
    }


class Monitor:
    """Writes health transitions to history. Only changes are logged, never every poll."""

    def __init__(self, data_dir: str):
        self.data_dir = data_dir
        self.last_ok: dict[str, bool] = {}
        self.last_chain: bool | None = None

    def observe_checks(self, checks: list[dict]) -> None:
        for c in checks:
            if c["ok"] is None:
                continue
            previous = self.last_ok.get(c["id"])
            if previous is not None and previous != c["ok"]:
                event = "check_recovered" if c["ok"] else "check_failed"
                history.record(self.data_dir, event, f"{c['title']}: {c['detail']}")
            self.last_ok[c["id"]] = c["ok"]

    def observe_chain(self, chain_ok: bool, kill_switch_on: bool) -> None:
        if self.last_chain is not None and self.last_chain != chain_ok:
            if not chain_ok:
                state = "ON" if kill_switch_on else "OFF"
                history.record(self.data_dir, "route_down", f"Route chain dropped. Kill switch is {state}.")
            else:
                history.record(self.data_dir, "route_recovered", "Route chain is working again.")
        self.last_chain = chain_ok
