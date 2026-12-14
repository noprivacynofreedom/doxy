"""Tests from each point on the route: this PC, and the home relay over the SSH link Doxy already relies on.

Rules, all enforced here:
- Every command is a fixed list of arguments. No shell on this PC.
- The only changing part is the target, and it must be an IP address or a plain host name.
- The home relay runs a short fixed list of read-only commands (ping, traceroute, curl, getent, ip route show).
  Nothing is installed or changed there. The remote command is quoted argument by argument.
- Results are shown to the user and are not saved or logged.
- Nothing claims "no leak" without a test that could have caught one.
"""
from __future__ import annotations

import ipaddress
import os
import re
import shlex
import socket
import struct
import subprocess
import time
from dataclasses import dataclass

NO_WINDOW = 0x08000000
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
WARP_PROXY = "socks5h://127.0.0.1:40000"      # the WARP client's local proxy on the home relay
TRACE_URL = "https://1.1.1.1/cdn-cgi/trace"
STUN_HOSTS = (("stun.cloudflare.com", 3478), ("stun.l.google.com", 19302))


@dataclass(frozen=True)
class Result:
    where: str       # "This PC" or "The home relay"
    title: str
    status: str      # ok, fail, info or skip
    detail: str


def valid_target(target: str) -> bool:
    if not isinstance(target, str):
        return False
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return bool(HOST_RE.match(target)) and ".." not in target and not target.endswith("-")


def _run(args: list[str], timeout: float, runner=subprocess.run) -> tuple[int, str]:
    try:
        done = runner(args, capture_output=True, text=True, timeout=timeout,
                      creationflags=NO_WINDOW if os.name == "nt" else 0)
    except (OSError, subprocess.SubprocessError) as error:
        return -1, f"could not run: {type(error).__name__}"
    return done.returncode, (done.stdout or "") + (done.stderr or "")


# ----- this PC -----

def ping_pc(target: str, runner=subprocess.run) -> Result:
    if not valid_target(target):
        return Result("This PC", "Ping", "skip", "not a valid address")
    if os.name != "nt":
        code, out = _run(["ping", "-n", "-c", "4", "-W", "2", target], 12, runner)
        average, loss = re.search(r"= [\d.]+/([\d.]+)/", out), re.search(r"(\d+)% packet loss", out)
        if code == 0 and average:
            return Result("This PC", f"Ping {target}", "ok",
                          f"{float(average[1]):.0f} ms, {loss[1] if loss else '?'}% lost")
        return Result("This PC", f"Ping {target}", "fail", "no reply (a firewall can also block ping)")
    code, out = _run(["ping.exe", "-n", "4", "-w", "1500", target], 12, runner)
    lost = re.search(r"Lost = (\d+)", out)
    average = re.search(r"Average = (\d+)\s*ms", out)
    if code == 0 and average and lost and int(lost.group(1)) < 4:
        return Result("This PC", f"Ping {target}", "ok", f"{average.group(1)} ms, {lost.group(1)} of 4 lost")
    return Result("This PC", f"Ping {target}", "fail", "no reply (a firewall can also block ping)")


def tcp_pc(host: str, port: int, connect=socket.create_connection) -> Result:
    if not valid_target(host) or not isinstance(port, int) or not 1 <= port <= 65535:
        return Result("This PC", "TCP connect", "skip", "not a valid address")
    start = time.monotonic()
    try:
        with connect((host, port), timeout=4):
            pass
    except OSError as error:
        return Result("This PC", f"TCP {host}:{port}", "fail", f"refused or no answer ({type(error).__name__})")
    return Result("This PC", f"TCP {host}:{port}", "ok", f"connected in {int((time.monotonic() - start) * 1000)} ms")


HOME_NETS = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"))


def _home_address(host: str) -> bool:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(address in net for net in HOME_NETS)


def _tun_is_on() -> bool:
    from . import layouts, tunservice
    return tunservice.read()["state"] in layouts.TUN_ACTIVE


def node_test(hop: dict, connect=socket.create_connection, runner=subprocess.run, tun_on=_tun_is_on) -> Result:
    """Ping / handshake for one configured hop, from this PC. Reads no key and sends none.
    SOCKS5 and SSH get their real first handshake step; Shadowsocks and WireGuard cannot be proven without the core."""
    title, host, port = f"{hop['name']}", hop["server"], hop["port"]
    if hop["detour"]:
        return Result("This PC", title, "skip", f"reached through {hop['detour']}, so this PC cannot test it directly")
    if not valid_target(host):
        return Result("This PC", title, "skip", "not a valid address")
    protocol = hop["protocol"]
    if protocol == "wireguard":
        if not _home_address(host) and tun_on():     # TUN answers ping itself: every server would "pass"
            return Result("This PC", title, "skip", "ping proves nothing while TUN is on; turn TUN off to test this")
        ping = ping_pc(host, runner)
        note = "; WireGuard uses UDP, so the handshake itself is proven only when the route is on"
        return Result("This PC", title, ping.status, ping.detail + note)
    start = time.monotonic()
    try:
        with connect((host, port), timeout=4) as sock:
            took = int((time.monotonic() - start) * 1000)
            if protocol == "shadowsocks":
                return Result("This PC", title, "ok", f"TCP port open in {took} ms (UDP relay is not tested here)")
            if protocol in ("vmess", "vless"):
                return Result("This PC", title, "ok", f"TCP port open in {took} ms (the ID is proven only when the route is on)")
            sock.settimeout(4)
            if protocol == "socks5":
                sock.sendall(b"\x05\x01\x00")
                if sock.recv(2)[:1] != b"\x05":
                    return Result("This PC", title, "fail", "port open, but it did not answer like a SOCKS5 proxy")
                return Result("This PC", title, "ok", f"SOCKS5 handshake answered in {took} ms")
            if not sock.recv(64).startswith(b"SSH-"):
                return Result("This PC", title, "fail", "port open, but it did not answer like an SSH server")
            return Result("This PC", title, "ok", f"SSH banner received in {took} ms")
    except OSError as error:
        return Result("This PC", title, "fail", f"refused or no answer ({type(error).__name__})")


MTU_PAYLOAD = 1252      # 1280 (the inner WireGuard tunnel) minus 28 bytes of IP and ICMP headers


def mtu_pc(target: str, runner=subprocess.run, payload: int = MTU_PAYLOAD) -> Result:
    """Send one packet that may not be split. If it arrives, a nested tunnel with this MTU does not need fragmenting."""
    title = f"MTU {payload + 28} to {target}"
    if not valid_target(target):
        return Result("This PC", "MTU", "skip", "not a valid address")
    if os.name == "nt":
        args = ["ping.exe", "-n", "2", "-w", "1500", "-f", "-l", str(payload), target]
    else:
        args = ["ping", "-n", "-c", "2", "-W", "2", "-M", "do", "-s", str(payload), target]
    _, out = _run(args, 12, runner)
    if re.search(r"needs to be fragmented|message too long|frag needed", out, re.IGNORECASE):
        return Result("This PC", title, "fail", f"{payload}-byte packets do not fit: lower the MTU of the tunnel or the packets will split")
    if re.search(r"Reply from|bytes from", out) and "TTL=" in out.upper():
        return Result("This PC", title, "ok", f"a {payload}-byte packet that may not be split went through whole")
    return Result("This PC", title, "info", "no reply (a firewall can also block ping); this proves nothing either way")


def trace_pc(target: str, runner=subprocess.run) -> Result:
    if not valid_target(target):
        return Result("This PC", "Trace", "skip", "not a valid address")
    if os.name == "nt":
        _, out = _run(["tracert.exe", "-d", "-h", "12", "-w", "800", target], 40, runner)
    else:
        code, out = _run(["traceroute", "-n", "-m", "12", "-w", "1", "-q", "1", target], 40, runner)
        if code == -1:
            code, out = _run(["tracepath", "-n", "-m", "12", target], 40, runner)
        if code == -1:
            return Result("This PC", f"Trace to {target}", "skip", "install traceroute to use this test")
    return Result("This PC", f"Trace to {target}", "info", _hops(out))


def _hops(out: str) -> str:
    steps = []
    for line in out.splitlines():
        match = re.match(r"\s*(\d+):?\s+(.*)", line)
        if not match:
            continue
        found = re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", match.group(2))
        steps.append(f"{match.group(1)}: {found[-1] if found else '*'}")
    return " > ".join(steps) if steps else "no hops reported"


def dns_pc(name: str, lookup=socket.getaddrinfo) -> Result:
    if not valid_target(name):
        return Result("This PC", "DNS", "skip", "not a valid name")
    try:
        found = sorted({item[4][0] for item in lookup(name, 443, socket.AF_INET)})
    except OSError:
        return Result("This PC", f"DNS {name}", "fail", "no answer")
    fake = all(ipaddress.ip_address(a) in ipaddress.ip_network("198.18.0.0/15") for a in found)
    note = "answered by Doxy TUN (fake-IP range): the name never left this PC in plain text" if fake else \
        "a real address: this lookup was answered by an ordinary resolver"
    return Result("This PC", f"DNS {name}", "ok", f"{', '.join(found)} ({note})")


# ----- the home relay -----

def homerelay_target(user: str, host: str) -> str | None:
    """user@host, or None if either part is not plain."""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not HOST_RE.match(host):
            return None
    return f"{user}@{host}" if USER_RE.match(user or "") else None


def homerelay_run(login: str, argv: list[str], runner=subprocess.run) -> tuple[int, str]:
    """One fixed command on the home relay. Key login only, the home relay's known key only, a hard time limit."""
    remote = " ".join(shlex.quote(a) for a in argv)
    return _run(["ssh.exe" if os.name == "nt" else "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6", "-o", "StrictHostKeyChecking=yes",
                 login, remote], 30, runner)


def _homerelay(login: str, title: str, argv: list[str], judge, runner) -> Result:
    code, out = homerelay_run(login, argv, runner)
    if code == -1 or "Permission denied" in out or "Host key verification failed" in out or "Connection" in out[:60]:
        return Result("The home relay", title, "fail", "could not reach the home relay over SSH: " + out.strip().splitlines()[0][:100]
                      if out.strip() else "could not reach the home relay over SSH")
    return judge(code, out)


def homerelay_ping(login: str, target: str, title: str, runner=subprocess.run) -> Result:
    if not valid_target(target):
        return Result("The home relay", title, "skip", "not a valid address")

    def judge(code, out):
        average = re.search(r"= [\d.]+/([\d.]+)/", out)
        loss = re.search(r"(\d+)% packet loss", out)
        if code == 0 and average:
            return Result("The home relay", title, "ok", f"{float(average.group(1)):.0f} ms, {loss.group(1) if loss else '?'}% lost")
        return Result("The home relay", title, "fail", "no reply")
    return _homerelay(login, title, ["ping", "-c", "4", "-W", "2", target], judge, runner)


def homerelay_trace(login: str, target: str, runner=subprocess.run) -> Result:
    if not valid_target(target):
        return Result("The home relay", "Trace", "skip", "not a valid address")

    def judge(code, out):
        if "not found" in out:
            return Result("The home relay", f"Trace to {target}", "skip", "traceroute is not installed on the home relay")
        return Result("The home relay", f"Trace to {target}", "info", _hops(out.replace("*", "0.0.0.0")))
    return _homerelay(login, f"Trace to {target}", ["traceroute", "-n", "-m", "12", "-w", "2", target], judge, runner)


def trace_fields(out: str) -> dict[str, str]:
    fields = {}
    for line in out.splitlines():
        key, eq, value = line.partition("=")
        if eq:
            fields[key.strip()] = value.strip()
    return fields


def homerelay_warp(login: str, runner=subprocess.run) -> Result:
    """Is what the home relay sends toward its router really inside WARP? Asked through the WARP client's own proxy."""
    def judge(code, out):
        fields = trace_fields(out)
        if code == 0 and fields.get("warp") == "on":
            return Result("The home relay", "Home relay uplink through WARP", "ok", f"warp=on, exit {fields.get('ip', '?')}: the home relay's traffic "
                          "toward the router is inside the WARP tunnel")
        if code == 0:
            return Result("The home relay", "Home relay uplink through WARP", "fail", f"warp={fields.get('warp', '?')}: the home relay sends this "
                          "toward its router outside WARP, so the router and provider can read the destinations")
        return Result("The home relay", "Home relay uplink through WARP", "fail", "the home relay's WARP proxy did not answer")
    return _homerelay(login, "Home relay uplink through WARP",
               ["curl", "-sS", "--max-time", "8", "-x", WARP_PROXY, TRACE_URL], judge, runner)


def homerelay_plain(login: str, runner=subprocess.run) -> Result:
    """What the home relay's own ordinary traffic looks like at its exit (not through WARP): shows the contrast."""
    def judge(code, out):
        fields = trace_fields(out)
        if code != 0:
            return Result("The home relay", "Home relay's own traffic", "info", "no answer")
        return Result("The home relay", "Home relay's own traffic", "info", f"exits as warp={fields.get('warp', '?')}: "
                      + ("inside WARP too" if fields.get("warp") == "on" else "plain, via the router (normal for the home relay's own jobs)"))
    return _homerelay(login, "Home relay's own traffic", ["curl", "-sS", "--max-time", "8", TRACE_URL], judge, runner)


def homerelay_gateway(login: str, runner=subprocess.run) -> Result:
    code, out = homerelay_run(login, ["ip", "-4", "route", "show", "default"], runner)
    match = re.search(r"default via (\d{1,3}(?:\.\d{1,3}){3})", out)
    if code != 0 or not match:
        return Result("The home relay", "Home relay to router", "fail", "could not read the home relay's gateway")
    return homerelay_ping(login, match.group(1), "Home relay to its router", runner)


def homerelay_dns(login: str, runner=subprocess.run) -> Result:
    def judge(code, out):
        return Result("The home relay", "Home relay DNS", "ok" if code == 0 and out.strip() else "fail",
                      out.strip().split()[0] if out.strip() else "no answer")
    return _homerelay(login, "Home relay DNS", ["getent", "hosts", "example.com"], judge, runner)


def from_homerelay(login: str, targets: list[str], runner=subprocess.run) -> list[Result]:
    out = [homerelay_gateway(login, runner)]
    out += [homerelay_ping(login, t, f"Home relay ping {t}", runner) for t in targets if valid_target(t)]
    out += [homerelay_trace(login, targets[0], runner)] if targets else []
    out += [homerelay_dns(login, runner), homerelay_warp(login, runner), homerelay_plain(login, runner)]
    return out


# ----- UDP and WebRTC: what a program that ignores the proxy would reveal -----

def stun_request() -> tuple[bytes, bytes]:
    txid = os.urandom(12)
    return struct.pack(">HHI", 0x0001, 0, 0x2112A442) + txid, txid


def parse_stun(data: bytes, txid: bytes) -> str | None:
    """The public address a STUN server saw, or None if this is not a valid answer to our request."""
    if len(data) < 20 or data[8:20] != txid:
        return None
    kind, length, cookie = struct.unpack(">HHI", data[:8])
    if kind != 0x0101 or cookie != 0x2112A442 or len(data) < 20 + length:
        return None
    body, offset = data[20:20 + length], 0
    while offset + 4 <= len(body):
        attr, size = struct.unpack(">HH", body[offset:offset + 4])
        value = body[offset + 4:offset + 4 + size]
        if attr == 0x0020 and size >= 8 and value[1] == 1:       # XOR-MAPPED-ADDRESS, IPv4
            raw = struct.unpack(">I", value[4:8])[0] ^ 0x2112A442
            return str(ipaddress.IPv4Address(raw))
        if attr == 0x0001 and size >= 8 and value[1] == 1:       # MAPPED-ADDRESS, IPv4
            return str(ipaddress.IPv4Address(value[4:8]))
        offset += 4 + size + (-size % 4)
    return None


def stun_probe(host: str, port: int, timeout: float = 2.5, make=socket.socket) -> str | None:
    """Ask one STUN server over UDP, straight from this PC (the way a browser's WebRTC would)."""
    request, txid = stun_request()
    try:
        address = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)[0][4]
        with make(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(request, address)
            return parse_stun(sock.recvfrom(1024)[0], txid)
    except OSError:
        return None


def internet_up(connect=socket.create_connection) -> bool:
    """Can this PC open an ordinary TCP connection at all? Without this, 'no UDP answer' proves nothing."""
    try:
        with connect((STUN_HOSTS[0][0], 443), timeout=4):
            return True
    except OSError:
        return False


def udp_leak(route_exit: str, probe=stun_probe, reach=internet_up) -> Result:
    """Judge what a UDP/WebRTC request from this PC reveals, against the exit address of the route in use."""
    seen = [(h, probe(h, p)) for h, p in STUN_HOSTS]
    seen = [(h, ip) for h, ip in seen if ip]
    if not seen and not reach():
        return Result("This PC", "UDP / WebRTC leak", "info", "inconclusive: this PC has no internet at the moment, "
                      "so a missing UDP answer proves nothing. Run it again when the connection is up.")
    if not seen:
        return Result("This PC", "UDP / WebRTC leak", "ok", "no UDP answer from either test server: nothing a browser's "
                      "WebRTC sends can reach out directly. (With TUN on, UDP is refused on purpose.)")
    ip = seen[0][1]
    if route_exit and ip == route_exit:
        return Result("This PC", "UDP / WebRTC leak", "ok", f"UDP is answered, and the address seen ({ip}) is your route's exit")
    return Result("This PC", "UDP / WebRTC leak", "fail",
                  f"UDP leaves this PC outside your route: a STUN server saw {ip}"
                  + ("" if route_exit else " (the route's exit address is not known yet, so compare it yourself)")
                  + ". A browser's WebRTC would reveal this address.")


LEAK_TITLES = ("UDP / WebRTC leak", "Home relay uplink through WARP")   # a result that means traffic is exposed


def leak_facts(results: list[Result]) -> tuple:
    """The tests that FOUND A LEAK, in the shape the exposure rules read: (title, status, reason).

    Only a leak test counts. A ping with no reply, a refused connection or a name lookup with no answer is a
    broken step, not a leak: it shows in the test results but must never be labelled LEAK FOUND on the map."""
    return tuple((r.title, "fail", r.detail) for r in results if r.status == "fail" and r.title in LEAK_TITLES)


def merge(old: list[Result], new: list[Result]) -> list[Result]:
    """Replace the earlier results that a new run covers (same place and title); keep the rest."""
    again = {(r.where, r.title) for r in new}
    return [r for r in old if (r.where, r.title) not in again] + list(new)
