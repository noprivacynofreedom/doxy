"""Live chain: a real-time view of the home relay > exit relay > Mullvad chain.

A row of hops you click, an info panel for the clicked hop, an up/down traffic graph and an event log.

Where the numbers come from, and what each one exposes:
- One SSH stream to the home relay (key login only, on your LAN) reads the byte counters of wg0 (PC link), ss0 (link to
  exit relay) and mv0 (the home relay's own Mullvad tunnel, nested mode) once a second, and the round trip through mv0 to
  Mullvad's DNS. Read-only, no sudo. Nothing leaves your LAN.
- A ping from this PC to the home relay's tunnel address (10.10.0.1). Stays inside the tunnel.
- The exit check (am.i.mullvad.net) and the DNS leak check run ONLY while the home relay tunnel is on, so they go through the
  chain and the site sees the Mullvad exit, never your home, the home relay or exit relay. They are skipped otherwise.
IP addresses are masked everywhere (panel, log) unless you press Show, which is for this window only.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import threading
import time
import urllib.request
import uuid
from collections import deque
from dataclasses import dataclass, field

from . import chainmode, linktype

HISTORY_S = 90
CHECK_EVERY_S = 30          # exit check
DNS_EVERY_S = 120           # DNS leak check
PING_EVERY_S = 5
IP_RE = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")

HOPS = ("pc", "homerelay", "exitrelay", "mullvad", "internet")
NAMES = {"pc": "This PC", "homerelay": "Home relay", "exitrelay": "Exit relay relay", "mullvad": "Mullvad", "internet": "Internet"}
LINK = {"pc": "wg0", "homerelay": "wg0", "exitrelay": "ss0", "mullvad": "mv0"}     # whose counters a hop shows
ENCRYPTION = {
    "pc": "WireGuard to the home relay (ChaCha20-Poly1305)",
    "homerelay": "WireGuard in, Shadowsocks-2022 out (AES-256-GCM)",
    "exitrelay": {"separate": "opens Shadowsocks, then WireGuard to Mullvad",
               "nested": "Shadowsocks-2022 around Mullvad WireGuard it cannot open"},
    "mullvad": {"separate": "WireGuard from exit relay", "nested": "WireGuard from the home relay, end to end"},
    "internet": "whatever the site uses (HTTPS hides content)",
}

# Entry and exit protection of each hop, and whether the hop can read your traffic (opens it).
SECURITY = {
    "separate": {
        "pc": ("your apps (HTTPS where the site uses it)", "WireGuard to the home relay", "yes: your computer"),
        "homerelay": ("WireGuard from this PC", "Shadowsocks-2022 to exit relay", "yes: your own home relay, at home"),
        "exitrelay": ("Shadowsocks-2022 from the home relay", "WireGuard to Mullvad",
                   "YES: HOLE. Exit relay unwraps your traffic, then re-wraps it for Mullvad"),
        "mullvad": ("WireGuard from exit relay", "none: plain internet (site HTTPS only)", "yes: it is the exit"),
        "internet": ("from the Mullvad exit", "-", "the site sees what you send it"),
    },
    "nested": {
        "pc": ("your apps (HTTPS where the site uses it)", "WireGuard to the home relay", "yes: your computer"),
        "homerelay": ("WireGuard from this PC", "Mullvad WireGuard, inside Shadowsocks-2022 to exit relay",
               "yes: your own home relay re-seals it in Mullvad"),
        "exitrelay": ("Shadowsocks-2022 around sealed Mullvad WireGuard", "the same sealed Mullvad WireGuard",
                   "no: it only carries Mullvad ciphertext"),
        "mullvad": ("WireGuard from the home relay, sealed through exit relay", "none: plain internet (site HTTPS only)",
                    "yes: it is the exit"),
        "internet": ("from the Mullvad exit", "-", "the site sees what you send it"),
    },
}


def verdict(mon) -> tuple[str, str]:
    """One line on the whole chain: ("ok" | "warn" | "bad", text)."""
    if mon.tunnel != "on":
        return "bad", f"NOT PROTECTED: the home relay tunnel is {mon.tunnel}, so this PC does not use the chain"
    if mon.mode == "separate":
        return "bad", "HOLE AT EXITRELAY: the tunnel stops there and starts again. Switch Chain mode to Nested"
    if mon.hops["mullvad"].status == "down" or mon.hops["exitrelay"].status == "down":
        return "warn", "BLOCKED BY THE KILL SWITCH: a hop is down, nothing leaks, nothing gets through"
    if mon.hops["internet"].status == "down":
        return "bad", "CHECK FAILED: " + (mon.hops["internet"].note or "the exit is not Mullvad")
    if mon.hops["internet"].status == "up" and mon.dns_state.startswith("pass"):
        return "ok", "SEALED PAST YOUR HOME: opened only on your own home relay and at the Mullvad exit. DNS: Mullvad"
    return "warn", "NESTED, NOT YET PROVEN: waiting for the exit and DNS checks"


# Read-only loop on the home relay: counters every second, the Mullvad round trip every 5 s. No sudo, no secrets.
HOME_STREAM = r'''
up=$(cut -d. -f1 /proc/uptime); echo "UP $up"
[ -r /etc/doxy-mv-endpoint ] && echo "MVEP $(cat /etc/doxy-mv-endpoint)"
n=0
while :; do
  for i in wg0 ss0 mv0; do
    d=/sys/class/net/$i
    if [ -d $d ]; then echo "IF $i $(cat $d/statistics/rx_bytes) $(cat $d/statistics/tx_bytes)"; else echo "IF $i - -"; fi
  done
  echo "MODE $(cat /etc/doxy-chain-mode 2>/dev/null || echo separate)"
  echo "LINK $(cat /etc/doxy-link 2>/dev/null || echo ss)"
  if [ $((n % 5)) = 0 ] && [ -d /sys/class/net/mv0 ]; then
    r=$(ping -c1 -W2 -I mv0 10.64.0.1 2>/dev/null | sed -n 's/.*time=\([0-9.]*\).*/\1/p')
    echo "MVRTT ${r:--}"
  fi
  echo TICK; n=$((n+1)); sleep 1
done
'''


def mask(text: str, show: bool = False) -> str:
    """203.0.113.5 > 203.•.•.•  (enough to tell hops apart, not enough to find them)."""
    return text if show else IP_RE.sub(lambda m: f"{m.group(1)}.•.•.•", text)


def rate(text: float) -> str:
    for unit in ("B/s", "KB/s", "MB/s"):
        if text < 1024:
            return f"{text:.0f} {unit}"
        text /= 1024
    return f"{text:.1f} GB/s"


def short_rate(value: float) -> str:
    for unit in ("B", "K", "M"):
        if value < 1024:
            return f"{value:.0f}{unit}"
        value /= 1024
    return f"{value:.1f}G"


def uptime_text(seconds: float | None) -> str:
    if seconds is None:
        return "-"
    s = int(seconds)
    return f"{s // 3600}h {s % 3600 // 60}m" if s >= 3600 else f"{s // 60}m {s % 60}s"


@dataclass
class Hop:
    key: str
    status: str = "unknown"          # up | down | unknown | off
    note: str = ""
    latency_ms: float | None = None
    address: str = ""                # real address; shown masked
    since: float | None = None       # when it was last seen going up
    down: deque = field(default_factory=lambda: deque(maxlen=HISTORY_S))   # bytes/s toward this PC
    up: deque = field(default_factory=lambda: deque(maxlen=HISTORY_S))     # bytes/s away from this PC


class Monitor:
    """Collects the live data. Pure enough to test: feed() takes the home relay's lines, the probes are injectable."""

    def __init__(self, homerelay_login: str | None, relay_host: str, homerelay_host: str, clock=time.time,
                 tunnel_state=None, fetch=None, ping=None):
        self.homerelay_login, self.clock = homerelay_login, clock
        self.hops = {k: Hop(k) for k in HOPS}
        self.hops["homerelay"].address = homerelay_host
        self.hops["exitrelay"].address = relay_host
        self.mode = chainmode.MODES[0]
        self.link = "ss"            # Home relay > exit relay link: ss or vless (linktype.py)
        self.events: deque = deque(maxlen=200)
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self._last: dict[str, tuple[int, int, float]] = {}
        self._seen_rx: dict[str, float] = {}
        self._first: dict[str, float] = {}
        self.homerelay_boot: float | None = None
        self.exit_ip = ""
        self.exit_place = ""
        self.dns_state = "not tested"
        self.tunnel_state = tunnel_state or _tunnel_state
        self.fetch = fetch or _fetch_json
        self.ping = ping or _ping_ms
        self.tunnel = "unknown"
        self._proc = None

    # ----- events -----
    def event(self, text: str) -> None:
        with self.lock:
            self.events.append((time.strftime("%H:%M:%S", time.localtime(self.clock())), text))

    def _set(self, key: str, status: str, note: str = "") -> None:
        hop = self.hops[key]
        if status != hop.status:
            if status == "up":
                hop.since = self.clock()
            elif hop.status == "up":
                hop.since = None
            if hop.status != "unknown" or status != "unknown":
                self.event(f"{NAMES[key]}: {hop.status} > {status}" + (f" ({note})" if note else ""))
        hop.status, hop.note = status, note

    # ----- the home relay stream -----
    def feed(self, line: str) -> None:
        parts = line.split()
        if not parts:
            return
        now = self.clock()
        if parts[0] == "UP" and len(parts) == 2 and parts[1].isdigit():
            self.homerelay_boot = now - int(parts[1])
        elif parts[0] == "MVEP" and len(parts) >= 2:
            self.hops["mullvad"].address = parts[1]
        elif parts[0] == "MODE" and len(parts) == 2 and parts[1] in chainmode.MODES:
            if parts[1] != self.mode:
                self.event(f"Chain mode is {parts[1]}")
            self.mode = parts[1]
        elif parts[0] == "LINK" and len(parts) == 2 and parts[1] in linktype.LINKS:
            if parts[1] != self.link:
                self.event(f"Link to exit relay is {linktype.NAMES[parts[1]]}")
            self.link = parts[1]
        elif parts[0] == "MVRTT" and len(parts) == 2:
            try:
                self.hops["mullvad"].latency_ms = float(parts[1])
            except ValueError:
                self.hops["mullvad"].latency_ms = None
        elif parts[0] == "IF" and len(parts) == 4:
            self._counters(parts[1], parts[2], parts[3], now)
        elif parts[0] == "TICK":
            self._judge(now)

    def _counters(self, name: str, rx: str, tx: str, now: float) -> None:
        if not (rx.isdigit() and tx.isdigit()):
            self._last.pop(name, None)
            self._last[name + ":absent"] = (0, 0, now)
            return
        self._last.pop(name + ":absent", None)
        r, t = int(rx), int(tx)
        self._first.setdefault(name, now)
        before = self._last.get(name)
        self._last[name] = (r, t, now)
        if not before or now <= before[2]:
            return
        dt = now - before[2]
        drx, dtx = max(0, r - before[0]) / dt, max(0, t - before[1]) / dt
        if drx > 0:
            self._seen_rx[name] = now
        # wg0 on the home relay: rx = from this PC (up), tx = to this PC (down). ss0 / mv0: tx = away from you (up).
        for key in [k for k, v in LINK.items() if v == name]:
            hop = self.hops[key]
            hop.up.append(drx if name == "wg0" else dtx)
            hop.down.append(dtx if name == "wg0" else drx)

    def _alive(self, name: str, now: float, within: float = 35.0) -> str:
        if name + ":absent" in self._last:
            return "off"
        if name not in self._last:
            return "unknown"
        if now - self._seen_rx.get(name, -1e9) < within:
            return "up"
        return "unknown" if now - self._first.get(name, now) < within else "down"

    def _judge(self, now: float) -> None:
        self._set("homerelay", "up", "")
        self._set("exitrelay", *{"up": ("up", ""), "down": ("down", "no packets back from the relay for 35 s"),
                              "off": ("down", "ss0 is not running on the home relay"), "unknown": ("unknown", "")}
                  [self._alive("ss0", now)])
        if self.mode == "nested":
            state = self._alive("mv0", now)
            self._set("mullvad", *{"up": ("up", "Home relay's own tunnel"), "down": ("down", "no packets back from Mullvad"),
                                   "off": ("down", "mv0 is not running on the home relay"), "unknown": ("unknown", "")}[state])

    def homerelay_gone(self, why: str) -> None:
        self._set("homerelay", "down", why)
        for key in ("exitrelay", "mullvad"):
            self._set(key, "unknown", "no data from the home relay")

    # ----- the probes on this PC -----
    def probe_once(self, now: float, last: dict) -> None:
        state = self.tunnel_state()
        if state != self.tunnel:
            self.event(f"Home relay tunnel: {state}")
        self.tunnel = state
        self._set("pc", "up" if state == "on" else ("off" if state in ("off", "stopped") else "down"),
                  "" if state == "on" else f"Home relay tunnel is {state}: checks through the chain are paused")
        if now - last.get("ping", 0) >= PING_EVERY_S:
            last["ping"] = now
            self.hops["pc"].latency_ms = self.ping("10.10.0.1") if state == "on" else None
            self.hops["homerelay"].latency_ms = self.hops["pc"].latency_ms
        if state != "on":          # never test from the bare home line: that would show your home address
            return
        if now - last.get("exit", -1e9) >= CHECK_EVERY_S:
            last["exit"] = now
            self._exit_check()
        if now - last.get("dns", -1e9) >= DNS_EVERY_S:
            last["dns"] = now
            self._dns_check()

    def _exit_check(self) -> None:
        started = time.perf_counter()
        info = self.fetch("https://am.i.mullvad.net/json")
        took = (time.perf_counter() - started) * 1000
        if not isinstance(info, dict):
            self._set("internet", "down", "exit check got no answer")
            return
        ip, place = str(info.get("ip", "")), ", ".join(x for x in (info.get("city"), info.get("country")) if x)
        if ip != self.exit_ip and ip:
            self.event(f"Exit address now {mask(ip)} ({place or 'unknown place'})")
        self.exit_ip, self.exit_place = ip, place
        self.hops["internet"].address = ip
        self.hops["internet"].latency_ms = took
        if ip and ip in (self.hops["homerelay"].address, self.hops["exitrelay"].address):
            self._set("internet", "down", "LEAK: the exit is one of your own hops")
        elif info.get("mullvad_exit_ip"):
            self._set("internet", "up", "exit is Mullvad")
            if self.mode == "separate":
                self._set("mullvad", "up", "Exit relay's tunnel (seen from the exit check)")
        else:
            self._set("internet", "down", "LEAK: the exit is not Mullvad")

    def _dns_check(self) -> None:
        # a random name only Mullvad's check knows; it then reports which resolvers asked for it
        found = self.fetch(f"https://{uuid.uuid4()}.dnsleak.am.i.mullvad.net/")
        if not isinstance(found, list) or not found:
            new = "unknown (the check gave no list)"
        elif all(isinstance(r, dict) and r.get("mullvad_dns") for r in found):
            new = "pass: only Mullvad DNS answered"
        else:
            new = "LEAK: a non-Mullvad resolver answered"
        if new != self.dns_state:
            self.event(f"DNS: {new}")
        self.dns_state = new

    # ----- threads -----
    def start(self) -> None:
        threading.Thread(target=self._probe_loop, daemon=True).start()
        if self.homerelay_login:
            threading.Thread(target=self._stream_loop, daemon=True).start()
        else:
            self.homerelay_gone("set homerelay_user in config.json for live data from the home relay")

    def close(self) -> None:
        self.stop.set()
        if self._proc and self._proc.poll() is None:
            self._proc.kill()

    def _probe_loop(self) -> None:
        last: dict = {}
        while not self.stop.is_set():
            try:
                self.probe_once(self.clock(), last)
            except Exception as exc:                       # a probe must never stop the window
                self.event(mask(f"Probe error: {exc}"))
            self.stop.wait(2)

    def _stream_loop(self) -> None:
        ssh = "ssh.exe" if os.name == "nt" else "ssh"
        while not self.stop.is_set():
            try:
                self._proc = subprocess.Popen(
                    [ssh, "-o", "BatchMode=yes", "-o", "ConnectTimeout=6", "-o", "StrictHostKeyChecking=yes",
                     "-o", "ServerAliveInterval=5", self.homerelay_login, "bash -c " + shlex.quote(HOME_STREAM)],
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                self.event("Home relay: live stream started")
                last_line = ""
                for line in self._proc.stdout:
                    if self.stop.is_set():
                        break
                    last_line = line
                    self.feed(line)
                self.homerelay_gone(mask(last_line.strip()[:80]) or "stream ended")
            except OSError as exc:
                self.homerelay_gone(f"ssh could not start: {exc}")
            self.stop.wait(10)


def _tunnel_state() -> str:
    from . import wgpc
    return wgpc.read()["state"] if os.name == "nt" else "unknown"


def _fetch_json(url: str):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "doxy"}), timeout=15) as resp:
            return json.load(resp)
    except Exception:
        return None


def _ping_ms(host: str) -> float | None:
    args = ["ping.exe", "-n", "1", "-w", "1500", host] if os.name == "nt" else ["ping", "-c", "1", "-W", "2", host]
    try:
        out = subprocess.run(args, capture_output=True, text=True, timeout=5,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"time[=<]([\d.]+)", out)
    return float(m.group(1)) if m else None


def details(mon: Monitor, key: str, show: bool) -> list[tuple[str, str]]:
    """The info panel rows for one hop."""
    hop, now = mon.hops[key], mon.clock()
    enc = ENCRYPTION[key]
    enc = enc[mon.mode] if isinstance(enc, dict) else enc
    sees = next((s for n, s, _ in chainmode.CHAIN[mon.mode] if n.split()[0] == NAMES[key].split()[0]), "")
    if key == "pc":
        sees = "everything: it is your computer"
    if key == "internet":
        sees = "only the Mullvad exit address"
    rows = [
        ("Status", hop.status + (f": {hop.note}" if hop.note else "")),
        ("Address", mask(hop.address, show) if hop.address else "-"),
        ("Latency", f"{hop.latency_ms:.0f} ms" if hop.latency_ms is not None else "-"),
        ("Up / down", f"{rate(hop.up[-1]) if hop.up else '-'} / {rate(hop.down[-1]) if hop.down else '-'}"),
        ("Uptime", uptime_text(now - hop.since if hop.since else None) if key != "homerelay" or not mon.homerelay_boot
         else uptime_text(now - mon.homerelay_boot) + " (home relay booted)"),
        ("Encryption", enc),
        ("Entry", SECURITY[mon.mode][key][0]),
        ("Exit", SECURITY[mon.mode][key][1]),
        ("Opens it", SECURITY[mon.mode][key][2]),
        ("Can see", sees),
    ]
    if key == "pc":
        rows.insert(1, ("Home relay tunnel", mon.tunnel))
    if key == "internet":
        rows += [("Exit place", mon.exit_place or "-"), ("DNS", mon.dns_state)]
    if key == "mullvad" and mon.mode == "nested":
        rows[2] = ("Latency", (f"{hop.latency_ms:.0f} ms" if hop.latency_ms is not None else "-")
                   + " (home relay > exit relay > Mullvad DNS)")
    return [(name, linktype.words(value, mon.link)) for name, value in rows]


# Card look shared with Nyx's HUD cards: square, dark body, header strip "NN // NAME" with a badge, accent outline
# on the chosen card, mono data rows with a green "> " prompt.
NYX = {"stage": "#07070B", "body": "#141118", "header": "#181220", "line": "#3A1F4F", "inset": "#0F0D13",
       "accent": "#A855F7", "text": "#EEEEEE", "muted": "#AAAAAA", "ok": "#6FD1A6", "bad": "#EF4444",
       "warn": "#E0A552", "off": "#5b6270"}
MONO = ("Consolas", 10)
MONO_S = ("Consolas", 9)
MONO_T = ("Consolas", 11, "bold")


def badge(status: str) -> str:
    return {"up": "[LIVE]", "down": "[DOWN]", "off": "[OFF]"}.get(status, "[ ?? ]")


def shared_monitor(app) -> Monitor:
    """One monitor per Doxy window, shared by the Route tab, the Live chain window and the map cards."""
    mon = getattr(app, "_live_chain_monitor", None)
    if mon is None:
        cfg = app.cfg
        saved = chainmode.load_settings(cfg)
        homerelay_login = saved.get("homerelay") or (f"{cfg.homerelay_user}@{cfg.homerelay_host}" if cfg.homerelay_user and cfg.homerelay_host else None)
        if homerelay_login and homerelay_login.startswith("USER@"):
            homerelay_login = None
        relay = (saved.get("relay") or "").split("@")[-1]
        mon = Monitor(homerelay_login, relay, cfg.homerelay_host or "")
        mon.start()
        app._live_chain_monitor = mon
        app.bind("<Destroy>", lambda e: mon.close() if e.widget is app else None, add="+")   # no ssh left behind
    return mon


def open_window(app) -> None:
    import tkinter as tk
    win = tk.Toplevel(app)
    win.title("Live chain")
    win.configure(bg=NYX["stage"], padx=14, pady=12)
    win.geometry("980x800")
    build(win, app, events=True)


def build(win, app, events: bool = True):
    """The live chain view inside any frame or window. Stops redrawing when the frame is destroyed."""
    import tkinter as tk

    c = NYX
    mon = shared_monitor(app)
    picked = tk.StringVar(win, value="pc")
    show = tk.BooleanVar(win, value=False)
    colour = {"up": c["ok"], "down": c["bad"], "off": c["off"], "unknown": c["warn"]}

    top = tk.Frame(win, bg=c["stage"])
    top.pack(fill="x")
    tk.Label(top, text="// LIVE CHAIN", fg=c["accent"], bg=c["stage"], font=MONO_T).pack(side="left")
    mode_label = tk.Label(top, text="", fg=c["muted"], bg=c["stage"], font=MONO_S)
    mode_label.pack(side="left", padx=14)
    tk.Checkbutton(top, text="show addresses", variable=show, bg=c["stage"], fg=c["muted"], selectcolor=c["inset"],
                   activebackground=c["stage"], activeforeground=c["text"], font=MONO_S).pack(side="right")

    verdict_bar = tk.Label(win, text="", font=MONO_S, anchor="w", padx=10, pady=6, bg=c["inset"])
    verdict_bar.pack(fill="x", pady=(8, 0))

    circuit = tk.Canvas(win, height=118, bg=c["stage"], highlightthickness=0)
    circuit.pack(fill="x", pady=(8, 8))

    middle = tk.Frame(win, bg=c["stage"])
    middle.pack(fill="both", expand=True)
    card = tk.Frame(middle, bg=c["body"], highlightthickness=1, highlightbackground=c["accent"], width=400, height=360)
    card.pack(side="left", fill="y")
    card.pack_propagate(False)
    head = tk.Frame(card, bg=c["header"])
    head.pack(fill="x")
    tk.Frame(card, bg=c["line"], height=1).pack(fill="x")
    card_title = tk.Label(head, fg=c["accent"], bg=c["header"], font=MONO_T, padx=12, pady=8)
    card_title.pack(side="left")
    card_badge = tk.Label(head, fg=c["muted"], bg=c["header"], font=MONO_S, padx=12)
    card_badge.pack(side="right")
    body = tk.Frame(card, bg=c["body"], padx=14, pady=10)
    body.pack(fill="both", expand=True)

    graph_box = tk.Frame(middle, bg=c["inset"], highlightthickness=1, highlightbackground=c["line"])
    graph_box.pack(side="left", fill="both", expand=True, padx=(10, 0))
    graph = tk.Canvas(graph_box, bg=c["inset"], highlightthickness=0)
    graph.pack(fill="both", expand=True)

    tk.Label(win, text="// EVENTS", fg=c["accent"], bg=c["stage"], font=MONO_S).pack(anchor="w", pady=(10, 2))
    log = tk.Text(win, height=7 if events else 4, bg=c["inset"], fg=c["muted"], relief="flat", font=MONO_S, state="disabled",
                  highlightthickness=1, highlightbackground=c["line"])
    log.pack(fill="x")

    def draw_circuit():
        circuit.delete("all")
        width = max(circuit.winfo_width(), 700)
        step = width / len(HOPS)
        cw, top_y, bottom_y = min(150, step - 18), 14, 100
        for i, key in enumerate(HOPS):
            hop, x = mon.hops[key], step * i + step / 2
            left, right = x - cw / 2, x + cw / 2
            if i:
                live = hop.status == "up" and mon.hops[HOPS[i - 1]].status == "up"
                circuit.create_line(left - (step - cw), 57, left, 57, fill=c["ok"] if live else c["line"],
                                    width=2, dash=() if live else (4, 3))
            chosen = key == picked.get()
            tag = "hop_" + key
            circuit.create_rectangle(left, top_y, right, bottom_y, fill=c["body"],
                                     outline=c["accent"] if chosen else c["line"], width=1, tags=tag)
            circuit.create_rectangle(left + 1, top_y + 1, right - 1, top_y + 26, fill=c["header"], outline="", tags=tag)
            circuit.create_line(left + 1, top_y + 26, right - 1, top_y + 26, fill=c["line"], tags=tag)
            circuit.create_text(left + 8, top_y + 13, anchor="w", font=MONO_S, fill=c["accent"], tags=tag,
                                text=f"{i + 1:02d} // {NAMES[key].split()[0].upper()}")
            circuit.create_rectangle(right - 14, top_y + 9, right - 6, top_y + 17, outline="",
                                     fill=colour.get(hop.status, c["warn"]), tags=tag)
            lat = f"{hop.latency_ms:.0f} ms" if hop.latency_ms is not None else "- ms"
            circuit.create_text(left + 8, top_y + 42, anchor="w", font=MONO_S, fill=c["ok"], tags=tag,
                                text=f"> {badge(hop.status)} {lat}")
            up = short_rate(hop.up[-1]) if hop.up else "-"
            down = short_rate(hop.down[-1]) if hop.down else "-"
            circuit.create_text(left + 8, top_y + 62, anchor="w", font=MONO_S, fill=c["muted"], tags=tag,
                                text=f"^ {up}  v {down}")
            circuit.tag_bind(tag, "<Button-1>", lambda _e, k=key: (picked.set(k), refresh(full=True)))
            circuit.tag_bind(tag, "<Enter>", lambda _e: circuit.configure(cursor="hand2"))
            circuit.tag_bind(tag, "<Leave>", lambda _e: circuit.configure(cursor=""))
        for (x0, y0, dx, dy) in ((2, 2, 1, 1), (width - 2, 2, -1, 1), (2, 116, 1, -1), (width - 2, 116, -1, -1)):
            circuit.create_line(x0, y0 + 14 * dy, x0, y0, x0 + 14 * dx, y0, fill=c["accent"], width=2)

    def draw_panel():
        key = picked.get()
        hop = mon.hops[key]
        card_title.configure(text=f"{HOPS.index(key) + 1:02d} // {NAMES[key].upper()}")
        card_badge.configure(text=badge(hop.status), fg=colour.get(hop.status, c["warn"]))
        for child in body.winfo_children():
            child.destroy()
        for name, value in details(mon, key, show.get()):
            row = tk.Frame(body, bg=c["body"])
            row.pack(fill="x", pady=2)
            tk.Label(row, text=f"> {name.lower():<10}", fg=c["ok"], bg=c["body"], font=MONO_S, anchor="nw",
                     width=13).pack(side="left", anchor="n")
            bad = value.startswith(("down", "LEAK")) or "LEAK" in value or "SEES YOUR SITES" in value
            tk.Label(row, text=value, fg=c["bad"] if bad else c["text"], bg=c["body"], font=MONO_S, anchor="w",
                     justify="left", wraplength=250).pack(side="left", fill="x")

    def draw_graph():
        graph.delete("all")
        w, h = max(graph.winfo_width(), 200), max(graph.winfo_height(), 140)
        for gy in range(1, 4):
            graph.create_line(0, h * gy / 4, w, h * gy / 4, fill=c["line"], dash=(2, 4))
        hop = mon.hops[picked.get()]
        series = [(list(hop.down), c["ok"]), (list(hop.up), c["accent"])]
        peak = max([1.0] + [v for s, _ in series for v in s])
        for values, col in series:
            if len(values) > 1:
                pts = []
                for i, v in enumerate(values):
                    pts += [w - (len(values) - 1 - i) * (w / HISTORY_S), h - 22 - v / peak * (h - 48)]
                graph.create_line(*pts, fill=col, width=2)
        graph.create_text(10, 12, anchor="w", font=MONO_S, fill=c["accent"],
                          text=f"// TRAFFIC {NAMES[picked.get()].upper()}  [{HISTORY_S}s]  peak {rate(peak)}")
        graph.create_text(10, h - 10, anchor="w", font=MONO_S, fill=c["ok"],
                          text=f"v down {rate(hop.down[-1]) if hop.down else '-'}")
        graph.create_text(170, h - 10, anchor="w", font=MONO_S, fill=c["accent"],
                          text=f"^ up {rate(hop.up[-1]) if hop.up else '-'}")
        if picked.get() == "internet":
            graph.create_text(w / 2, h / 2, font=MONO_S, fill=c["muted"], text="no counters at the exit: see the card")
        elif not hop.up:
            graph.create_text(w / 2, h / 2, font=MONO_S, fill=c["muted"], text="waiting for the home relay's counters")

    shown_events = [0]

    def draw_log(full=False):
        with mon.lock:
            items = list(mon.events)
        if full or len(items) != shown_events[0]:
            log.configure(state="normal")
            log.delete("1.0", "end")
            for when, text in items[-60:]:
                log.insert("end", f"[{when}] {mask(text, show.get())}\n")
            log.see("end")
            log.configure(state="disabled")
            shown_events[0] = len(items)

    def refresh(full=False):
        mode_label.configure(text=f"mode: {mon.mode}   homerelay tunnel: {mon.tunnel}")
        level, words = verdict(mon)
        verdict_bar.configure(text=("[OK] " if level == "ok" else "[!] ") + words,
                              fg={"ok": c["ok"], "warn": c["warn"], "bad": c["bad"]}[level])
        draw_circuit()
        draw_panel()
        draw_graph()
        draw_log(full)

    def tick():
        try:
            if not win.winfo_exists():
                return
            refresh()
            win.after(1000, tick)
        except tk.TclError:          # the tab was left: its widgets are gone
            return

    show.trace_add("write", lambda *_: refresh(full=True))
    tk.Label(win, text="Checks through the chain run only while the home relay tunnel is on. Addresses masked unless shown.",
             fg=c["muted"], bg=c["stage"], font=MONO_S).pack(anchor="w", pady=(6, 0))
    tick()
    return mon
