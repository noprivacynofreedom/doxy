"""The VPN tab: start, stop, choose where it comes out, multihop and protection settings.

Every change asks first, then runs one checked command and reads the real state back.
"""
from __future__ import annotations

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .system import IS_WINDOWS
from . import modes, vpn
from .ui import ACCENT, BG, BOLD, CARD, FG, HOVER, MUTED, OK, SMALL, WAIT, WARN, button, label

ANY_CITY = "Any city"
SWITCH_ROWS = [
    ("lockdown", "Kill switch (lockdown mode)", "Blocks all internet whenever the VPN is disconnected.", ("on", "off")),
    ("autoconnect", "Connect automatically", "The VPN connects when it starts.", ("on", "off")),
    ("lan", "Local network sharing", "Must be allowed, or the tunnel to your home relay stops working.", ("allow", "block")),
    ("quantum", "Quantum-resistant keys", "Stronger key exchange for the VPN tunnel.", ("on", "off")),
    ("daita", "DAITA", "Adds cover traffic against traffic-pattern analysis. Costs some speed.", ("on", "off")),
]


def change(app, action: str, *values, ask: str = "") -> None:
    """Confirm, run one command, then read the state again."""
    if action in ("connect", "reconnect") and app.homerelay_blocks("The VPN app"):
        return
    try:
        argv = vpn.command(action, *values)
    except ValueError as exc:
        messagebox.showwarning("VPN", str(exc))
        return
    if not messagebox.askokcancel("Change the VPN", ask or f"Run this VPN change?\n\n{' '.join(argv[1:])}"):
        app.render()
        return
    app.footer.configure(text="Changing the VPN...")

    def done(result):
        ok, text = result
        app.footer.configure(text="VPN updated." if ok else f"The VPN refused: {text.strip()[:140]}")
        reload(app)
        app.refresh_local()

    app._run("vpn-change", lambda: vpn.run(argv), done)


def reload(app) -> None:
    known = (app.extra.get("vpn") or {}).get("countries")
    app._run("vpn-read", lambda: vpn.read_state(relays=known),
             lambda state: (app.extra.__setitem__("vpn", state), app.render()))


def view(app) -> None:
    state = app.extra.get("vpn")
    if state is None:
        reload(app)
        label(app.inner, "Reading the VPN...", MUTED, SMALL, bg=BG).pack(anchor="w", padx=6, pady=16)
        return
    if not state["available"]:
        label(app.inner, "No VPN command-line tool answered on this PC.", MUTED, SMALL, bg=BG).pack(anchor="w", padx=6, pady=16)
        return
    _mode_card(app)
    _status_card(app, state)
    _route_card(app, state)
    _protection_card(app, state)
    if IS_WINDOWS:
        _split_card(app, state)


HIDDEN = "••••••••"


class Eye(tk.Canvas):
    """Show or hide the location text beside it. Open eye: click to show. Crossed out: click to hide."""

    def __init__(self, parent, app, what: str):
        super().__init__(parent, width=28, height=18, bg=CARD, highlightthickness=1, highlightbackground=CARD,
                         highlightcolor=ACCENT, cursor="hand2", takefocus=1)
        self.app, self.what = app, what
        shown = what in app.vpn_shown
        colour = FG if shown else MUTED
        self.create_line(4, 10, 9, 6, 15, 4, 21, 6, 26, 10, smooth=True, fill=colour, width=1)
        self.create_line(4, 10, 9, 14, 15, 16, 21, 14, 26, 10, smooth=True, fill=colour, width=1)
        self.create_oval(12, 7, 18, 13, fill=colour, outline="")
        if shown:
            self.create_line(7, 17, 23, 3, fill=colour, width=2)
        for event in ("<Button-1>", "<Return>", "<space>"):   # mouse or keyboard
            self.bind(event, lambda _e: self.toggle())

    def toggle(self) -> None:
        self.app.vpn_shown.symmetric_difference_update({self.what})
        self.app.render()


def _mode_card(app) -> None:
    card = app._card()
    label(card, "Connect with", FG, BOLD).pack(anchor="w")
    row = tk.Frame(card, bg=CARD)
    row.pack(anchor="w", pady=6)
    now = app.connection_mode()
    for key, title in modes.MODES.items():
        b = button(row, title, lambda k=key: app.set_connection_mode(k))
        b.configure(bg=ACCENT if key == now else HOVER)
        b.pack(side="left", padx=1)
    label(card, modes.ABOUT.get(now, "Reading the current state..."), MUTED, SMALL, wraplength=760).pack(anchor="w")


def _status_card(app, state: dict) -> None:
    card = app._card()
    connected = state["status"] in ("connected", "connecting")
    right = tk.Frame(card, bg=CARD)
    right.pack(side="right")
    button(right, "Refresh", lambda: reload(app)).pack(side="right")
    button(right, "Reconnect", lambda: change(app, "reconnect", ask="Reconnect the VPN now?")).pack(side="right", padx=8)
    button(right, "Disconnect" if connected else "Connect",
           lambda: change(app, "disconnect" if connected else "connect",
                          ask="Disconnect the VPN? This PC's traffic will go out normally." if connected else
                          "Connect the VPN? This PC's own internet traffic will go through it."),
           primary=True).pack(side="right")
    tk.Label(card, text="●", bg=CARD, font=("Segoe UI", 20),
             fg=OK if state["status"] == "connected" else (WARN if connected else WAIT)).pack(side="left", padx=(0, 12))
    text = tk.Frame(card, bg=CARD)
    text.pack(side="left")
    label(text, f"VPN {state['status']}", FG, BOLD).pack(anchor="w")
    where = " · ".join(x for x in (state["where"], state["relay"]) if x)
    line = tk.Frame(text, bg=CARD)
    line.pack(anchor="w")
    if not where:
        label(line, "no relay in use", MUTED, SMALL).pack(side="left")
        return
    label(line, f"Location   {where if 'relay' in app.vpn_shown else HIDDEN}", MUTED, SMALL).pack(side="left")
    Eye(line, app, "relay").pack(side="left", padx=6)


def _path_words(state: dict) -> str:
    name = lambda pair: " / ".join(x.upper() for x in pair if x) or "ANY"
    hops = ([f"entry {name(state['entry'])}"] if state["multihop"] == "on" else []) + [f"exit {name(state['exit'])}"]
    return "This PC  >  " + "  >  ".join(hops) + "  >  internet"


def _picker(parent, state: dict, current: tuple) -> tuple:
    """Country and city boxes. Returns a function giving the chosen codes."""
    countries = state["countries"]
    by_label = {f"{info['name']} ({code})": code for code, info in sorted(countries.items(), key=lambda c: c[1]["name"])}
    country = ttk.Combobox(parent, values=list(by_label), state="readonly", width=28)
    city = ttk.Combobox(parent, state="readonly", width=24)
    cities: dict = {}

    def fill(_event=None, keep: str = ""):
        cities.clear()
        info = countries.get(by_label.get(country.get(), ""), {})
        cities.update({f"{c['name']} ({code})": code for code, c in info.get("cities", {}).items()})
        city.configure(values=[ANY_CITY, *cities])
        city.set(next((text for text, code in cities.items() if code == keep), ANY_CITY))

    country.bind("<<ComboboxSelected>>", fill)
    country.set(next((text for text, code in by_label.items() if code == current[0]), ""))
    fill(keep=current[1])
    country.pack(side="left")
    city.pack(side="left", padx=8)

    def chosen() -> tuple:
        code = by_label.get(country.get(), "")
        return tuple(x for x in (code, cities.get(city.get(), "")) if x)

    return chosen


def _route_card(app, state: dict) -> None:
    card = app._card()
    label(card, "VPN route", FG, BOLD).pack(anchor="w")
    shown = "route" in app.vpn_shown
    path = tk.Frame(card, bg=CARD)
    path.pack(anchor="w", pady=(4, 8))
    label(path, _path_words(state) if shown else f"Route locations   {HIDDEN}", FG, ("Consolas", 10)).pack(side="left")
    Eye(path, app, "route").pack(side="left", padx=8)
    if not shown:   # the boxes would show the chosen places, so they stay away until asked for
        label(card, "Click the eye to see or change the locations.", MUTED, SMALL).pack(anchor="w")
    for action, title, current in (("exit-location", "Comes out in", state["exit"]),
                                   ("entry-location", "Multihop entry", state["entry"])) if shown else ():
        row = tk.Frame(card, bg=CARD)
        row.pack(fill="x", pady=3)
        label(row, title, MUTED, SMALL, width=16).pack(side="left")
        chosen = _picker(row, state, current)

        def apply(a=action, get=chosen, t=title):
            codes = get()
            if not codes:
                app.footer.configure(text="Choose a country first.")
                return
            change(app, a, *codes, ask=f"{t}: {' / '.join(codes).upper()}. The VPN reconnects if it is connected.")

        button(row, "Apply", apply).pack(side="left", padx=8)
    row = tk.Frame(card, bg=CARD)
    row.pack(fill="x", pady=(6, 0))
    label(row, "Multihop", MUTED, SMALL, width=16).pack(side="left")
    _toggle(app, row, "multihop", state["multihop"], ("on", "off"),
            "Send VPN traffic through two servers: the entry, then the exit.")


def _toggle(app, parent, action: str, value: str, options: tuple, explain: str) -> None:
    for option in options:
        b = button(parent, option.capitalize(),
                   lambda o=option: change(app, action, o, ask=f"{explain}\n\nSet to {o.upper()}?") if o != value else None)
        b.configure(bg=ACCENT if option == value else HOVER, pady=3)
        b.pack(side="left", padx=1)
    if not value:
        label(parent, "not read", MUTED, SMALL).pack(side="left", padx=8)


def _protection_card(app, state: dict) -> None:
    card = app._card()
    label(card, "Protection", FG, BOLD).pack(anchor="w")
    for action, title, explain, options in SWITCH_ROWS:
        row = tk.Frame(card, bg=CARD)
        row.pack(fill="x", pady=3)
        label(row, title, FG, SMALL, width=28).pack(side="left")
        _toggle(app, row, action, state[action], options, explain)
        label(row, explain, MUTED, SMALL).pack(side="left", padx=12)
    label(card, "Blocking by the VPN's DNS", FG, SMALL).pack(anchor="w", pady=(10, 2))
    if state["custom_dns"]:
        label(card, "The VPN uses custom DNS servers, so Doxy leaves these alone.", MUTED, SMALL).pack(anchor="w")
        return
    row = tk.Frame(card, bg=CARD)
    row.pack(anchor="w")
    for name in vpn.BLOCKERS:
        on = name in state["blockers"]
        wanted = [b for b in vpn.BLOCKERS if (b in state["blockers"]) != (b == name)]
        b = button(row, name.replace("-", " ").capitalize(),
                   lambda w=wanted, n=name, was=on: change(
                       app, "dns-block", *w, ask=f"{'Stop blocking' if was else 'Block'} {n.replace('-', ' ')}?"))
        b.configure(bg=ACCENT if on else HOVER, pady=3)
        b.pack(side="left", padx=(0, 4))


def _split_card(app, state: dict) -> None:
    card = app._card()
    head = tk.Frame(card, bg=CARD)
    head.pack(fill="x")
    label(head, "Programs that skip the VPN (split tunnel)", FG, BOLD).pack(side="left")

    def add():
        path = filedialog.askopenfilename(title="Program that should skip the VPN", filetypes=[("Programs", "*.exe")])
        if path:
            change(app, "split-add", path.replace("/", "\\"), ask=f"Let this program skip the VPN?\n\n{path}")

    button(head, "Add program", add).pack(side="right")
    row = tk.Frame(card, bg=CARD)
    row.pack(fill="x", pady=6)
    _toggle(app, row, "split", state["split"], ("on", "off"), "Let the listed programs skip the VPN.")
    for path in state["split_apps"]:
        line = tk.Frame(card, bg=CARD)
        line.pack(fill="x", pady=2)
        button(line, "Remove", lambda p=path: change(app, "split-remove", p, ask=f"Send this program through the VPN again?\n\n{p}")).pack(side="right")
        label(line, path, MUTED, SMALL).pack(side="left")
    label(card, "This applies to a program's own connections. Traffic a program sends through Doxy leaves from "
                "Doxy's core, so its entry here does not apply to that.", MUTED, SMALL, wraplength=760).pack(anchor="w", pady=(4, 0))
