"""The Setup tab: servers, multihop chains, the route in use and direct rules.

Every change is checked and saved at once. The running core picks it up when you
press Apply, which restarts only Doxy's own core.
"""
from __future__ import annotations

import re
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from .system import IS_WINDOWS, OS
from . import autoroute, hops, hopsui, routemap, routing, wireguard
from .install import ICON_CHOICES
from .ui import ACCENT, BG, BOLD, CARD, FG, HOVER, MUTED, SMALL, WARN, button, label

RULE_LABELS = {"PROCESS-NAME": "Program (for example steam.exe)",
               "DOMAIN-SUFFIX": "Website (for example example.com)",
               "IP-CIDR": "Address range (for example 192.168.1.0/24)"}


def stored_text(app) -> str:
    """The saved file and VPN state, so the screen is redrawn only when they change."""
    try:
        text = routing.setup_path(app.cfg).read_text(encoding="utf-8")
    except OSError:
        text = ""
    try:
        stamp = hops.path_of(app.cfg).stat().st_mtime_ns     # a change time, not the file: its keys stay out of this text
    except OSError:
        stamp = 0
    return text + repr(((app.live.ip or {}).get("warp"), app.data.get("mullvad"), stamp))


class RouteTab:
    """Live routing map on top, everything that can be changed underneath."""

    def __init__(self, app):
        self.app = app
        self.map = None
        if routing.setup_path(app.cfg).is_file():
            card = app._card()
            label(card, "Live routing", FG, BOLD).pack(anchor="w")
            label(card, "Rules are checked top to bottom. Click a destination to use it for everything else; "
                        "click a rule box to add a rule.", MUTED, SMALL).pack(anchor="w", pady=(2, 8))
            self.map = routemap.RouteMap(card, self.use, self.add_for)
            self.map.pack(fill="x")
        _routing_view(app)
        self.refresh()

    def use(self, target: str):
        data = self._data()
        if data is None or target in ("REJECT", data["active"] if not self.app.core.running else self.app.live.chosen):
            return
        live = self.app.live
        if self.app.core.running and self.app.core.controller and target in live.options:
            controller, group, mode = self.app.core.controller, live.group, live.mode

            def work():
                controller.select(group, target)
                if mode == "global":
                    controller.select("GLOBAL", target)

            def done(_):
                live.proxies.get(group, {})["now"] = target
                live.sites.clear()
                live.ip = None
                self._save_active(data, target)
                self.app.footer.configure(text=f"Now using {target}.")

            self.app._run("choose", work, done)
        else:
            self._save_active(data, target)

    def _save_active(self, data: dict, target: str) -> None:
        """A click on a destination: a hop of the hop chain card is saved there, any other in the route setup."""
        try:
            saved = hops.load(hops.path_of(self.app.cfg))
        except (OSError, ValueError, KeyError, TypeError):
            saved = hops.empty()
        autoroute.set_on(self.app.cfg, False)       # you picked a route yourself
        if target in {h["name"] for h in saved["hops"]}:
            hopsui.use_route(self.app, target)
            return
        if saved["active"]:
            try:
                hops.save(hops.path_of(self.app.cfg), hops.set_active(saved, ""))
            except (OSError, ValueError):
                pass
        _commit(self.app, lambda: {**data, "active": target})

    def add_for(self, key: str):
        data = self._data()
        if data is None or key == "default":
            return
        if key == "block":
            if messagebox.askokcancel("Plain web block", "Turn the plain-web block off? Unencrypted web pages "
                                                         "could then use your proxy."):
                _commit(self.app, lambda: {**data, "block_plain_http": False})
        elif key == "direct":
            _rule_dialog(self.app, data)
        else:
            _route_rule_dialog(self.app, data, preset=key[4:])

    def _data(self):
        try:
            return routing.load(routing.setup_path(self.app.cfg))
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def refresh(self):
        data = self._data()
        if self.map is None or data is None:
            return
        app, live = self.app, self.app.live
        running = app.core.running
        note = ""
        if running and live.options and set(live.options) - {autoroute.NAME} != {"DIRECT", *(s["name"] for s in data["servers"]),
                                                             *(c["name"] for c in data["chains"])}:
            note = "Saved changes are not in the running core yet. Press Apply and restart core."
        elif running and app.core.applied is not None and _rules_of(app.core.applied) != _rules_of(data):
            note = "Saved rules are not in the running core yet. Press Apply and restart core."
        active = live.route if running and live.route else data["active"]
        try:
            hop_data = hops.load(hops.path_of(app.cfg))
        except (OSError, ValueError, KeyError, TypeError):
            hop_data = None
        if not (running and live.route) and hop_data and hop_data["active"]:
            active = hop_data["active"]
        self.map.show(routemap.lanes(data, live.connections if running else [], active, hop_data), dict(live.pings),
                      active, running, note)


def _rules_of(data: dict) -> tuple:
    """The parts of a setup that only take effect after a restart."""
    return (data["servers"], data["chains"], data["direct_rules"], data.get("route_rules", []),
            bool(data.get("block_plain_http")))


def settings_state(app) -> str:
    return repr(((app.live.ip or {}).get("warp"), app.data.get("mullvad"), app.data.get("mullvad_lan")))


def _start_card(app) -> None:
    card = _section(app, "When Doxy starts")
    row = tk.Frame(card, bg=CARD)
    row.pack(fill="x")
    label(row, f"Turn the {OS} proxy on", FG, SMALL, width=28).pack(side="left")
    on = app.saved["proxy_on_start"]
    app.start_proxy_btn = button(row, "On" if on else "Off", lambda: app.set_proxy_on_start(not on))
    app.start_proxy_btn.configure(bg=ACCENT if on else HOVER, pady=3)
    app.start_proxy_btn.pack(side="left")
    label(card, "On: once its core passes the health check, Doxy points Windows at itself without asking. It "
                "leaves another program's proxy alone. Off: Doxy asks first. Exit always turns it off again. "
                "Doxy also comes back with your window, page, map view and routing mode; it asks before "
                "reconnecting the VPN.", MUTED, SMALL, wraplength=760).pack(anchor="w", pady=(4, 0))


def settings_view(app) -> None:
    _start_card(app)
    _vpn_card(app)
    _icon_card(app)


def _vpn_card(app) -> None:
    card = _section(app, "Other layers")
    if app.cfg.has_homerelay:
        warp = (app.live.ip or {}).get("warp", "")
        state = {"on": "on at the last IP check", "plus": "on at the last IP check", "off": "OFF at the last IP check"}.get(
            warp, "not checked: press Run full check on Home")
        _row(card, "Cloudflare WARP (runs on the home relay)", state)
        row = tk.Frame(card, bg=CARD)
        row.pack(fill="x", pady=(2, 0))
        button(row, "How to check WARP on the home relay", lambda: app.do_action("guide_homerelay_warp")).pack(side="left")
    _row(card, "TUN mode (whole-PC capture)", "not available: needs administrator rights or a service")
    label(card, "The VPN on this PC has its own tab.", MUTED, SMALL).pack(anchor="w", pady=(6, 0))


def _icon_card(app) -> None:
    card = _section(app, "App icon")
    row = tk.Frame(card, bg=CARD)
    row.pack(anchor="w", pady=(6, 0))
    for name, title in ICON_CHOICES.items():
        tk.Radiobutton(row, text=title, value=name, variable=app.icon_var, bg=CARD, fg=FG, selectcolor=HOVER,
                       activebackground=CARD, activeforeground=FG, highlightthickness=0,
                       command=lambda n=name: app.set_icon(n)).pack(side="left", padx=(0, 18))


def _routing_view(app) -> None:
    path = routing.setup_path(app.cfg)
    if not path.is_file():
        card = app._card()
        label(card, "No setup yet", FG, BOLD).pack(anchor="w")
        what = ("Creates HOME-DIRECT and HOME-WARP from your SSH tunnel ports, plus your direct rules."
                if app.cfg.has_homerelay else "Creates an empty setup. Then add your own servers or import a WireGuard file.")
        label(card, f"{what} After that, everything is edited here.", MUTED, SMALL, wraplength=760).pack(anchor="w", pady=(2, 8))
        button(card, "Create my setup", lambda: _commit(app, lambda: routing.first_setup(app.cfg)),
               primary=True).pack(anchor="w")
        return
    try:
        data = routing.load(path)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        label(app.inner, f"routing.json cannot be read: {exc}", MUTED, SMALL, bg=BG, wraplength=760).pack(anchor="w", pady=16)
        return
    _apply_bar(app)
    _route_card(app, data)
    _split_card(app, data)
    _guard_card(app, data)
    _servers_card(app, data)
    hopsui.card(app)
    _chains_card(app, data)
    _rules_card(app, data)


def _commit(app, change) -> bool:
    """Run one change, check it, save it. A bad value is explained and nothing is saved."""
    try:
        routing.save(routing.setup_path(app.cfg), change())
    except (OSError, ValueError) as exc:
        messagebox.showwarning("Not saved", str(exc))
        return False
    app.footer.configure(text="Saved. Press Apply to use it in the core.")
    app.render()
    return True


def _apply_bar(app) -> None:
    card = app._card()
    running = app.core.running
    button(card, "Apply and restart core" if running else "Apply and start core",
           app.restart_core, primary=True).pack(side="left")
    label(card, "Changes are saved as you make them. The core uses them after Apply.", MUTED, SMALL).pack(side="left", padx=12)


def _section(app, title: str, add_text: str = "", add=None) -> tk.Frame:
    card = app._card()
    head = tk.Frame(card, bg=CARD)
    head.pack(fill="x")
    label(head, title, FG, BOLD).pack(side="left")
    if add:
        button(head, add_text, add).pack(side="right")
    return card


def moved(items: list, index: int, step: int) -> list:
    """The list with one entry moved up (-1) or down (+1). The ends stay put."""
    out = list(items)
    other = index + step
    if 0 <= other < len(out):
        out[index], out[other] = out[other], out[index]
    return out


def _row(card, title: str, detail: str, edit=None, remove=None, move=None) -> None:
    row = tk.Frame(card, bg=CARD)
    row.pack(fill="x", pady=(6, 0))
    if remove:
        button(row, "Remove", remove).pack(side="right")
    if edit:
        button(row, "Edit", edit).pack(side="right", padx=6)
    if move:
        button(row, "▼", lambda: move(1)).pack(side="right")
        button(row, "▲", lambda: move(-1)).pack(side="right", padx=(0, 2))
    label(row, title, FG).pack(side="left")
    label(row, detail, MUTED, SMALL).pack(side="left", padx=10)


def _route_card(app, data: dict) -> None:
    card = _section(app, "Route in use (everything not listed under direct rules)")
    names = ["DIRECT"] + [s["name"] for s in data["servers"]] + [c["name"] for c in data["chains"]]
    try:
        saved_hops = hops.load(hops.path_of(app.cfg))
    except (OSError, ValueError, KeyError, TypeError):
        saved_hops = hops.empty()
    chosen = app.route_var  # one variable for the app's whole life, never freed mid-run
    chosen.set(saved_hops["active"] or data["active"])

    def radio(name: str, text: str, command) -> None:
        tk.Radiobutton(card, text=text, value=name, variable=chosen, bg=CARD, fg=FG, selectcolor=HOVER,
                       activebackground=CARD, activeforeground=FG, highlightthickness=0, anchor="w",
                       command=command).pack(anchor="w", pady=1)

    def pick_setup(n: str) -> None:
        def change():
            if saved_hops["active"]:
                hops.save(hops.path_of(app.cfg), hops.set_active(saved_hops, ""))   # one route in use, not two
            return {**data, "active": n}
        _commit(app, change)

    for name in names:
        radio(name, "DIRECT (no proxy)" if name == "DIRECT" else name, lambda n=name: pick_setup(n))
    choices = hops.route_choices(saved_hops)
    if choices:
        label(card, "Routes built in the hop chain card. Each goes THROUGH the hops named:", MUTED, SMALL).pack(
            anchor="w", pady=(8, 0))
        for name, words in choices:
            radio(name, words, lambda n=name: hopsui.use_route(app, n))


def _split_card(app, data: dict) -> None:
    card = _section(app, "Different route for some apps or websites", "Add route rule",
                    lambda: _route_rule_dialog(app, data))
    label(card, "Keep WARP as the route in use, and send what needs speed through HOME-DIRECT here.",
          MUTED, SMALL).pack(anchor="w", pady=(6, 0))
    entries = data.get("route_rules", [])
    for index, entry in enumerate(entries):
        kind, _, value = entry["match"].partition(",")
        rest = entries[:index] + entries[index + 1:]
        _row(card, f"{index + 1}. {value}", f"{RULE_LABELS[kind].split(' (')[0]}  >  {entry['via']}",
             edit=lambda i=index: _route_rule_dialog(app, data, index=i),
             remove=lambda rest=rest, v=value: _remove(app, "route rule", v, lambda: {**data, "route_rules": rest}),
             move=None if len(entries) < 2 else
             (lambda step, i=index: _commit(app, lambda: {**data, "route_rules": moved(entries, i, step)})))


def _guard_card(app, data: dict) -> None:
    card = _section(app, "Encryption guard")
    on = bool(data.get("block_plain_http"))
    row = tk.Frame(card, bg=CARD)
    row.pack(fill="x", pady=(6, 0))
    toggle = button(row, "On" if on else "Off", lambda: _commit(app, lambda: {**data, "block_plain_http": not on}))
    toggle.configure(bg=ACCENT if on else HOVER)
    toggle.pack(side="right")
    label(row, "Block plain web pages (port 80) from using a proxy", FG).pack(side="left")
    label(card, "Works in Rule mode, for traffic sent to Doxy. Direct rules are not affected. It does not check "
                "other ports. End-to-end encryption comes from HTTPS between your app and the website; "
                "a proxy cannot add it.", MUTED, SMALL, wraplength=760).pack(anchor="w", pady=(4, 0))


def _route_rule_dialog(app, data: dict, preset: str = "", index: int | None = None) -> None:
    old = data.get("route_rules", [])[index] if index is not None else None
    win, body = _dialog(app, "Edit route rule" if old else "Add route rule")
    kinds = {text: kind for kind, text in RULE_LABELS.items()}
    kind = ttk.Combobox(body, values=list(kinds), state="readonly", width=40)
    kind.set(RULE_LABELS["DOMAIN-SUFFIX"])
    value = _entry(body)
    targets = [s["name"] for s in data["servers"]] + [c["name"] for c in data["chains"]]
    via = ttk.Combobox(body, values=targets, state="readonly", width=40)
    via.set(old["via"] if old else preset)
    if old:
        old_kind, _, old_value = old["match"].partition(",")
        kind.set(RULE_LABELS[old_kind])
        value.insert(0, old_value)
    _field(body, 0, "Match by", kind)
    _field(body, 1, "Value", value)
    _field(body, 2, "Send through", via)

    def save():
        entry = {"match": f"{kinds[kind.get()]},{value.get().strip()}", "via": via.get()}
        rules = list(data.get("route_rules", []))
        if old:
            rules[index] = entry
        else:
            rules.append(entry)
        if _commit(app, lambda: {**data, "route_rules": rules}):
            win.destroy()

    _buttons(win, body, 3, save)
    value.focus_set()


def _servers_card(app, data: dict) -> None:
    card = _section(app, "Servers", "Add server", lambda: _server_dialog(app, data))
    bar = tk.Frame(card, bg=CARD)
    bar.pack(fill="x", pady=(6, 0))
    button(bar, "Import WireGuard file", lambda: import_wireguard(app, data)).pack(side="left")
    label(bar, ("Keys are saved encrypted for your Windows account." if IS_WINDOWS else "Keys are saved in files only your account can read."), MUTED, SMALL).pack(side="left", padx=10)
    for s in data["servers"]:
        extra = "  · keys encrypted" if s["type"] == "wireguard" else ""
        _row(card, s["name"], f"{s['type']}  {s['server']}:{s['port']}{extra}",
             edit=lambda s=s: (_rename_dialog if s["type"] == "wireguard" else _server_dialog)(app, data, s),
             remove=lambda n=s["name"]: _remove(app, "server", n, lambda: routing.remove_server(data, n)))


def _chains_card(app, data: dict) -> None:
    card = _section(app, "Older chains (Servers list only, no Shadowsocks)", "Add chain", lambda: _chain_dialog(app, data))
    if not data["chains"]:
        label(card, "None. Prefer the Hop chain card above: it chains any hop through any other, including Shadowsocks and WireGuard.", MUTED, SMALL).pack(anchor="w", pady=(6, 0))
    for c in data["chains"]:
        _row(card, c["name"], "This PC  >  " + "  >  ".join(c["hops"]) + "  >  internet",
             edit=lambda c=c: _chain_dialog(app, data, c),
             remove=lambda n=c["name"]: _remove(app, "chain", n, lambda: routing.remove_chain(data, n)))
        for note in routing.chain_warnings(data, c["hops"]):
            label(card, note, WARN, SMALL, wraplength=760).pack(anchor="w")


def _rules_card(app, data: dict) -> None:
    card = _section(app, "Direct rules (these skip the proxy)", "Add rule", lambda: _rule_dialog(app, data))
    for rule in data["direct_rules"]:
        kind, _, value = rule.partition(",")
        rest = [r for r in data["direct_rules"] if r != rule]
        _row(card, value, RULE_LABELS[kind].split(" (")[0],
             remove=lambda rest=rest, v=value: _remove(app, "rule", v, lambda: {**data, "direct_rules": rest}))


def _remove(app, kind: str, name: str, change) -> None:
    if messagebox.askokcancel(f"Remove {kind}", f"Remove {name}?"):
        _commit(app, change)


# ---------- dialogs ----------
def _dialog(app, title: str) -> tuple[tk.Toplevel, tk.Frame]:
    win = tk.Toplevel(app)
    win.title(title)
    win.configure(bg=CARD)
    win.resizable(False, False)
    win.transient(app)
    win.geometry(f"+{app.winfo_rootx() + 160}+{app.winfo_rooty() + 120}")
    body = tk.Frame(win, bg=CARD, padx=18, pady=14)
    body.pack()
    win.bind("<Escape>", lambda e: win.destroy())
    win.after(50, lambda: win.winfo_exists() and win.grab_set())
    return win, body


def _field(body, row: int, text: str, widget) -> None:
    label(body, text, MUTED, SMALL).grid(row=row, column=0, sticky="w", pady=4, padx=(0, 10))
    widget.grid(row=row, column=1, sticky="we", pady=4)


def _entry(body, value="") -> tk.Entry:
    entry = tk.Entry(body, width=34, bg=HOVER, fg=FG, insertbackground=FG, relief="flat")
    entry.insert(0, value)
    return entry


def _buttons(win, body, row: int, save) -> None:
    bar = tk.Frame(body, bg=CARD)
    bar.grid(row=row, column=0, columnspan=2, sticky="e", pady=(12, 0))
    button(bar, "Cancel", win.destroy).pack(side="right")
    button(bar, "Save", save, primary=True).pack(side="right", padx=8)
    win.bind("<Return>", lambda e: save())


def _machine_box(body, old: dict | None) -> ttk.Combobox:
    box = ttk.Combobox(body, values=list(routing.MACHINES.values()), state="readonly", width=31)
    box.set(routing.MACHINES[(old or {}).get("icon", "")])
    return box


def _machine_chosen(box: ttk.Combobox) -> dict:
    """{"icon": key}, or nothing when not set."""
    key = next((k for k, words in routing.MACHINES.items() if words == box.get()), "")
    return {"icon": key} if key else {}


def _server_dialog(app, data: dict, old: dict | None = None) -> None:
    win, body = _dialog(app, "Edit server" if old else "Add server")
    name = _entry(body, old["name"] if old else "")
    kind = ttk.Combobox(body, values=routing.TYPES, state="readonly", width=31)
    kind.set(old["type"] if old else "socks5")
    host = _entry(body, old["server"] if old else "")
    port = _entry(body, str(old["port"]) if old else "")
    machine = _machine_box(body, old)
    for row, (text, widget) in enumerate([("Name", name), ("Type", kind), ("Address", host), ("Port", port),
                                          ("Machine (map picture)", machine)]):
        _field(body, row, text, widget)
    label(body, "Servers that need a password are not supported yet. Machine only changes the picture. A Windows "
                "PC still has to run the proxy type above: Remote Desktop itself cannot carry it.", MUTED, SMALL,
          wraplength=380).grid(row=5, column=0, columnspan=2, sticky="w")

    def save():
        def change():
            number = port.get().strip()
            if not number.isdigit():
                raise ValueError("Port must be a number from 1 to 65535.")
            server = {"name": name.get().strip(), "type": kind.get(), "server": host.get().strip(), "port": int(number),
                      **_machine_chosen(machine)}
            return routing.put_server(data, server, old["name"] if old else "")
        if _commit(app, change):
            win.destroy()

    _buttons(win, body, 6, save)
    name.focus_set()


def profile_name(stem: str, data: dict) -> str:
    """A usable, unused server name from a file name."""
    base = re.sub(r"[^A-Za-z0-9 _.-]", "", stem).strip(" _.-")[:26] or "WireGuard"
    taken = {s["name"].lower() for s in data["servers"]} | {c["name"].lower() for c in data["chains"]}
    name, number = base, 2
    while name.lower() in taken or name.upper() in routing.RESERVED:
        name, number = f"{base} {number}", number + 1
    return name


def import_wireguard(app, data: dict) -> None:
    chosen = filedialog.askopenfilename(title="Choose a WireGuard profile",
                                        filetypes=[("WireGuard profile", "*.conf"), ("All files", "*.*")])
    if not chosen:
        return
    source = Path(chosen)
    try:
        if source.stat().st_size > 64_000:
            raise ValueError("That file is too large to be a WireGuard profile.")
        entry, ignored = wireguard.parse(source.read_text(encoding="utf-8-sig"), profile_name(source.stem, data))
    except (OSError, UnicodeError, ValueError) as exc:
        messagebox.showwarning("Not imported", str(exc))
        return
    if _commit(app, lambda: routing.put_server(data, entry)):
        text = (f"Imported as '{entry['name']}'. Pick it under Route in use or add it to a chain, then press Apply.\n\n"
                "Your original .conf file still holds the key in plain text. Doxy did not change or delete it; "
                "delete it yourself if you no longer need it.")
        if ignored:
            text += f"\n\nThe file also had command lines ({', '.join(ignored)}). Doxy ignores them and never runs them."
        messagebox.showinfo("WireGuard profile imported", text)


def _rename_dialog(app, data: dict, old: dict) -> None:
    win, body = _dialog(app, "Rename WireGuard server")
    name = _entry(body, old["name"])
    _field(body, 0, "Name", name)
    machine = _machine_box(body, old)
    _field(body, 3, "Machine (map picture)", machine)
    label(body, "To change anything else, import the new .conf file.", MUTED, SMALL).grid(row=1, column=0, columnspan=2, sticky="w")

    def save():
        kept = {key: value for key, value in old.items() if key != "icon"}
        changed = {**kept, "name": name.get().strip(), **_machine_chosen(machine)}
        if _commit(app, lambda: routing.put_server(data, changed, old["name"])):
            win.destroy()

    _buttons(win, body, 4, save)
    name.focus_set()


def _chain_dialog(app, data: dict, old: dict | None = None) -> None:
    win, body = _dialog(app, "Edit chain" if old else "Add chain")
    name = _entry(body, old["name"] if old else "")
    _field(body, 0, "Name", name)
    hops: list[str] = list(old["hops"]) if old else []
    listing = tk.Listbox(body, height=routing.MAX_HOPS, width=34, bg=HOVER, fg=FG, relief="flat",
                         selectbackground=ACCENT, highlightthickness=0, activestyle="none")
    _field(body, 1, "Hops, in order", listing)
    pick = ttk.Combobox(body, values=[s["name"] for s in data["servers"]], state="readonly", width=31)
    _field(body, 2, "Server", pick)
    note = label(body, "", WARN, SMALL, wraplength=380)
    note.grid(row=4, column=0, columnspan=2, sticky="w")

    def redraw(select: int | None = None):
        listing.delete(0, "end")
        for number, hop in enumerate(hops, start=1):
            listing.insert("end", f"{number}. {hop}")
        if select is not None:
            listing.selection_set(select)
        note.configure(text="\n".join(routing.chain_warnings(data, hops)))

    def add():
        if pick.get() and pick.get() not in hops and len(hops) < routing.MAX_HOPS:
            hops.append(pick.get())
            redraw()

    def move(step: int):
        if listing.curselection():
            i = listing.curselection()[0]
            j = i + step
            if 0 <= j < len(hops):
                hops[i], hops[j] = hops[j], hops[i]
                redraw(j)

    def drop():
        if listing.curselection():
            hops.pop(listing.curselection()[0])
            redraw()

    bar = tk.Frame(body, bg=CARD)
    bar.grid(row=3, column=1, sticky="w", pady=4)
    for text, command in [("Add hop", add), ("Up", lambda: move(-1)), ("Down", lambda: move(1)), ("Remove hop", drop)]:
        button(bar, text, command).pack(side="left", padx=(0, 6))

    def save():
        chain = {"name": name.get().strip(), "hops": list(hops)}
        if _commit(app, lambda: routing.put_chain(data, chain, old["name"] if old else "")):
            win.destroy()

    _buttons(win, body, 5, save)
    redraw()
    name.focus_set()


def _rule_dialog(app, data: dict) -> None:
    win, body = _dialog(app, "Add direct rule")
    kinds = {text: kind for kind, text in RULE_LABELS.items()}
    kind = ttk.Combobox(body, values=list(kinds), state="readonly", width=40)
    kind.set(RULE_LABELS["PROCESS-NAME"])
    value = _entry(body)
    _field(body, 0, "Match by", kind)
    _field(body, 1, "Value", value)

    def save():
        rule = f"{kinds[kind.get()]},{value.get().strip()}"
        if _commit(app, lambda: {**data, "direct_rules": data["direct_rules"] + [rule]}):
            win.destroy()

    _buttons(win, body, 2, save)
    value.focus_set()
