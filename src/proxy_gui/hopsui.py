"""The hop chain manager's card in the Route tab: one row per hop, an editor, a switch, a test button.

Reuses the route editor's dialogs and save flow. Saved to profiles.json; the core reads it at Apply.
Nothing on this screen shows a key or password: key boxes show dots, and a saved key is never put back in a box.
"""
from __future__ import annotations

import threading
import tkinter as tk
from tkinter import messagebox, ttk

from . import autoroute, hops, hoptest, v2ray
from .ui import BG, CARD, FG, MUTED, OK, BAD, SMALL, WARN, Switch, button, label


def _commit(app, change) -> bool:
    try:
        hops.save(hops.path_of(app.cfg), change())
    except (OSError, ValueError) as exc:
        messagebox.showwarning("Not saved", str(exc))
        return False
    app.footer.configure(text="Saved. Press Apply and restart core to use it.")
    app.render()
    return True


def card(app) -> None:
    from . import editor
    try:
        data = hops.load(hops.path_of(app.cfg))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        label(app.inner, f"profiles.json cannot be read: {exc}", MUTED, SMALL, bg=BG, wraplength=760).pack(anchor="w", pady=8)
        return
    box = editor._section(app, "Hop chain (nodes)", "Add hop", lambda: dialog(app, data))
    label(box, "Each node can be reached through another (Chain through). Keys and passwords are saved for "
               "your account only and are never shown. Switch a node ON, then press Apply and restart core.",
          MUTED, SMALL, wraplength=760).pack(anchor="w", pady=(2, 4))
    imports = tk.Frame(box, bg=CARD)
    imports.pack(anchor="w", pady=(0, 4))
    button(imports, "Import WireGuard file", lambda: _import(app, data)).pack(side="left")
    button(imports, "Paste V2Ray link", lambda: _link_dialog(app, data)).pack(side="left", padx=6)
    _presets(app, box, data)
    if not data["hops"]:
        label(box, "No hops yet.", MUTED, SMALL).pack(anchor="w")
    for h in data["hops"]:
        _row(app, box, data, h)


def _presets(app, box, data: dict) -> None:
    """One click sets which hops are on and which route is used. Then the core is restarted so the map agrees."""
    bar = tk.Frame(box, bg=CARD)
    bar.pack(fill="x", pady=(2, 4))
    label(bar, "Preset", FG).pack(side="left", padx=(0, 8))
    names = [hops.GAMING] + [p["name"] for p in data["presets"]]
    pick = ttk.Combobox(bar, values=names, state="readonly", width=30)
    pick.set(names[0])
    pick.pack(side="left")

    def choose():
        if _commit(app, lambda: hops.apply_preset(data, pick.get())):
            app.restart_core()
    button(bar, "Use preset", choose, primary=True).pack(side="left", padx=6)
    button(bar, "Save current as preset", lambda: _save_dialog(app, data)).pack(side="left")
    button(bar, "Delete preset", lambda: pick.get() != hops.GAMING and _commit(
        app, lambda: hops.remove_preset(data, pick.get()))).pack(side="left", padx=6)


def _save_dialog(app, data: dict) -> None:
    from . import editor
    win, body = editor._dialog(app, "Save preset")
    name = editor._entry(body)
    editor._field(body, 0, "Preset name", name)
    label(body, "Remembers which hops are ON and which route is in use. No keys are stored in it.", MUTED, SMALL,
          wraplength=320).grid(row=1, column=0, columnspan=2, sticky="w")

    def save():
        if _commit(app, lambda: hops.save_preset(data, name.get().strip())):
            win.destroy()
    editor._buttons(win, body, 2, save)
    name.focus_set()


def _row(app, box, data: dict, h: dict) -> None:
    row = tk.Frame(box, bg=CARD)
    row.pack(fill="x", pady=(8, 0))
    top = tk.Frame(row, bg=CARD)
    top.pack(fill="x")
    switch = Switch(top, lambda n=h["name"], on=h["enabled"]: _commit(app, lambda: hops.set_enabled(data, n, not on)),
                    label_w=0)
    switch.set("on" if h["enabled"] else "off")
    switch.pack(side="left", padx=(0, 8))
    label(top, h["name"], FG).pack(side="left")
    label(top, hops.describe(h), MUTED, SMALL).pack(side="left", padx=10)
    name = h["name"]
    for text, command in (("Remove", lambda: _drop(app, data, name)), ("Edit", lambda: dialog(app, data, h)),
                          ("▼", lambda: _commit(app, lambda: hops.move_hop(data, name, 1))),
                          ("▲", lambda: _commit(app, lambda: hops.move_hop(data, name, -1)))):
        button(top, text, command).pack(side="right", padx=(2, 0))
    button(top, "Ping / Handshake", lambda: _test(app, h, result)).pack(side="right", padx=6)
    if h["enabled"]:
        button(top, "Use" if data["active"] != name else "In use",
               lambda: _commit(app, lambda: hops.set_active(data, name))).pack(side="right", padx=2)
    after = hops.exit_words(h)
    if after:
        label(row, after, MUTED, SMALL, wraplength=740).pack(anchor="w", padx=(96, 0))
    result = label(row, "", MUTED, SMALL, wraplength=740)
    result.pack(anchor="w", padx=(96, 0))


def _import(app, data: dict) -> None:
    """A WireGuard .conf becomes a hop. Its keys are sealed at once and never shown."""
    from pathlib import Path
    from tkinter import filedialog
    from . import wireguard
    chosen = filedialog.askopenfilename(title="Choose a WireGuard profile",
                                        filetypes=[("WireGuard profile", "*.conf"), ("All files", "*.*")])
    if not chosen:
        return
    source = Path(chosen)
    try:
        if source.stat().st_size > 64_000:
            raise ValueError("That file is too large to be a WireGuard profile.")
        entry, _ = wireguard.parse(source.read_text(encoding="utf-8-sig"), source.stem[:32] or "WireGuard")
        plain = hops.plain_from_entry(entry)
    except (OSError, UnicodeError, ValueError) as exc:
        messagebox.showwarning("Not imported", str(exc))
        return
    if _commit(app, lambda: hops.put_hop(data, plain)):
        messagebox.showinfo("Imported", f"Imported as '{plain['name']}'. Your .conf file still holds the keys in plain "
                                        "text: delete it yourself when you are done.")


def _link_dialog(app, data: dict) -> None:
    from . import editor
    win, body = editor._dialog(app, "Paste V2Ray link")
    link = editor._entry(body)
    link.configure(show="•")        # the link holds the ID: keep it off the screen
    editor._field(body, 0, "vmess:// or vless:// link", link)

    def add() -> dict:
        form = v2ray.parse_link(link.get())
        taken, name, n = {h["name"].lower() for h in data["hops"]}, form["name"], 2
        while form["name"].lower() in taken:        # there is no name box here: number a repeated name
            form["name"], n = f"{name[:28].strip()} {n}", n + 1
        return hops.put_hop(data, form)

    def save():
        if _commit(app, add):
            win.destroy()

    editor._buttons(win, body, 1, save)
    link.focus_set()


def use_route(app, name: str) -> bool:
    """Make a hop the route in use. Saved in profiles.json; the core uses it after Apply."""
    try:
        data = hops.load(hops.path_of(app.cfg))
    except (OSError, ValueError, KeyError, TypeError):
        return False
    return _commit(app, lambda: hops.set_active(data, name))


def _drop(app, data: dict, name: str) -> None:
    if messagebox.askokcancel("Remove hop", f"Remove {name}?"):
        _commit(app, lambda: hops.remove_hop(data, name))


def _test(app, h: dict, out) -> None:
    out.configure(text="Testing...", fg=MUTED)

    def work():
        result = hoptest.node_test(h)
        colour = {"ok": OK, "fail": BAD}.get(result.status, WARN)
        app.after(0, lambda: out.winfo_exists() and out.configure(text=result.detail, fg=colour))
    threading.Thread(target=work, daemon=True).start()


def dialog(app, data: dict, old: dict | None = None) -> None:
    from . import editor
    win, body = editor._dialog(app, "Edit hop" if old else "Add hop")
    old = old or {}
    name = editor._entry(body, old.get("name", ""))
    kind = ttk.Combobox(body, values=[hops.LABELS[p] for p in hops.PROTOCOLS], state="readonly", width=31)
    kind.set(hops.LABELS[old.get("protocol", "shadowsocks")])
    host = editor._entry(body, old.get("server", ""))
    port = editor._entry(body, str(old.get("port", "")))
    mtu = editor._entry(body, str(old.get("mtu", hops.DEFAULT_MTU)))
    from . import routing
    try:
        outside = [s["name"] for s in routing.load(routing.setup_path(app.cfg))["servers"]]    # HOME-DIRECT, HOME-WARP ...
    except (OSError, ValueError, KeyError, TypeError):
        outside = []
    mine = {h["name"] for h in data["hops"]}
    others = (["(none: straight from this PC)"] + [h["name"] for h in data["hops"] if h["name"] != old.get("name")]
              + [n for n in outside if n not in mine])
    detour = ttk.Combobox(body, values=others, state="readonly", width=31)
    detour.set(old.get("detour") or others[0])
    for row, (text, widget) in enumerate([("Name", name), ("Protocol", kind), ("Server", host), ("Port", port),
                                          ("MTU", mtu), ("Chain through (detour)", detour)]):
        editor._field(body, row, text, widget)
    extra = tk.Frame(body, bg=CARD)
    extra.grid(row=6, column=0, columnspan=2, sticky="we")
    fields: dict = {}

    def protocol() -> str:
        return next(p for p in hops.PROTOCOLS if hops.LABELS[p] == kind.get())

    def secret_entry(row: int, text: str) -> tk.Entry:
        entry = editor._entry(extra)
        entry.configure(show="•")
        editor._field(extra, row, text, entry)
        if old.get(hops.SECRET_FIELD.get(old.get("protocol", ""), "") + "_protected") and old.get("protocol") == protocol():
            label(extra, "A key is saved. Leave blank to keep it.", MUTED, SMALL).grid(row=row + 1, column=1, sticky="w")
        return entry

    def switch_row(row: int, text: str, on: bool) -> Switch:
        state = {"on": on}
        sw = Switch(extra, lambda: (state.update(on=not state["on"]), sw.set("on" if state["on"] else "off")), label_w=0)
        sw.set("on" if on else "off")
        sw.state_flag = state
        label(extra, text, MUTED, SMALL).grid(row=row, column=0, sticky="w", pady=4, padx=(0, 10))
        sw.grid(row=row, column=1, sticky="w", pady=4)
        return sw

    def build(*_):
        for child in extra.winfo_children():
            child.destroy()
        fields.clear()
        p, same = protocol(), old.get("protocol") == protocol()
        if p == "shadowsocks":
            box = ttk.Combobox(extra, values=hops.CIPHERS, state="readonly", width=31)
            box.set(old.get("cipher", hops.CIPHERS[0]) if same else hops.CIPHERS[0])
            editor._field(extra, 0, "Cipher", box)
            fields.update(cipher=box, key=secret_entry(1, "Key"))
            fields["udp"] = switch_row(3, "UDP relay", old.get("udp", True) if same else True)
            fields["mullvad_entry"] = editor._entry(extra, old.get("mullvad_entry", "") if same else "")
            editor._field(extra, 4, "VPN entry node label (map, optional)", fields["mullvad_entry"])
            fields["mullvad_exit"] = editor._entry(extra, old.get("mullvad_exit", "") if same else "")
            editor._field(extra, 5, "VPN exit node label (map, optional)", fields["mullvad_exit"])
        elif p in hops.V2RAY:
            fields["uuid"] = secret_entry(0, "ID (UUID)")

            def choice(row: int, text: str, key: str, values: tuple, default: str):
                box = ttk.Combobox(extra, values=values, state="readonly", width=31)
                box.set(old.get(key, default) if same else default)
                editor._field(extra, row, text, box)
                fields[key] = box

            def text_row(row: int, text: str, key: str):
                fields[key] = editor._entry(extra, old.get(key, "") if same else "")
                editor._field(extra, row, text, fields[key])

            if p == "vmess":
                choice(2, "Cipher", "cipher", hops.VMESS_CIPHERS, "auto")
            else:
                choice(2, "Flow (usually empty)", "flow", hops.FLOWS, "")
            choice(3, "Transport", "transport", hops.TRANSPORTS, "tcp")
            fields["tls"] = switch_row(4, "TLS", old.get("tls", True) if same else True)
            text_row(5, "Server name / SNI (optional)", "sni")
            text_row(6, "WebSocket host (optional)", "host")
            text_row(7, "WebSocket path or gRPC name", "path")
            if p == "vless":
                text_row(8, "REALITY public key (optional)", "reality_key")
                text_row(9, "REALITY short ID (optional)", "short_id")
        elif p == "wireguard":
            fields.update(private_key=secret_entry(0, "Private key"))
            fields["public_key"] = editor._entry(extra, old.get("public_key", "") if same else "")
            editor._field(extra, 2, "Peer public key", fields["public_key"])
            fields["preshared_key"] = editor._entry(extra)
            fields["preshared_key"].configure(show="•")
            editor._field(extra, 3, "Preshared key (optional)", fields["preshared_key"])
            if same and old.get("preshared_key_protected"):
                label(extra, "A preshared key is saved. Leave blank to keep it.", MUTED, SMALL).grid(row=4, column=1, sticky="w")
            fields["ip"] = editor._entry(extra, old.get("ip", "") if same else "")
            editor._field(extra, 5, "Local tunnel IP", fields["ip"])
            fields["dns"] = editor._entry(extra, ", ".join(old.get("dns", [])) if same else "")
            editor._field(extra, 6, "DNS", fields["dns"])
            fields["vpn"] = switch_row(7, "Draw as a VPN (entry + exit stops)", old.get("vpn", False) if same else False)
            fields["location"] = editor._entry(extra, old.get("location", "") if same else "")
            editor._field(extra, 8, "Exit location label (map)", fields["location"])
            fields["mullvad_entry"] = editor._entry(extra, old.get("mullvad_entry", "") if same else "")
            editor._field(extra, 9, "Then VPN entry node label (map, optional)", fields["mullvad_entry"])
            fields["mullvad_exit"] = editor._entry(extra, old.get("mullvad_exit", "") if same else "")
            editor._field(extra, 10, "Then VPN exit node label (map, optional)", fields["mullvad_exit"])
        else:
            fields["username"] = editor._entry(extra, old.get("username", "") if same else "")
            editor._field(extra, 0, "User name" if p == "ssh" else "User name (optional)", fields["username"])
            fields["password"] = secret_entry(1, "Password" if p == "ssh" else "Password (optional)")
            if p == "socks5":
                fields["remote_dns"] = switch_row(3, "Remote DNS (socks5h)", old.get("remote_dns", True) if same else True)

    kind.bind("<<ComboboxSelected>>", build)
    build()

    def plain() -> dict:
        number, size = port.get().strip(), mtu.get().strip()
        if not number.isdigit() or not size.isdigit():
            raise ValueError("Port and MTU must be numbers.")
        picked = detour.get()
        out = {"name": name.get().strip(), "protocol": protocol(), "server": host.get().strip(), "port": int(number),
               "mtu": int(size), "enabled": old.get("enabled", True), "detour": "" if picked == others[0] else picked}
        for key, widget in fields.items():
            if isinstance(widget, Switch):
                out[key] = widget.state_flag["on"]
            elif key == "dns":
                out[key] = [a.strip() for a in widget.get().split(",") if a.strip()]
            else:
                out[key] = widget.get().strip() if key != "key" else widget.get()
        return out

    def save():
        if _commit(app, lambda: hops.put_hop(data, plain(), old.get("name", ""))):
            win.destroy()

    editor._buttons(win, body, 7, save)
    name.focus_set()
