"""The small window where you tick which routes Auto may use."""
from __future__ import annotations

import tkinter as tk

from . import autoroute, hops, routing
from .ui import ACCENT, BAD, BG, BOLD, FG, HOVER, MUTED, OK, SMALL, WARN, button, label

PLACES = ("1st", "2nd", "3rd")


def place(number: int) -> str:
    return PLACES[number] if number < len(PLACES) else f"{number + 1}th"


def routes_of(app) -> tuple[list[str], dict, dict]:
    """(every route Auto can be given, safest first; the route setup; the hops)."""
    try:
        data = routing.load(routing.setup_path(app.cfg))
        saved = hops.load(hops.path_of(app.cfg))
        names = [s["name"] for s in data["servers"]] + [c["name"] for c in data["chains"]]
        names += [p["name"] for p in hops.compile_proxies(saved)]
        return autoroute.ranked(names, data, saved), data, saved
    except (OSError, ValueError, KeyError, TypeError):
        return [], {}, {}


def open_window(app) -> None:
    names, setup, hop_data = routes_of(app)
    if not names:
        app.footer.configure(text="Save a route setup first, then set up Auto.")
        return
    ticked = [name for name in autoroute.load(app.cfg)["routes"] if name in names]

    window = tk.Toplevel(app)
    window.title("Auto backup")
    window.configure(bg=BG, padx=16, pady=14)
    window.transient(app)
    label(window, "Tick routes in the order Auto should try them.", FG, BOLD, bg=BG).pack(anchor="w")
    label(window, "Auto uses the 1st while it answers, moves down if it stops, and goes back when it recovers.\n"
                  "It never sends traffic out without a route: if none answer, connections fail.",
          MUTED, SMALL, bg=BG).pack(anchor="w", pady=(4, 8))
    best = autoroute.suggested(names, setup, hop_data)
    advice = (f"Suggested: {' then '.join(best)}." if len(best) >= 2 else
              "Not enough safe routes to suggest a backup. Read the lines below before ticking.")
    top = tk.Frame(window, bg=BG)
    top.pack(fill="x", pady=(0, 6))
    label(top, advice, FG, SMALL, bg=BG).pack(side="left")
    label(window, "Listed safest first. This is judged from your setup, not measured. No route leaves no trace.",
          MUTED, SMALL, bg=BG).pack(anchor="w", pady=(0, 6))

    holder = tk.Frame(window, bg=BG)
    holder.pack(fill="both", expand=True)
    canvas = tk.Canvas(holder, bg=BG, highlightthickness=0, width=640, height=min(420, 44 * len(names)))
    bar = tk.Scrollbar(holder, orient="vertical", command=canvas.yview)
    canvas.configure(yscrollcommand=bar.set)
    bar.pack(side="right", fill="y")
    canvas.pack(side="left", fill="both", expand=True)
    rows = tk.Frame(canvas, bg=BG)
    canvas.create_window(0, 0, window=rows, anchor="nw")
    rows.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
    window.bind("<MouseWheel>", lambda e: canvas.yview_scroll(-1 if e.delta > 0 else 1, "units"))
    buttons: dict[str, tk.Button] = {}

    def paint():
        for name, widget in buttons.items():
            on = name in ticked
            widget.configure(text=place(ticked.index(name)) if on else "tick", bg=ACCENT if on else HOVER)

    def toggle(name):
        ticked.remove(name) if name in ticked else ticked.append(name)
        message.configure(text="")
        paint()

    for name in names:
        row = tk.Frame(rows, bg=BG)
        row.pack(fill="x", pady=2)
        buttons[name] = button(row, "tick", lambda n=name: toggle(n))
        buttons[name].configure(width=6, pady=2)
        buttons[name].pack(side="left")
        rank = autoroute.level(name, setup, hop_data)
        word, why = autoroute.SAFETY[rank]
        label(row, name, FG, SMALL, bg=BG, width=18).pack(side="left", padx=10)
        label(row, word, (OK, OK, MUTED, WARN, BAD)[rank], SMALL, bg=BG, width=8).pack(side="left")
        label(row, why, MUTED, SMALL, bg=BG, wraplength=340).pack(side="left", padx=6)

    message = label(window, "", WARN, SMALL, bg=BG)
    message.pack(anchor="w", pady=(8, 0))

    def use_suggested():
        ticked[:] = best
        paint()

    if len(best) >= 2:
        button(top, "Tick suggested", use_suggested).pack(side="right")

    def save():
        if len(ticked) == 1:
            message.configure(text="Tick at least two routes, or none to remove Auto.")
            return
        autoroute.save(app.cfg, list(ticked), bool(ticked))
        window.destroy()
        if app.core.running:
            app.restart_core()      # asks first; the new list takes effect on a restart
        else:
            app.footer.configure(text="Auto saved. Press Start core.")

    foot = tk.Frame(window, bg=BG)
    foot.pack(fill="x", pady=(8, 0))
    button(foot, "Save and use Auto", save, primary=True).pack(side="right")
    button(foot, "Cancel", window.destroy).pack(side="right", padx=8)
    paint()
