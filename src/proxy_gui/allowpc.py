"""'Allow this PC only': the way out when TUN blocks the PC and nothing can reach the internet.

It stops the TUN service and removes Doxy's blocking rules through the Windows administrator prompt. The tunnel
settings are kept. Every use shows a red warning first and is recorded in the history (never a secret).
"""
from __future__ import annotations

import tkinter as tk

from . import history, tunservice

RED = "#E5484D"
BG = "#1B1025"
TEXT = "#F3ECFA"

TITLE = "Allow this PC only: read before you continue"


def consequences(route: str) -> list[str]:
    """Every consequence the owner must see before this runs. Plain words, no softening."""
    via = route or "your route"
    return [
        "WHAT HAPPENS: Doxy's blocking rules are removed and the TUN service is stopped. TUN stays installed and "
        "its settings are kept. Windows asks for administrator rights first.",
        f"TRAFFIC: programs that went through {via} now connect directly from this PC, using your home address. "
        "Websites, apps and games see your real address and location.",
        "VECTOR, ISP: your ISP can see every site name looked up by DNS and the addresses you connect to, until "
        "TUN is turned on again.",
        "VECTOR, LEAKS: anything that bypasses the tunnel is no longer blocked. Traffic can leak whenever a "
        "program connects directly, including apps that ignore the Windows proxy.",
        "NOT GUARANTEED: if the tunnel adapter still holds the routes, the internet may still fail until TUN is "
        "turned off. Doxy cannot test this from here; the state line shows the result.",
        "CONSEQUENCE LATER: turning TUN on again re-applies the blocking, and traffic is held again until the "
        "route answers.",
        "RECORDED: Doxy writes one line to its history (time and result). No address or key is written.",
    ]


def choose(parent, route: str) -> str | None:
    """Show the red warning. Returns 'allow', 'off', 'retry', or None (cancel). Needs a display."""
    result: dict[str, str | None] = {"value": None}
    win = tk.Toplevel(parent)
    win.title(TITLE)
    win.configure(bg=BG)
    win.transient(parent)
    tk.Label(win, text="READ BEFORE YOU CONTINUE", fg=RED, bg=BG,
             font=("Segoe UI", 13, "bold"), anchor="w").pack(fill="x", padx=18, pady=(16, 6))
    for line in consequences(route):
        tk.Label(win, text=line, fg=RED if line.split(":")[0] in ("VECTOR, ISP", "VECTOR, LEAKS", "NOT GUARANTEED")
                 else TEXT, bg=BG, wraplength=560, justify="left", anchor="w",
                 font=("Segoe UI", 10)).pack(fill="x", padx=18, pady=3)
    bar = tk.Frame(win, bg=BG)
    bar.pack(fill="x", padx=18, pady=(12, 16))

    def pick(value: str | None) -> None:
        result["value"] = value
        win.destroy()

    tk.Button(bar, text="Allow this PC only", bg=RED, fg="#ffffff", command=lambda: pick("allow")).pack(side="left")
    tk.Button(bar, text="Turn TUN off instead", command=lambda: pick("off")).pack(side="left", padx=8)
    tk.Button(bar, text="Try starting again", command=lambda: pick("retry")).pack(side="left", padx=8)
    tk.Button(bar, text="Cancel", command=lambda: pick(None)).pack(side="right")
    win.protocol("WM_DELETE_WINDOW", lambda: pick(None))
    win.grab_set()
    parent.wait_window(win)
    return result["value"]


def allow_this_pc_only(data_dir, parent, route: str, confirmed: bool, run=tunservice.allow_pc_elevated,
                       hwnd=None) -> tuple[bool, str]:
    """Run the escape only after the owner confirmed the red warning. Records the request either way."""
    if not confirmed:
        return False, "Cancelled. Nothing was changed."
    done, text = run(hwnd=hwnd)
    history.record(data_dir, "tun_allow_pc", "requested; " + ("administrator prompt opened" if done else f"refused: {text}"))
    return done, text
