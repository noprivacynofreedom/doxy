"""Colours, fonts and the two widget helpers shared by the window and its editor."""
import math
import tkinter as tk

BG = "#0D0D0D"
CARD = "#141118"     # Nyx card body
HOVER = "#1A1A1A"
FG = "#EEEEEE"
MUTED = "#AAAAAA"
OK = "#6FD1A6"
BAD = "#EF4444"
WAIT = "#5b6270"
ACCENT = "#9333EA"
FONT = ("Segoe UI", 10)
BOLD = ("Segoe UI Semibold", 10)
SMALL = ("Segoe UI", 9)
TITLE = ("Segoe UI Semibold", 15)
WARN = "#E0A552"
LINE = "#292929"
STAGE = "#07070B"
# Nyx HUD card look (square card, header strip "NN // NAME" with a badge, purple outline)
NYX_BODY = "#141118"
NYX_HEAD = "#181220"
NYX_LINE = "#3A1F4F"
NYX_ACCENT = "#A855F7"
MONO = ("Consolas", 10)
MONO_BOLD = ("Consolas", 10, "bold")


def label(parent, text="", fg=FG, font=FONT, bg=CARD, **kw):
    return tk.Label(parent, text=text, fg=fg, bg=bg, font=font, anchor="w", justify="left", **kw)


def card_title(parent, title: str, badge: str = "", bg=CARD):
    """The Nyx card name: "NN // NAME" in mono, and an optional [BADGE] (for example LIVE)."""
    row = tk.Frame(parent, bg=bg)
    tk.Label(row, text=title, fg=NYX_ACCENT, bg=bg, font=MONO_BOLD).pack(side="left")
    if badge:
        tk.Label(row, text=f"[{badge}]", fg=OK if badge == "LIVE" else MUTED, bg=bg, font=MONO).pack(side="left", padx=(8, 0))
    return row


def button(parent, text, command, primary=False, bg=None):
    btn = tk.Button(
        parent, text=text, command=command, font=BOLD if primary else FONT,
        fg="#ffffff" if primary else FG, bg=ACCENT if primary else (bg or HOVER),
        activebackground="#A855F7" if primary else "#2A1A3D", activeforeground="#ffffff",
        relief="flat", bd=0, padx=14, pady=6, cursor="hand2",
    )
    return btn


def _mix(top: str, under: str, cover: float) -> str:
    a, b = (tuple(int(c[i:i + 2], 16) for i in (1, 3, 5)) for c in (top, under))
    return "#%02x%02x%02x" % tuple(round(x * cover + y * (1 - cover)) for x, y in zip(a, b))


def _edge(distance: float) -> float:
    """How much of a pixel is inside a shape, given its signed distance to the edge (negative = inside)."""
    return min(1.0, max(0.0, 0.5 - distance))


def _picture(width: int, height: int, colour_at) -> tk.PhotoImage:
    image = tk.PhotoImage(width=width, height=height)
    image.put("{" + "} {".join(
        " ".join(colour_at(x + 0.5, y + 0.5) for x in range(width)) for y in range(height)) + "}")
    return image


def _ring(size: int, start: int, colour: str, bg: str) -> tk.PhotoImage:
    """Two soft arcs turning round: the 'working on it' circle."""
    c, r, thick = size / 2, size / 2 - size * 0.12, max(2.0, size * 0.14)

    def at(x: float, y: float) -> str:
        d = abs(math.hypot(x - c, y - c) - r) - thick / 2
        angle = (math.degrees(math.atan2(c - y, x - c)) - start) % 360
        if angle < 110 or 180 <= angle < 290:
            return _mix(colour, bg, _edge(d))
        return bg
    return _picture(size, size, at)


class Switch(tk.Canvas):
    """An on/off switch that shows what the backend really reports. States: off, on, starting, stopping, bad.
    While starting or stopping it shows a spinner and ignores clicks. set() only changes what is drawn."""

    W, H = 84, 26
    COLOURS = {"off": WAIT, "on": OK, "starting": WARN, "stopping": WARN, "bad": BAD}

    def __init__(self, parent, command, bg=CARD, label_w=104):
        super().__init__(parent, width=self.W + label_w, height=self.H + 6, bg=bg, highlightthickness=0, cursor="hand2")
        self._command, self._bg, self._label_w = command, bg, label_w
        self._made_for, self._images = 0.0, {}
        self.state, self.words, self._spin, self._job = "off", "", 0, None
        self.bind("<Button-1>", self._clicked)
        self._draw()

    def _clicked(self, _event=None):
        if self.state not in ("starting", "stopping"):
            self._command()

    def set(self, state: str, words: str = "") -> None:
        if (state, words) == (self.state, self.words):
            return
        self.state, self.words = state, words
        self._draw()
        busy = state in ("starting", "stopping")
        if busy and self._job is None:
            self._job = self.after(90, self._tick)
        elif not busy and self._job is not None:
            self.after_cancel(self._job)
            self._job = None

    def _tick(self) -> None:
        self._job = None
        if self.state in ("starting", "stopping") and self.winfo_exists():
            self._spin = (self._spin + 30) % 360
            self._draw()
            self._job = self.after(90, self._tick)

    def _scale(self) -> float:
        try:
            return max(1.0, self.winfo_fpixels("1i") / 96.0)   # follows the screen's own scaling, so it stays sharp
        except tk.TclError:
            return 1.0

    def _draw(self) -> None:
        """One square box, ON / OFF: the accent colour sits on the side that is active, like the mode buttons."""
        self.delete("all")
        s = self._scale()
        if s != self._made_for:
            self._made_for, self._images = s, {}
            self.configure(width=int((self.W + self._label_w) * s), height=int((self.H + 6) * s))
        colour = self.COLOURS.get(self.state, BAD)
        on_side = self.state in ("on", "starting")                 # the highlight sits where the switch is going
        fill = {"on": ACCENT, "off": ACCENT, "starting": WARN, "stopping": WARN}.get(self.state, BAD)
        x0, y0 = 2 * s, 3 * s
        half, height = self.W * s / 2, self.H * s
        for index, word in enumerate(("ON", "OFF")):
            active = (index == 0) == on_side
            left = x0 + index * half
            self.create_rectangle(left, y0, left + half, y0 + height, outline=LINE,
                                  fill=fill if active else HOVER)
            self.create_text(left + half / 2, y0 + height / 2, text=word, font=BOLD,
                             fill="#FFFFFF" if active else MUTED)
        mid = y0 + height / 2
        x1 = x0 + self.W * s
        if self.state in ("starting", "stopping"):
            frame = (self._spin // 30) % 12
            if ("spin", frame) not in self._images:
                self._images[("spin", frame)] = _ring(round(18 * s), frame * 30, WARN, self._bg)
            self.create_image(x1 + 8 * s, mid, image=self._images[("spin", frame)], anchor="w")
            tx = x1 + 34 * s
        else:
            tx = x1 + 10 * s
        self.create_text(tx, mid, text=self.words, anchor="w", fill=colour if self.state != "off" else MUTED, font=BOLD)

    def invoke(self):
        self._clicked()

    def cget(self, key):                                        # tests and callers read the words the way they read a label
        return self.words if key == "text" else super().cget(key)
