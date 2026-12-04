"""Frame timing: smooth when you are looking, cheap when you are not."""
from __future__ import annotations

import ctypes
import sys

FAST_MS = 16        # packets moving, Doxy in front: about 60 frames a second
CALM_MS = 33        # only the shapes turning: about 30
BEHIND_MS = 66      # visible, but another window is in front (a game, a browser): about 15
MAX_STEP = 0.1      # seconds; after a pause the animation carries on and does not jump
BUSY_SHARE = 0.4    # drawing may use at most this share of the time between frames


def interval_ms(in_front: bool, packets: bool, cost_ms: float) -> int:
    """Time from one frame's start to the next. Slows down by itself on a busy or slow PC."""
    wanted = (FAST_MS if packets else CALM_MS) if in_front else BEHIND_MS
    return int(max(wanted, min(100.0, cost_ms / BUSY_SHARE)))


def step_seconds(now: float, before: float | None) -> float:
    """Movement follows the real clock, so a late frame does not slow the motion down."""
    return 0.0 if before is None else max(0.0, min(MAX_STEP, now - before))


class FineTimer:
    """Windows timers tick every 15.6 ms unless asked to be finer. Held only while animating in front."""

    def __init__(self):
        self.on = False

    def set(self, wanted: bool) -> None:
        if wanted == self.on or sys.platform != "win32":
            return
        winmm = ctypes.windll.winmm
        (winmm.timeBeginPeriod if wanted else winmm.timeEndPeriod)(1)
        self.on = wanted


def in_front(window_handle: int) -> bool:
    """True if this top-level window is the one Windows has in front."""
    if sys.platform != "win32":
        return True
    user = ctypes.windll.user32
    user.GetForegroundWindow.restype = ctypes.c_void_p
    user.GetAncestor.restype = ctypes.c_void_p
    user.GetAncestor.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    return user.GetForegroundWindow() == user.GetAncestor(window_handle, 2)
