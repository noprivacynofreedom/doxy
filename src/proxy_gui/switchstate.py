"""What a switch on the screen shows: the real state read from the backend, plus a command the owner just gave.

One rule for every switch (TUN, System proxy, VPN): the screen never claims a state the backend has not reported.
After a click the switch shows STARTING or STOPPING with a spinner until the backend reports the new state. If it
does not arrive in time the switch says so (DID NOT START / DID NOT STOP) instead of quietly falling back.
"""
from __future__ import annotations

WORDS = {"off": "OFF", "on": "ON", "starting": "STARTING", "stopping": "STOPPING", "bad": "PROBLEM"}
STATES = tuple(WORDS)


def display(real: str, pending: tuple[str, float] | None, now: float) -> tuple[str, str, tuple[str, float] | None]:
    """(state to draw, words beside it, pending command still waiting or None).

    real: "on", "off", "starting", "stopping" or "bad" as the backend reports it.
    pending: ("on" | "off", deadline) from the click, or None. now and deadline use the same clock.
    """
    real = real if real in STATES else "bad"
    if pending is None:
        return real, WORDS[real], None
    target, deadline = pending
    if real == target:
        return real, WORDS[real], None                 # arrived: the request is finished
    if now < deadline:
        busy = "starting" if target == "on" else "stopping"
        return busy, WORDS[busy], pending
    return "bad", "DID NOT START" if target == "on" else "DID NOT STOP", None


def command(target: str, now: float, wait_s: float) -> tuple[str, float]:
    """The pending request to remember when a click was accepted."""
    return target, now + wait_s
