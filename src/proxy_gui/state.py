"""How Doxy was left, so it can come back that way. data/state.json. No secrets, addresses or results."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from . import api, layouts, modes

FILE = "state.json"
TABS = ("home", "setup", "vpn", "connections", "core", "settings")
DEFAULTS = {
    "proxy_on_start": True,   # turn the Windows proxy on once Doxy's core is healthy (a switch in Settings)
    "geometry": "",           # window size and place
    "zoomed": False,
    "tab": "home",
    "map_view": "auto",
    "mode": "",               # rule, global or direct
    "connection": "",         # proxy, vpn, both or off, as last in use
    "auto_ping": False,
}
_GEOMETRY = re.compile(r"\d{3,5}x\d{3,5}[+-]-?\d{1,5}[+-]-?\d{1,5}")


def _fits(key: str, value) -> bool:
    if isinstance(DEFAULTS[key], bool):
        return isinstance(value, bool)
    if not isinstance(value, str):
        return False
    allowed = {"tab": TABS, "map_view": tuple(layouts.VIEWS), "mode": ("", *api.MODES),
               "connection": ("", *modes.MODES)}
    if key == "geometry":
        return value == "" or bool(_GEOMETRY.fullmatch(value))
    return value in allowed[key]


def load(data_dir: str | Path) -> dict:
    """Every value that is missing or wrong falls back to its default, one by one."""
    try:
        found = json.loads((Path(data_dir) / FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        found = {}
    found = found if isinstance(found, dict) else {}
    return {key: found[key] if key in found and _fits(key, found[key]) else default
            for key, default in DEFAULTS.items()}


def save(data_dir: str | Path, values: dict) -> None:
    folder = Path(data_dir)
    folder.mkdir(parents=True, exist_ok=True)
    temp = folder / (FILE + ".tmp")
    temp.write_text(json.dumps({key: values[key] for key in DEFAULTS}, indent=2) + "\n", encoding="utf-8")
    os.replace(temp, folder / FILE)   # never a half-written file
