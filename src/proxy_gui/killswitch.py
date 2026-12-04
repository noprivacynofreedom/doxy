"""Kill switch state. The app records ON/OFF and shows what would be blocked.

Enforcement needs Windows Firewall rules, which need admin rights. This app
does not elevate, so the switch shows the admin commands instead. The UI must
say this clearly: turning the switch on alone does not block anything.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

STATE_FILE = "killswitch.json"


def _path(data_dir: str | Path) -> Path:
    return Path(data_dir) / STATE_FILE


def get_state(data_dir: str | Path) -> dict:
    path = _path(data_dir)
    if not path.exists():
        return {"enabled": False, "changed_at": None}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return {"enabled": bool(data.get("enabled")), "changed_at": data.get("changed_at")}
    except (json.JSONDecodeError, OSError):
        return {"enabled": False, "changed_at": None}


def set_state(data_dir: str | Path, enabled: bool) -> dict:
    path = _path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    state = {"enabled": bool(enabled), "changed_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state), encoding="utf-8")
    tmp.replace(path)
    return state


KILL_SWITCH_STEPS = (
    "The app only records this switch. It does not block anything by itself.",
    "To block apps that use the proxy when the route drops, an administrator must add firewall rules.",
    "Open PowerShell as Administrator and review the rules before running them.",
    "Then click Re-check in this app. Remove the rules with the same tool when you turn the switch off.",
)
