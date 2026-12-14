"""The home relay tunnel (WireGuard from this PC to the home relay): what state it is in, and turning it on or off.

The work is done by tools/pc/doxy-wg.ps1, started through the Windows administrator prompt with no window. Reading
needs no rights. "On" is only claimed when the tunnel service runs and the home relay answers through it.
"""
from __future__ import annotations

import ctypes
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from .config import APP_DIR
from .system import CREATE_NO_WINDOW

SERVICE = "WireGuardTunnel$doxy-homerelay"
HOME = "10.10.0.1"
LOG = Path(os.environ.get("USERPROFILE", str(Path.home()))) / "doxy-wg.log"
_NO_SERVICE = 1060
WAIT_S = 150.0          # the script's checks can take over a minute
MEMORY = "homerelay_tunnel.json"


def script_path(app_dir: Path = APP_DIR) -> Path | None:
    # beside Doxy.pyzw, or one level up when running from src/
    if sys.platform != "win32":
        return None
    for base in (app_dir, app_dir.parent):
        path = base / "tools" / "pc" / "doxy-wg.ps1"
        if path.is_file():
            return path
    return None


def read(run=subprocess.run) -> dict:
    """{"state": "on" | "off" | "stopped" | "starting" | "stopping" | "no-homerelay" | "unknown"}. "off" means not installed;
    "stopped" means installed but not running, so nothing is blocked. Slow (up to 2 s)."""
    def ask(args: list[str]):
        return run(args, capture_output=True, text=True, timeout=10, creationflags=CREATE_NO_WINDOW)

    try:
        service = ask(["sc.exe", "query", SERVICE])
        if service.returncode == _NO_SERVICE:
            return {"state": "off"}
        code = next((line.split(":", 1)[1].split()[0] for line in service.stdout.splitlines()
                     if line.strip().startswith("STATE")), "")
        state = {"1": "stopped", "2": "starting", "3": "stopping", "4": "on"}.get(code, "unknown")
        if service.returncode != 0:
            state = "unknown"
        if state == "on" and "TTL=" not in ask(["ping.exe", "-n", "1", "-w", "1500", HOME]).stdout:
            state = "no-homerelay"
    except (OSError, subprocess.SubprocessError, IndexError):
        state = "unknown"
    return {"state": state}


def launch(command: str, script: Path | None, shell=None, hwnd=None) -> tuple[bool, str]:
    """command: "up" or "down". One Windows administrator prompt, no window."""
    if script is None:
        return False, "tools\\pc\\doxy-wg.ps1 is not beside Doxy."
    shell = shell or ctypes.windll.shell32.ShellExecuteW
    params = f'-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{script}" {command} -Elevated'
    if int(shell(hwnd, "runas", "powershell.exe", params, None, 0)) > 32:
        return True, "Answer the Windows prompt. The switch shows the result."
    return False, "Windows did not open the administrator prompt."


def outcome(since: float, log: Path = LOG) -> str:
    """How the script's run that wrote the log after `since` ended: "up", its FAIL line, or "" (not finished)."""
    try:
        if log.stat().st_mtime < since:
            return ""
        lines = log.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    except OSError:
        return ""
    start = max((i for i, line in enumerate(lines) if "start: cmd=" in line), default=0)
    for line in lines[start:]:
        text = line.split(" ", 1)[-1]
        if "FAIL" in text:
            return text
        if text.startswith("UP."):
            return "up"
    return ""


class Tunnel:
    """The switch's memory, owned by the App (screens are thrown away and rebuilt) and saved, so a restart of
    Doxy or Windows still knows what it asked for and what it took down."""

    def __init__(self, data_dir, clock=time.time):
        self.path = Path(data_dir) / MEMORY
        self.clock = clock
        self.state: str | None = None       # not read yet
        self.want: str | None = None        # "on" | "off": asked and not yet seen
        self.since = 0.0
        self.took: set[str] = set()         # "vpn", "proxy": to put back once the tunnel is gone
        self.failed_until = 0.0
        self.failed = ""
        try:
            saved = json.loads(self.path.read_text(encoding="utf-8"))
            self.want = saved["want"] if saved["want"] in ("on", "off") else None
            self.since = float(saved["since"])
            self.took = {x for x in saved["took"] if x in ("vpn", "proxy")}
        except (OSError, ValueError, KeyError, TypeError):
            pass

    def save(self) -> None:
        try:
            self.path.write_text(json.dumps({"want": self.want, "since": self.since, "took": sorted(self.took)}),
                                 encoding="utf-8")
        except OSError:
            pass

    def ask(self, want: str) -> None:
        self.want, self.since, self.failed_until = want, self.clock(), 0.0
        self.save()

    def busy(self) -> bool:
        """The tunnel is up, on its way, or installed: nothing else may take over the PC's traffic."""
        return self.want == "on" or self.state in ("on", "no-homerelay", "stopped", "starting", "stopping")

    def update(self, state: str, log: Path = LOG) -> str:
        """Take in a fresh reading. Returns a failure to show, or ""."""
        self.state, failure = state, ""
        if self.want == "on":
            # ON only once the script finished its own test: until then it may still remove the tunnel
            result = outcome(self.since - 2.0, log)
            if result == "up" and state in ("on", "no-homerelay"):      # the script is done; a silent home relay shows as such
                self.want = None
            elif (result not in ("", "up") and state in ("off", "stopped")) or self.clock() - self.since > WAIT_S:
                failure = result if result not in ("", "up") else "The home relay tunnel did not start."
                self.want, self.failed = None, "DID NOT START"
        elif self.want == "off":
            if state == "off":
                self.want = None
            elif self.clock() - self.since > WAIT_S:
                failure, self.want, self.failed = "The home relay tunnel did not stop.", None, "DID NOT STOP"
        if failure:
            self.failed_until = self.clock() + 15.0
        self.save()
        return failure

    def words(self) -> tuple[str, str]:
        """(switch state, words beside it)."""
        if self.want:
            return ("starting", "STARTING") if self.want == "on" else ("stopping", "STOPPING")
        if self.clock() < self.failed_until:
            return "bad", self.failed
        if self.state is None:
            return "starting", "READING..."
        return {"on": ("on", "ON"), "off": ("off", "OFF"), "starting": ("starting", "STARTING"),
                "stopping": ("stopping", "STOPPING"), "no-homerelay": ("bad", "HOME NOT ANSWERING"),
                "stopped": ("bad", "NOT PROTECTED")}.get(self.state, ("bad", "PROBLEM"))
