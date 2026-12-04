"""The Linux side of what system.py, actions.py, procs.py and install.py do on Windows.

Standard tools only: `ss`, `systemctl`, `resolvectl`, `gsettings`, and /proc. Parsers are pure so they are tested on
any system. The system proxy is set through GNOME's settings (also read by Cinnamon, Budgie, Unity and most apps on
those desktops); other desktops are told to set it by hand.
"""
from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess
from pathlib import Path

from .audit import Listener
from .perapp import Conn

_PROXY = "org.gnome.system.proxy"
_USERS = re.compile(r'\(\("([^"]*)",pid=(\d+)')


def run(args: list[str], timeout: float = 10.0) -> str:
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def _address(text: str) -> tuple[str, int]:
    """"127.0.0.1:7897", "[::]:22" or "127.0.0.53%lo:53" as (address, port)."""
    host, _, port = text.rpartition(":")
    host = host.strip("[]").split("%")[0]
    return "0.0.0.0" if host == "*" else host, int(port)


def parse_listeners(text: str) -> list[Listener]:
    """`ss -H -tulnp`. The program name is only shown for the current user's own programs."""
    found = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 6 or parts[0] not in ("tcp", "udp"):
            continue
        try:
            address, port = _address(parts[4])
        except ValueError:
            continue
        user = _USERS.search(line)
        found.append(Listener(parts[0].upper(), address, port, int(user[2]) if user else 0,
                              user[1] if user else "unknown"))
    return found


def parse_established(text: str) -> tuple[list[Conn], dict[int, str]]:
    """`ss -H -tnp state established` as (connections, pid -> program name)."""
    conns, names = [], {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        try:
            address, port = _address(parts[3])
        except ValueError:
            continue
        user = _USERS.search(line)
        pid = int(user[2]) if user else 0
        if user:
            names[pid] = user[1]
        conns.append(Conn(pid, address, port))
    return conns, names


def parse_dns(text: str) -> list[str]:
    """Every address in `resolvectl dns` output or in /etc/resolv.conf, without repeats."""
    found: list[str] = []
    for line in text.splitlines():
        if line.lstrip().startswith(("#", ";", "search", "options")):
            continue
        for word in line.split():
            try:
                address = str(ipaddress.ip_address(word.split("%")[0].split("#")[0]))
            except ValueError:
                continue
            if address not in found:
                found.append(address)
    return found


def dns_servers() -> list[str]:
    found = parse_dns(run(["resolvectl", "dns"]))
    if found:
        return found
    try:
        return parse_dns(Path("/etc/resolv.conf").read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return []


def command_lines(names: set[str], proc: Path = Path("/proc")) -> list[dict]:
    """[{"pid", "name", "cmd"}] like procs.command_lines. "python3" also matches python3.12 and friends."""
    rows = []
    for entry in proc.iterdir() if proc.is_dir() else []:
        if not entry.name.isdigit():
            continue
        try:
            words = (entry / "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue   # it ended, or belongs to someone else
        args = [w.decode("utf-8", "replace") for w in words if w]
        if not args:
            continue
        name = os.path.basename(args[0]).lower()
        if re.fullmatch(r"python3(\.\d+)?", name):
            name = "python3"
        if name in names:
            rows.append({"pid": int(entry.name), "name": name, "cmd": " ".join(args)})
    return rows


def running_images() -> set[str]:
    names = set()
    for entry in Path("/proc").iterdir() if Path("/proc").is_dir() else []:
        if entry.name.isdigit():
            try:
                first = (entry / "cmdline").read_bytes().split(b"\0")[0]
            except OSError:
                continue
            if first:
                names.add(os.path.basename(first.decode("utf-8", "replace")).lower())
    return names


def service_state(name: str, runner=run) -> str | None:
    if " " in name:
        return None    # a Windows display name: no such systemd unit
    text = runner(["systemctl", "show", name, "-p", "LoadState", "-p", "ActiveState"])
    values = dict(line.partition("=")[::2] for line in text.splitlines())
    if values.get("LoadState") in (None, "not-found"):
        return None
    return "RUNNING" if values.get("ActiveState") == "active" else "STOPPED"


# ----- system proxy -----
def read_proxy(runner=run) -> tuple[bool, str]:
    mode = runner(["gsettings", "get", _PROXY, "mode"]).strip().strip("'")
    if not mode:
        return False, ""
    host = runner(["gsettings", "get", f"{_PROXY}.http", "host"]).strip().strip("'")
    port = runner(["gsettings", "get", f"{_PROXY}.http", "port"]).strip()
    server = f"{host}:{port}" if host else ""
    if mode == "auto":
        return True, "automatic configuration"
    return mode == "manual", server


def _gsettings(*args: str, runner=subprocess.run) -> None:
    done = runner(["gsettings", "set", *args], capture_output=True, text=True, timeout=10)
    if done.returncode != 0:
        raise RuntimeError("this desktop has no GNOME proxy settings: set the proxy by hand in its network settings")


def set_proxy(port: int, runner=subprocess.run) -> None:
    if runner is subprocess.run and not shutil.which("gsettings"):
        raise RuntimeError("gsettings is missing: set the proxy by hand in your desktop's network settings")
    for kind in ("http", "https", "socks"):
        _gsettings(f"{_PROXY}.{kind}", "host", "127.0.0.1", runner=runner)
        _gsettings(f"{_PROXY}.{kind}", "port", str(port), runner=runner)
    _gsettings(_PROXY, "mode", "manual", runner=runner)


def clear_proxy(runner=subprocess.run) -> None:
    _gsettings(_PROXY, "mode", "none", runner=runner)


# ----- menu entry -----
def desktop_entry(python: str, app_file: str, folder: str, icon: str) -> str:
    def quoted(text: str) -> str:
        return '"' + re.sub(r'(["`$\\])', r"\\\1", text).replace("%", "%%") + '"'
    lines = ["[Desktop Entry]", "Type=Application", "Name=Doxy", "Comment=Proxy routes and leak checks",
             f"Exec={quoted(python)} {quoted(app_file)}", f"Path={folder}", "Terminal=false", "Categories=Network;"]
    if icon:
        lines.append(f"Icon={icon}")
    return "\n".join(lines) + "\n"


def install_entry(python: str, app_file: str, folder: str, icon: str, home: Path | None = None) -> Path:
    base = Path(os.environ.get("XDG_DATA_HOME") or (home or Path.home()) / ".local" / "share")
    target = base / "applications" / "doxy.desktop"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(desktop_entry(python, app_file, folder, icon), encoding="utf-8")
    target.chmod(0o755)
    return target
