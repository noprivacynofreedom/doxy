"""Quit stops everything: TUN, the home relay tunnel, and the SSH tunnel to the home relay with the program that restarts it.

Doxy's own core and the Windows proxy are handled by the window itself. The rest needs administrator rights (the TUN
service and the two Windows tasks only let an administrator stop them), so all of it goes in one hidden command behind
one Windows prompt. Only full paths of Windows' own programs and Doxy's installed files are in that command.
"""
from __future__ import annotations

import ctypes
import os
import subprocess
import time
from pathlib import Path

from . import tunservice, wgpc
from .config import Config
from .system import CREATE_NO_WINDOW, SSH, WindowsFacts

MARKER = "tunnel_stopped"           # in the data folder: Quit stopped the tunnel, so the next start brings it back
SETTLE_S = 7.0                      # the tunnel script reconnects after 5 s: gone must stay gone


def find(cfg: Config, tun_read=None, homerelay_read=None, stopped: bool = False, run=subprocess.run, facts=None,
         switched_off: bool = False) -> dict:
    """What is running that Quit must stop. stopped=True: asked after the stop, when a service that was already dead
    leaves an old status file behind.

    The tunnel's programs run where a normal program may not read their command lines, so they are found by their
    two Windows tasks and by ssh listening on the tunnel's port. switched_off=True: Quit disabled the tasks, so one
    that is merely "Ready" is still there too (Windows would run it again)."""
    tun_state = (tun_read or tunservice.read)()["state"]
    tun = tun_state not in ("off", "not-installed")
    if tun and stopped and tun_state == "unknown" and _service_stopped(run):
        tun = False
    homerelay = (homerelay_read or wgpc.read)()["state"] in ("on", "no-homerelay", "stopped", "starting", "stopping")
    facts = facts or WindowsFacts()
    try:
        listening = any(l.proto == "TCP" and l.port == cfg.socks_port and l.process.lower() == SSH
                        for l in facts.listeners())
        verge = "clash-verge.exe" in facts.running_images()
    except (OSError, subprocess.SubprocessError):
        listening, verge = False, False
    states = ("Running", "Ready") if switched_off else ("Running",)
    tunnel = listening or any(_task_is(task, states, run) for task in (cfg.tunnel_task, cfg.tunnel_watchdog_task))
    return {"tun": tun, "homerelay": homerelay, "tunnel": tunnel, "verge": verge}


def _task_is(task: str, states: tuple, run) -> bool:
    if not task:
        return False
    try:
        done = run(["schtasks.exe", "/Query", "/TN", task, "/FO", "CSV", "/NH"], capture_output=True, text=True,
                   timeout=10, creationflags=CREATE_NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0 and any(f'"{state}"' in done.stdout for state in states)


def _service_stopped(run) -> bool:
    try:
        done = run(["sc.exe", "query", tunservice.SERVICE], capture_output=True, text=True, timeout=10,
                   creationflags=CREATE_NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0 and any(line.split(":", 1)[1].split()[0] == "1" for line in done.stdout.splitlines()
                                        if line.strip().startswith("STATE"))


def needs_admin(found: dict) -> bool:
    return bool(found["tun"] or found["homerelay"] or found["tunnel"])


def words(found: dict) -> list[str]:
    lines = []
    if found["tun"]:
        lines.append("TUN mode (the droxy-tun service)")
    if found["homerelay"]:
        lines.append("The home relay tunnel")
    if found["tunnel"]:
        lines.append("The SSH tunnel to your home relay and its watchdog")
    return lines


def _windows(root: str | None) -> str:
    return (root or os.environ.get("SystemRoot", r"C:\Windows")) + r"\System32"


def _kill_script(socks_port: int, scripts: list[str] = ()) -> str:
    """Ending a task can leave what it started running, so end those too. Runs inside the administrator command, which
    can read their command lines. Fixed text apart from the port number; single quotes only, for cmd."""
    forward = f"-D\\s*127\\.0\\.0\\.1:{int(socks_port)}(\\s|$)"
    matches = [f"($_.Name -eq 'ssh.exe' -and $_.CommandLine -match '{forward}')"]
    if scripts:
        names = "|".join(f"{name}\\.ps1" for name in scripts)
        matches.insert(0, f"($_.Name -match '^(powershell|wscript)\\.exe$' -and $_.CommandLine -match '{names}')")
    return ("Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne $PID -and ("
            + " -or ".join(matches) + ") } | "
            "Sort-Object { $_.Name -eq 'ssh.exe' } | "
            "ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }")


def admin_params(found: dict, cfg: Config, script: Path | None, root: str | None = None) -> str:
    """Parameters for cmd.exe. Order: home relay tunnel, TUN (it runs over the SSH tunnel), then the SSH tunnel."""
    system = _windows(root)
    steps = []
    if found["homerelay"] and script is not None and not set('"%') & set(str(script)):
        steps.append(f'"{system}\\WindowsPowerShell\\v1.0\\powershell.exe" -NoProfile -ExecutionPolicy Bypass '
                     f'-File "{script}" down -Elevated')
    if found["tun"] or (found["homerelay"] and tunservice.installed()):   # the home relay tunnel's "down" can start TUN again
        steps.append(f'"{tunservice.EXE}" stop <nul')     # <nul: it must not wait for a key in a hidden window
    if found["tunnel"]:
        # The watchdog's task repeats every minute, so ending is not enough: both are switched off until the next start.
        for task in filter(None, (cfg.tunnel_watchdog_task, cfg.tunnel_task)):   # watchdog first: it restarts the tunnel
            steps.append(f'{system}\\schtasks.exe /Change /TN "{task}" /DISABLE <nul')
            steps.append(f'{system}\\schtasks.exe /End /TN "{task}"')
        steps.append(f'"{system}\\WindowsPowerShell\\v1.0\\powershell.exe" -NoProfile -NonInteractive '
                     f'-Command "{_kill_script(cfg.socks_port, cfg.tunnel_scripts)}"')
    return '/d /s /c "' + " & ".join(steps) + '"'


def launch(params: str, shell=None, hwnd=None, root: str | None = None) -> bool:
    """One Windows administrator prompt, no window. False if it was refused."""
    shell = shell or ctypes.windll.shell32.ShellExecuteW
    tunservice._foreground(hwnd)
    return int(shell(hwnd, "runas", _windows(root) + r"\cmd.exe", params, None, 0)) > 32


def wait_gone(cfg: Config, finder=find, sleep=time.sleep, clock=time.monotonic, timeout: float = 90.0,
              switched_off: bool = False) -> dict:
    """What is still running once everything stayed stopped, or the time ran out."""
    end = clock() + timeout
    gone_since = None
    while True:
        left = finder(cfg, stopped=True, switched_off=switched_off)
        now = clock()
        if needs_admin(left):
            gone_since = None
        else:
            gone_since = now if gone_since is None else gone_since
            if now - gone_since >= SETTLE_S:
                return left
        if now >= end:
            return left
        sleep(1.0)


def mark_stopped(data_dir: str) -> None:
    try:
        Path(data_dir).mkdir(parents=True, exist_ok=True)
        (Path(data_dir) / MARKER).write_text("1", encoding="utf-8")
    except OSError:
        pass


def must_start_again(cfg: Config, run=subprocess.run) -> bool:
    """At launch: did the last Quit switch the SSH tunnel off, and is it still off?"""
    marker = Path(cfg.data_dir) / MARKER
    if not marker.is_file():
        return False
    if all(_task_is(task, ("Running",), run) for task in (cfg.tunnel_task, cfg.tunnel_watchdog_task) if task):
        marker.unlink(missing_ok=True)
        return False
    return True


def start_params(cfg: Config, root: str | None = None) -> str:
    """Switch the two tasks on again and run them. Only an administrator may do either."""
    system = _windows(root)
    steps = []
    for task in filter(None, (cfg.tunnel_task, cfg.tunnel_watchdog_task)):
        steps.append(f'{system}\\schtasks.exe /Change /TN "{task}" /ENABLE <nul')
        steps.append(f'{system}\\schtasks.exe /Run /TN "{task}"')
    return '/d /s /c "' + " & ".join(steps) + '"'


def started_again(cfg: Config, run=subprocess.run, sleep=time.sleep, clock=time.monotonic,
                  timeout: float = 30.0) -> str:
    """Wait for both tasks to run. The note to start them is kept until they do, so a failure is tried again."""
    end = clock() + timeout
    while must_start_again(cfg, run):
        if clock() >= end:
            return "The SSH tunnel to your home relay did not start. Doxy will offer again next time."
        sleep(1.0)
    return "SSH tunnel to your home relay started again."
