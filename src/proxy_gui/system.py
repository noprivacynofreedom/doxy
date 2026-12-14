"""Thin wrappers around facts about this computer, on Windows or Linux. Every command is an argument list (no shell).

Read-only except `set_system_proxy` in actions.py, which is the only write path
and is only reached after an explicit confirmation.
"""
from __future__ import annotations

import csv
import io
import re
import socket
import subprocess
import sys
import time
from typing import Protocol

from . import linux
from .audit import Listener, attach_process_names, parse_netstat

IS_WINDOWS = sys.platform == "win32"
CREATE_NO_WINDOW = 0x08000000 if IS_WINDOWS else 0
OS = "Windows" if IS_WINDOWS else "Linux"      # the name used in what the screen says
SSH = "ssh.exe" if IS_WINDOWS else "ssh"


class SystemFacts(Protocol):
    def tcp_open(self, host: str, port: int) -> bool: ...
    def listeners(self) -> list[Listener]: ...
    def running_images(self) -> set[str]: ...
    def service_state(self, name: str) -> str | None: ...
    def system_proxy(self) -> tuple[bool, str]: ...
    def established(self) -> tuple[list, dict]: ...   # (Conn list, pid -> name)
    def dns_servers(self) -> list[str]: ...
    def mullvad_status_text(self) -> str | None: ...


def _run(args: list[str], timeout: float = 10.0) -> str:
    result = subprocess.run(
        args,
        capture_output=True,
        text=True,
        timeout=timeout,
        shell=False,
        creationflags=CREATE_NO_WINDOW,
    )
    return result.stdout


class WindowsFacts:
    _pid_cache: tuple[float, dict[int, str]] | None = None

    def tcp_open(self, host: str, port: int) -> bool:
        try:
            with socket.create_connection((host, port), timeout=1.0):
                return True
        except OSError:
            return False

    def _pid_names(self) -> dict[int, str]:
        # Process list is cached for 2 seconds: one refresh runs tasklist once, not once per check.
        now = time.monotonic()
        if self._pid_cache and now - self._pid_cache[0] < 2.0:
            return self._pid_cache[1]
        names: dict[int, str] = {}
        for row in csv.reader(io.StringIO(_run(["tasklist", "/FO", "CSV", "/NH"]))):
            if len(row) >= 2 and row[1].isdigit():
                names[int(row[1])] = row[0]
        self._pid_cache = (now, names)
        return names

    def listeners(self) -> list[Listener]:
        text = _run(["netstat", "-ano", "-p", "TCP"]) + "\n" + _run(["netstat", "-ano", "-p", "UDP"])
        return attach_process_names(parse_netstat(text), self._pid_names())

    def running_images(self) -> set[str]:
        return {name.lower() for name in self._pid_names().values()}

    def service_state(self, name: str) -> str | None:
        text = _run(["sc", "query", name])
        if "1060" in text:  # ERROR_SERVICE_DOES_NOT_EXIST
            return None
        match = re.search(r"STATE\s*:\s*\d+\s+(\w+)", text)
        return match.group(1).upper() if match else None

    def system_proxy(self) -> tuple[bool, str]:
        if not IS_WINDOWS:
            return False, ""
        import winreg  # Windows only

        key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
            enabled = bool(winreg.QueryValueEx(key, "ProxyEnable")[0])
            try:
                server = str(winreg.QueryValueEx(key, "ProxyServer")[0])
            except FileNotFoundError:
                server = ""
        return enabled, server

    def established(self) -> tuple[list, dict]:
        from .perapp import parse_established
        text = _run(["netstat", "-ano", "-p", "TCP"])
        return parse_established(text), self._pid_names()

    def dns_servers(self) -> list[str]:
        # Fixed command, no user input. Lists IPv4 DNS servers on all adapters.
        text = _run([
            "powershell", "-NoProfile", "-NonInteractive", "-Command",
            "Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object { $_.ServerAddresses }",
        ], timeout=15.0)
        import ipaddress
        found: list[str] = []
        for line in text.split():
            try:
                ip = str(ipaddress.ip_address(line.strip()))
            except ValueError:
                continue
            if ip not in found:
                found.append(ip)
        return found

    def mullvad_lan_text(self) -> str | None:
        try:
            return _run(["mullvad", "lan", "get"], timeout=10.0)   # read only
        except (OSError, subprocess.SubprocessError):
            return None

    def mullvad_status_text(self) -> str | None:
        try:
            return _run(["mullvad", "status"], timeout=10.0)
        except (OSError, subprocess.SubprocessError):
            return None


class LinuxFacts(WindowsFacts):
    """The same questions, asked the Linux way. Port probes and the VPN tool are shared."""
    _proxy_cache: tuple[float, tuple[bool, str]] | None = None

    def listeners(self) -> list[Listener]:
        return linux.parse_listeners(linux.run(["ss", "-H", "-tulnp"]))

    def running_images(self) -> set[str]:
        return linux.running_images()

    def service_state(self, name: str) -> str | None:
        return linux.service_state(name)

    def system_proxy(self) -> tuple[bool, str]:
        # the screen asks several times a second, and each answer costs three programs
        now = time.monotonic()
        if not self._proxy_cache or now - self._proxy_cache[0] >= 2.0:
            self._proxy_cache = (now, linux.read_proxy())
        return self._proxy_cache[1]

    def established(self) -> tuple[list, dict]:
        return linux.parse_established(linux.run(["ss", "-H", "-tnp", "state", "established"]))

    def dns_servers(self) -> list[str]:
        return linux.dns_servers()


def system_facts() -> SystemFacts:
    return WindowsFacts() if IS_WINDOWS else LinuxFacts()
