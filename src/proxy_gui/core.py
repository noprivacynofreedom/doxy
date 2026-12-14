"""Run the mihomo core as a normal user process: no admin, no service, no TUN.

Rules enforced here:
- Refuses to start when Doxy itself runs elevated.
- Copies the profile into Doxy's own folder and rewrites only the local listener
  settings (127.0.0.1:7897, no LAN, no TUN, no external controller). Clash Verge's
  folders are never written.
- The core config must pass the core's own test (`-t`) before every start.
- Port 7897 must be free before start. A conflict is reported, not fought over.
- Stop signals only the process object Doxy created (its PID). Nothing is killed by name.
- Logs are redacted line by line before they are shown or saved.
"""
from __future__ import annotations

import ctypes
import json
import re
import socket
import subprocess
import threading
import time
from collections import deque
from pathlib import Path
from typing import Callable

from . import autoroute, api, hops, routing, winjob
from .config import Config
from .system import CREATE_NO_WINDOW, IS_WINDOWS

# Top-level keys Doxy replaces. Any other settings in the profile are kept.
REPLACED_KEYS = (
    "port", "socks-port", "redir-port", "tproxy-port", "mixed-port", "bind-address",
    "allow-lan", "secret", "tun", "profile",
    "listeners", "tunnels", "ss-config", "vmess-config", "tuic-server",  # other ways to open a listener
)
# Every "external-..." key goes too. The pipe controller takes no password and lets any local user in.
REPLACED_PREFIX = "external-"
_TOP_KEY = re.compile(r"^([A-Za-z0-9_-]+):")
_ANY_TOP_KEY = re.compile(r"""^["']?([A-Za-z0-9_-]+)["']?\s*:""")  # quoted keys must not slip through
OVERRIDES = (
    "# --- Doxy overrides (added by Doxy) ---\n"
    "mixed-port: 7897\n"
    'bind-address: "127.0.0.1"\n'
    "allow-lan: false\n"
    "tun:\n"
    "  enable: false\n"
)
_URL_QUERY = re.compile(r"(https?://[^\s?'\"]+)\?[^\s'\"]*", re.IGNORECASE)
_SECRET_KV = re.compile(
    r"((?:password|passwd|secret|uuid|token|private-key|pre-shared-key|psk|auth-str|obfs-password)\"?\s*[:=]\s*)(\S.*)$",
    re.IGNORECASE,
)


# a bare WireGuard key (32 bytes in base64) is hidden even without a label beside it
_BARE_KEY = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])")
SCRUBBED = "# Removed by Doxy: this file held VPN keys.\n"


def is_admin() -> bool:
    if not IS_WINDOWS:
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


def redact(line: str) -> str:
    """Hide secrets in one log or config line before it is shown or saved."""
    line = _URL_QUERY.sub(r"\1?[redacted]", line)
    line = _SECRET_KV.sub(lambda m: m.group(1) + "[redacted]", line)
    return _BARE_KEY.sub("[redacted]", line)


def extract_prepend_rules(merge_text: str) -> list[str]:
    """Read the `prepend-rules:` list from a Clash Verge merge file."""
    rules: list[str] = []
    inside = False
    for line in merge_text.splitlines():
        if _TOP_KEY.match(line):
            inside = line.startswith("prepend-rules:")
        elif inside and line.strip().startswith("- "):
            rules.append(line.strip()[2:].strip())
    return rules


def prefer_route(text: str, choice: str) -> str:
    """Move `choice` to the top of each group list that offers it.

    A new core has no saved selection and uses the first entry. Without this, a
    list that starts with DIRECT would silently bypass the home relay.
    Raises ValueError if no group offers `choice`.
    """
    lines = text.splitlines()
    in_groups = False
    list_start: int | None = None
    found = False
    for i, line in enumerate(lines):
        if _TOP_KEY.match(line):
            in_groups = line.startswith("proxy-groups:")
            list_start = None
        elif not in_groups:
            continue
        elif line.strip() == "proxies:":
            list_start = i + 1
        elif list_start is not None and line.strip() == f"- {choice}":
            lines.insert(list_start, lines.pop(i))
            found = True
            list_start = None
        elif not line.strip().startswith("- ") or line.strip().startswith("- name:"):
            list_start = None
    if not found:
        raise ValueError(f"No proxy group offers '{choice}'.")
    return "\n".join(lines) + "\n"


def add_rules_first(text: str, rules: list[str]) -> str:
    """Insert rules at the top of the profile's `rules:` list."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.rstrip() == "rules:":
            following = next((l for l in lines[i + 1:] if l.strip().startswith("- ")), "  - ")
            indent = following[: len(following) - len(following.lstrip())]
            lines[i + 1:i + 1] = [f"{indent}- {rule}" for rule in rules]
            return "\n".join(lines) + "\n"
    raise ValueError("The profile has no rules list to add your direct rules to.")


def prepare_config(profile_text: str, route_choice: str = "", prepend_rules: list[str] | None = None) -> str:
    """Return the profile with local-only listener settings. Pure function."""
    if route_choice:
        profile_text = prefer_route(profile_text, route_choice)
    if prepend_rules:
        profile_text = add_rules_first(profile_text, prepend_rules)
    kept: list[str] = []
    skipping = False
    for line in profile_text.splitlines():
        match = _ANY_TOP_KEY.match(line)
        if match:
            key = match.group(1)
            skipping = key in REPLACED_KEYS or key.startswith(REPLACED_PREFIX)
            if skipping:
                continue
        elif skipping and (not line.strip() or line[:1] in (" ", "\t", "-", "#")):
            continue  # "-": a list may start at the left edge
        else:
            skipping = False
        kept.append(line)
    return "\n".join(kept) + "\n" + OVERRIDES


def validate_config(core: Path, work_dir: Path, cfg_file: Path,
                    run: Callable = subprocess.run) -> tuple[bool, str]:
    """Run the core's own config test. Returns (ok, redacted output)."""
    result = run(
        [str(core), "-t", "-d", str(work_dir), "-f", str(cfg_file)],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=60, shell=False, creationflags=CREATE_NO_WINDOW,
    )
    output = (result.stdout or "") + (result.stderr or "")
    lines = [redact(l) for l in output.splitlines() if l.strip()]
    return result.returncode == 0, (lines[-1] if lines else "no output")


def port_free(port: int, host: str = "127.0.0.1") -> bool:
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind((host, port))
        return True
    except OSError:
        return False
    finally:
        probe.close()


class CoreManager:
    MAX_RESTARTS = 5
    HEALTHY_RESET_S = 60.0

    def __init__(self, cfg: Config, facts, popen=subprocess.Popen, run=subprocess.run,
                 admin_check: Callable[[], bool] = is_admin):
        self.cfg = cfg
        self.facts = facts
        self.popen = popen
        self.run = run
        self.admin_check = admin_check
        self.proc: subprocess.Popen | None = None
        self.controller: api.Controller | None = None  # live link to our own core
        self.secret_file: Path | None = None  # a written config that holds VPN keys
        self.work_dir = Path(cfg.data_dir) / "core"
        self.log_file = Path(cfg.data_dir) / "core.log"
        self.lines: deque[str] = deque(maxlen=500)
        self.lock = threading.Lock()
        self.want_running = False
        self.restarts = 0
        self.next_retry: float | None = None
        self.started_at: float | None = None
        self.message = "Core is stopped."
        self.applied: dict | None = None  # the saved setup the running core was built from

    # ----- state -----
    @property
    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    @property
    def pid(self) -> int | None:
        return self.proc.pid if self.running else None

    def health_ok(self) -> bool:
        return self.running and self.facts.tcp_open("127.0.0.1", self.cfg.clash_mixed_port)

    def port_owner(self) -> str:
        for l in self.facts.listeners():
            if l.proto == "TCP" and l.port == self.cfg.clash_mixed_port:
                return l.process
        return "another program"

    # ----- start / stop -----
    def start(self) -> str:
        """Start the core. Every outcome, including a crash, is shown and saved to the log."""
        try:
            message = self._start()
        except Exception as exc:  # without this, pythonw hides the error completely
            message = self.message = redact(f"Core not started. {type(exc).__name__}: {exc}")
        if not self.running:
            self.scrub()
        self._note(message)
        return message

    def scrub(self) -> None:
        """Wipe a written config that holds keys. The core keeps its own copy in memory."""
        if self.secret_file is None:
            return
        try:
            self.secret_file.write_text(SCRUBBED, encoding="utf-8")
            self.secret_file = None
        except OSError:
            pass  # tried again at the next stop or health check

    def _note(self, message: str) -> None:
        line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} Doxy: {redact(message)}"
        with self.lock:
            self.lines.append(line)
            try:
                self.log_file.parent.mkdir(parents=True, exist_ok=True)
                with self.log_file.open("a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except OSError:
                pass  # the message is still shown in the window

    def _start(self) -> str:
        if self.admin_check():
            self.message = "Doxy will not start the core while Doxy runs as administrator. Start Doxy normally."
            return self.message
        if self.running:
            self.message = f"Core is already running (process id {self.pid})."
            return self.message
        core = Path(self.cfg.core_path)
        if not core.is_file():
            self.message = "Core not found. Install mihomo (or Clash Verge), or set core_path in config.json."
            return self.message
        setup = routing.setup_path(self.cfg)
        profile = Path(self.cfg.profile_path) if self.cfg.profile_path else None
        if not setup.is_file() and (profile is None or not profile.is_file()):
            self.message = ("No routes yet. Open the Route tab and press Create my setup"
                            "(or set profile_path in config.json).")
            return self.message
        if not port_free(self.cfg.clash_mixed_port):
            owner = self.port_owner()
            self.message = (f"Port {self.cfg.clash_mixed_port} is already in use by {owner}. "
                            "If that is Clash Verge's core, you can keep using it. Doxy did not start a second core.")
            return self.message

        self.work_dir.mkdir(parents=True, exist_ok=True)
        cfg_file = self.work_dir / "config.yaml"
        try:
            link = api.new_controller_credentials()  # new password on every start
            prepared = self._build_config(setup, profile, link)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            self.message = f"Core not started. {exc}"
            return self.message
        if any(f'"{key}"' in prepared for key in ("private-key", "password", "uuid")):
            self.secret_file = cfg_file
        cfg_file.write_text(prepared, encoding="utf-8")
        ok, detail = validate_config(core, self.work_dir, cfg_file, run=self.run)
        if not ok:
            self.message = f"Config test failed: {detail}"
            return self.message

        self.proc = self.popen(
            [str(core), "-d", str(self.work_dir), "-f", str(cfg_file)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            shell=False, creationflags=CREATE_NO_WINDOW,
            text=True, encoding="utf-8", errors="replace",
        )
        winjob.end_with_this_process(self.proc)  # if Doxy dies, Windows ends the core too
        self.controller = api.Controller(*link)
        self.want_running = True
        self.started_at = time.monotonic()
        threading.Thread(target=self._reader, args=(self.proc,), daemon=True).start()
        self.message = f"Core started (process id {self.proc.pid}). Checking port {self.cfg.clash_mixed_port}..."
        if self.blocked:
            self.message = self.blocked
        return self.message

    blocked = ""

    def _build_config(self, setup: Path, profile: Path | None, link: tuple[int, str]) -> str:
        """The setup made in the window wins. A Clash profile is used only without one."""
        self.blocked = ""       # set when the chosen route is missing, so the message can say traffic is blocked
        if setup.is_file():
            self.applied = routing.load(setup)
            saved = hops.load(hops.path_of(self.cfg))   # the hop manager's nodes join the setup (profiles.json)
            out = routing.build_core_config(self.applied, self.cfg.clash_mixed_port, link,
                                            extra=hops.compile_proxies(saved), active=saved["active"],
                                            auto=autoroute.load(self.cfg))
            if json.loads(out)["proxy-groups"][0]["proxies"][0] == "REJECT":
                self.blocked = "The route you chose is switched off or gone, so traffic is blocked. Pick a route."
            return out
        rules: list[str] = []
        if self.cfg.rules_path:
            rules = extract_prepend_rules(Path(self.cfg.rules_path).read_text(encoding="utf-8", errors="replace"))
            if not rules:
                raise ValueError("No prepend-rules found in rules_path.")
        prepared = prepare_config(profile.read_text(encoding="utf-8", errors="replace"),
                                  self.cfg.route_choice, rules)
        # store-selected off: every start begins on the route set above, not a remembered one.
        return (prepared + f'external-controller: "127.0.0.1:{link[0]}"\n'
                f'secret: "{link[1]}"\nprofile:\n  store-selected: false\n')

    def stop(self) -> str:
        """Stops only the process Doxy created. Never searches by name."""
        self.controller = None
        self.want_running = False
        self.next_retry = None
        proc = self.proc
        if proc is None or proc.poll() is not None:
            self.proc = None
            self.message = "Core is not running."
            return self.message
        pid = proc.pid
        self.scrub()
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        self.proc = None
        self.message = f"Stopped core (process id {pid})."
        return self.message

    def force_stop(self) -> None:
        """Last resort when stop() failed: kill the process Doxy started, and its children, with no waiting."""
        proc, self.proc = self.proc, None
        self.controller, self.want_running = None, False
        if proc is None or proc.poll() is not None:
            return
        try:
            proc.kill()
        except OSError:
            self.run(["taskkill.exe", "/PID", str(proc.pid), "/T", "/F"], capture_output=True, timeout=10,
                     creationflags=CREATE_NO_WINDOW)

    # ----- logs -----
    def _reader(self, proc: subprocess.Popen) -> None:
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        # one open file for the whole run: opening it again for every line costs time in busy traffic
        with self.log_file.open("a", encoding="utf-8", buffering=1) as log:
            for raw in proc.stdout:
                clean = redact(raw.rstrip("\r\n"))
                with self.lock:
                    self.lines.append(clean)
                    log.write(clean + "\n")

    def log_lines(self, limit: int = 200) -> list[str]:
        with self.lock:
            return list(self.lines)[-limit:]

    # ----- supervision (call every few seconds) -----
    def supervise(self, now: float | None = None) -> str | None:
        if not self.want_running or self.proc is None:
            return None
        now = time.monotonic() if now is None else now
        if self.running:
            if self.started_at and now - self.started_at > self.HEALTHY_RESET_S:
                self.restarts = 0
            if self.secret_file is not None and self.health_ok():
                self.scrub()  # it is listening, so it has finished reading the file
            if self.message.startswith("Core started") and self.health_ok():
                self.message = f"Core is running (process id {self.pid}) on port {self.cfg.clash_mixed_port}."
                return self.message
            return None
        # Exited on its own.
        if self.next_retry is None:
            if self.restarts >= self.MAX_RESTARTS:
                self.want_running = False
                self.proc = None
                self.message = "Core keeps stopping. Not restarting. Check the log."
                return self.message
            delay = min(60, 2 ** self.restarts)
            self.restarts += 1
            self.next_retry = now + delay
            self.message = f"Core exited. Restarting in {delay} seconds."
            return self.message
        if now >= self.next_retry:
            self.next_retry = None
            self.proc = None
            msg = self.start()
            if not self.running:
                self.want_running = False
            return msg
        return None
