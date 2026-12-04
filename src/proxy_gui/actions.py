"""Recovery actions. Only the actions listed here can ever run.

Kinds:
- "run"   : changes something on this PC. Needs confirm_text == action id.
- "guide" : shows steps for the user to do by hand (admin rights or Pi changes).
            The app never runs commands on the Pi and never elevates.
"""
from __future__ import annotations

import ctypes
import subprocess
import webbrowser
from dataclasses import dataclass, field
from pathlib import Path

from . import history, killswitch, linux
from .config import Config
from .system import CREATE_NO_WINDOW, IS_WINDOWS, OS

DETACHED_PROCESS = 0x00000008


@dataclass(frozen=True)
class Action:
    id: str
    title: str
    kind: str                 # "run" or "guide"
    tooltip: str              # what it does, shown on hover
    confirm_text: str         # shown in the confirmation prompt
    steps: tuple[str, ...] = field(default_factory=tuple)

    def public(self) -> dict:
        return {
            "id": self.id, "title": self.title, "kind": self.kind,
            "tooltip": self.tooltip, "confirm_text": self.confirm_text,
            "steps": list(self.steps),
        }


ACTIONS: dict[str, Action] = {a.id: a for a in [
    Action(
        id="start_ssh_tunnel",
        title="Start SSH tunnel",
        kind="run",
        tooltip="Asks Windows to run your tunnel task (tunnel_task in config.json), which opens the SSH tunnel.",
        confirm_text="Start the SSH tunnel to your Pi by running your Windows tunnel task. It runs in the background and keeps running after you exit Doxy.",
    ),
    Action(
        id="launch_clash_gui",
        title="Open Clash Verge",
        kind="run",
        tooltip="Opens the Clash Verge app from the path in config.json. The app then starts its core.",
        confirm_text="Open the Clash Verge app. It will try to start its proxy core.",
    ),
    Action(
        id="set_system_proxy_clash",
        title=f"Point {OS} proxy at Clash",
        kind="run",
        tooltip=f"Sets the {OS} system proxy to 127.0.0.1:<Clash mixed port> for the current user.",
        confirm_text=f"Set the {OS} system proxy to 127.0.0.1 on the Clash port. Apps that use the system proxy will send traffic to Clash. Only do this if Clash is running.",
    ),
    Action(
        id="clear_system_proxy",
        title=f"Turn {OS} proxy off",
        kind="run",
        tooltip=f"Turns the {OS} system proxy off for the current user.",
        confirm_text=f"Turn the {OS} system proxy off. Apps that use it will connect directly, without the proxy.",
    ),
    Action(
        id="guide_pi_warp",
        title="How to check WARP on the Pi",
        kind="guide",
        tooltip="Shows steps to check WARP on the Pi by hand. The app does not change the Pi.",
        confirm_text="",
        steps=(
            "On the Pi (via SSH), run: warp-cli status",
            "If it says Disconnected, run: warp-cli connect",
            "Then click Re-check in this app.",
        ),
    ),
    Action(
        id="guide_clash_service",
        title="How to start the Clash service",
        kind="guide",
        tooltip="Shows admin steps to start the Clash Verge service. The app does not elevate.",
        confirm_text="",
        steps=(
            *(("Open a terminal as Administrator.", "Run: sc start clash_verge_service",
               "If the service name is different, run: sc query state= all  and look for Clash.") if IS_WINDOWS else
              ("Open a terminal.", "Run: sudo systemctl start clash-verge-service",
               "If the service name is different, run: systemctl list-units | grep -i clash")),
            "Then click Re-check in this app.",
        ),
    ),
    Action(
        id="mullvad_connect",
        title="Connect VPN",
        kind="run",
        tooltip="Connects the VPN, which then carries this PC's own traffic.",
        confirm_text="Connect the VPN now. This PC's own internet traffic will go through it until you disconnect (programs set to skip it still skip it).",
    ),
    Action(
        id="mullvad_disconnect",
        title="Disconnect VPN",
        kind="run",
        tooltip="Disconnects the VPN. Traffic returns to the normal route.",
        confirm_text="Disconnect the VPN now. Traffic will return to your normal route.",
    ),
    Action(
        id="kill_switch_on",
        title="Turn kill switch on",
        kind="run",
        tooltip="Records that the kill switch is ON. It does not block anything by itself; see the steps.",
        confirm_text="Turn the kill switch ON. This only records the setting. Blocking needs admin firewall rules that you add yourself (see the steps).",
    ),
    Action(
        id="kill_switch_off",
        title="Turn kill switch off",
        kind="run",
        tooltip="Records that the kill switch is OFF. Remove any firewall rules you added yourself.",
        confirm_text="Turn the kill switch OFF. This only records the setting. Remove any firewall rules you added yourself.",
    ),
    Action(
        id="open_router_admin",
        title="Open router admin page",
        kind="run",
        tooltip="Opens the router's admin page in your browser. You sign in there yourself; the app stores no password.",
        confirm_text="Open the router admin page in your browser. You will sign in there yourself. The app does not store your router password.",
    ),
    Action(
        id="guide_kill_switch_firewall",
        title="Kill switch steps",
        kind="guide",
        tooltip="Explains what the kill switch does and does not do, and how an admin adds firewall rules.",
        confirm_text="",
        steps=(
            "The app only records this switch. It does not block anything by itself.",
            "To block apps that use the proxy when the route drops, an administrator must add firewall rules.",
            "Open PowerShell as Administrator and review the rules before running them.",
            "Then click Re-check in this app. Remove the rules with the same tool when you turn the switch off.",
        ),
    ),
    Action(
        id="guide_router_dns",
        title="How to change router or DNS",
        kind="guide",
        tooltip="Shows the steps to change DNS in your router's own admin page. The app does not change the router.",
        confirm_text="",
        steps=(
            "Open the router admin page (use the button) and sign in yourself. The app does not store your password.",
            "Find the DHCP or DNS setting. Set the primary DNS to your Pi.",
            "Save, then reconnect this computer.",
            "Click Re-check in this app. The DNS leak test should now pass.",
        ),
    ),
]}


def get_action(action_id: str) -> Action:
    if action_id not in ACTIONS:
        raise KeyError(action_id)
    return ACTIONS[action_id]


def _start_tunnel(cfg: Config) -> dict:
    # Fixed argument list. Windows owns the task; Quit (shutdown.py) is the only thing that ends it.
    result = subprocess.run(["schtasks.exe", "/Run", "/TN", cfg.tunnel_task], capture_output=True,
                            text=True, timeout=30, shell=False, creationflags=CREATE_NO_WINDOW)
    if result.returncode != 0:
        return {"ok": False, "message": f"Windows would not run the task '{cfg.tunnel_task}' "
                                        f"(exit code {result.returncode}). Start your tunnel script instead."}
    return {"ok": True, "message": "Windows accepted the request. The header shows 'Tunnel: on' once it connects."}


def _launch_gui(cfg: Config):
    path = Path(cfg.clash_gui_path)
    if not path.is_file():
        raise FileNotFoundError("Clash Verge path in config.json does not exist")
    if IS_WINDOWS:
        return subprocess.Popen([str(path)], shell=False, creationflags=DETACHED_PROCESS)
    return subprocess.Popen([str(path)], shell=False, start_new_session=True)


def _set_system_proxy(cfg: Config) -> str:
    if not IS_WINDOWS:
        linux.set_proxy(cfg.clash_mixed_port)
        return f"System proxy set to 127.0.0.1:{cfg.clash_mixed_port}"
    import winreg  # Windows only

    key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, f"127.0.0.1:{cfg.clash_mixed_port}")
        winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
    # Tell WinINet the settings changed (INTERNET_OPTION_SETTINGS_CHANGED, REFRESH).
    ctypes.windll.wininet.InternetSetOptionW(0, 39, 0, 0)
    ctypes.windll.wininet.InternetSetOptionW(0, 37, 0, 0)
    return f"{OS} proxy set to 127.0.0.1:{cfg.clash_mixed_port}"


def _clear_system_proxy() -> str:
    if not IS_WINDOWS:
        linux.clear_proxy()
        return "System proxy turned off."
    import winreg  # Windows only

    key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
    ctypes.windll.wininet.InternetSetOptionW(0, 39, 0, 0)
    ctypes.windll.wininet.InternetSetOptionW(0, 37, 0, 0)
    return f"{OS} proxy turned off."


def _mullvad(verb: str) -> dict:
    # Fixed argument list; the verb comes only from the ACTIONS table.
    result = subprocess.run(["mullvad", verb], capture_output=True, text=True, timeout=60,
                            shell=False, creationflags=CREATE_NO_WINDOW)
    if result.returncode != 0:
        return {"ok": False, "message": f"VPN {verb} failed (exit code {result.returncode})."}
    return {"ok": True, "message": f"VPN {verb} sent."}


def run_action(action_id: str, confirm_text: str, cfg: Config) -> dict:
    """Run one action and record the outcome in history (no secrets)."""
    result = _execute(action_id, confirm_text, cfg)
    if get_action(action_id).kind == "run":
        history.record(cfg.data_dir, "action", f"{action_id}: {'ok' if result.get('ok') else 'refused or failed'}")
    return result


def _execute(action_id: str, confirm_text: str, cfg: Config) -> dict:
    """Run one action. Refuses unless confirm_text exactly equals the action id."""
    action = get_action(action_id)
    if action.kind != "run":
        return {"ok": True, "message": "This is a guide. Follow the steps shown.", "steps": list(action.steps)}
    if confirm_text != action.id:
        return {"ok": False, "message": "Confirmation did not match. Nothing was changed."}
    try:
        if action.id == "start_ssh_tunnel":
            return _start_tunnel(cfg)
        if action.id == "launch_clash_gui":
            _launch_gui(cfg)
            return {"ok": True, "message": "Clash Verge opened. Re-check in a few seconds."}
        if action.id == "set_system_proxy_clash":
            return {"ok": True, "message": _set_system_proxy(cfg)}
        if action.id == "clear_system_proxy":
            return {"ok": True, "message": _clear_system_proxy()}
        if action.id == "mullvad_connect":
            return _mullvad("connect")
        if action.id == "mullvad_disconnect":
            return _mullvad("disconnect")
        if action.id == "kill_switch_on":
            killswitch.set_state(cfg.data_dir, True)
            return {"ok": True, "message": "Kill switch recorded as ON. It is not enforced until the firewall steps are done."}
        if action.id == "kill_switch_off":
            killswitch.set_state(cfg.data_dir, False)
            return {"ok": True, "message": "Kill switch recorded as OFF. Remove any firewall rules you added."}
        if action.id == "open_router_admin":
            webbrowser.open(f"http://{cfg.router_ip}/")
            return {"ok": True, "message": "Router admin page opened in your browser."}
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        said = f" ({exc})" if isinstance(exc, RuntimeError) else ""   # our own words: no secrets in them
        return {"ok": False, "message": f"Action failed: {type(exc).__name__}{said}"}
    return {"ok": False, "message": "Unknown action."}
