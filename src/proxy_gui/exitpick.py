"""Change which Mullvad server your relay exits from.

One Mullvad device key works on every Mullvad server, so only the new server's PUBLIC key and
address are sent. The relay's own private key stays where it is. The script runs on the relay over
SSH in its own console window, where you type the password. If the new server does not answer it
puts the old one back.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tkinter as tk
from pathlib import Path

from . import routing
from .ui import ACCENT, BG, BOLD, CARD, FG, HOVER, MUTED, SMALL, WARN, button, label

# Runs on the relay as root: set-exit <public-key> <ip> <port>. DOXY_ROOT is only for tests.
SCRIPT = r'''#!/bin/bash
set -eu
trap '' HUP
KEY=$1 IP=$2 PORT=$3
CONF=${DOXY_ROOT:-}/etc/wireguard/mullvad.conf
[ -f "$CONF" ] || { echo "No Mullvad setup here. Run mullvad-exit.sh first."; exit 1; }
[ "$(cat ${DOXY_ROOT:-}/etc/doxy-chain-mode 2>/dev/null)" = nested ] && { echo "Nested chain mode is on: the exit is the home relay's Mullvad server. Switch Chain mode to separate first."; exit 1; }
# the kill switch file the boot service loads
NFT=${DOXY_ROOT:-}$(sed -n 's/^ExecStart=.*nft -f //p' ${DOXY_ROOT:-}/etc/systemd/system/doxy-mv-fw.service | head -n 1)
[ -f "$NFT" ] || { echo "Could not find the kill switch file. Nothing changed."; exit 1; }
grep -q 'ip daddr [0-9.]* udp dport [0-9]* accept' "$NFT" || { echo "Kill switch file is not as expected. Nothing changed."; exit 1; }
cp -p "$CONF" "$CONF.old"; cp -p "$NFT" "$NFT.old"

apply() {
  nft -f "$NFT" && systemctl restart wg-quick@mullvad && systemctl restart doxy-ss
}
works() {
  SRC=$(sed -n 's/^Address *= *\([0-9.]*\).*/\1/p' "$CONF" | head -n 1)
  for _ in 1 2 3; do curl -4 -s -m 8 --interface "$SRC" https://am.i.mullvad.net/ip && return 0; sleep 3; done
  return 1
}

sed -i "s|^PublicKey *=.*|PublicKey = $KEY|; s|^Endpoint *=.*|Endpoint = $IP:$PORT|" "$CONF"
sed -i "s|ip daddr [0-9.]* udp dport [0-9]* accept|ip daddr $IP udp dport $PORT accept|" "$NFT"
if apply && echo -n "New exit address: " && works; then
  echo; echo "Done."
else
  echo; echo "The new server did not answer. Putting the old one back."
  cp -p "$CONF.old" "$CONF"; cp -p "$NFT.old" "$NFT"
  apply && echo "Old exit restored." || echo "RESTORE FAILED: the kill switch is blocking. Run mullvad-exit.sh again."
  exit 1
fi
'''

_TARGET = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*@[A-Za-z0-9][A-Za-z0-9.-]*")
_KEY = re.compile(r"[A-Za-z0-9+/]{43}=")


def servers(setup: dict) -> list[dict]:
    """The saved Mullvad servers the relay can be pointed at (a numeric address, which the kill switch needs)."""
    found = []
    for s in setup.get("servers", []):
        if s.get("type") != "wireguard" or not _KEY.fullmatch(str(s.get("public-key", ""))):
            continue
        if not re.fullmatch(r"[a-z]{2}-[a-z]{3}-wg-\d{3}", s["name"]):
            continue
        try:
            ipaddress.IPv4Address(s["server"])
        except ValueError:
            continue
        found.append(s)
    return found


def check_target(target: str) -> str:
    target = target.strip()
    if not _TARGET.fullmatch(target) or target.startswith("USER@"):
        raise ValueError("Type your relay login as name@address, for example admin@203.0.113.5")
    return target


def remote_command(server: dict) -> str:
    """What the relay's shell runs. Every value is checked first, so none can carry another command."""
    key, port = server["public-key"], int(server["port"])
    ip = str(ipaddress.IPv4Address(server["server"]))
    if not _KEY.fullmatch(key) or not 1 <= port <= 65535:
        raise ValueError("That server's saved key or port is not usable.")
    packed = base64.b64encode(SCRIPT.encode()).decode()
    return (f'f=$(mktemp) && echo {packed} | base64 -d > "$f" && sudo bash "$f" {key} {ip} {port}; '
            'rm -f "$f"')


def settings_path(cfg) -> Path:
    return Path(cfg.data_dir) / "exit.json"


def load_target(cfg, hop_data: dict | None = None) -> str:
    try:
        return str(json.loads(settings_path(cfg).read_text(encoding="utf-8"))["login"])
    except (OSError, ValueError, KeyError, TypeError):
        relay = next((h["server"] for h in (hop_data or {}).get("hops", []) if h.get("protocol") == "shadowsocks"), "")
        return f"USER@{relay}"


def save_target(cfg, target: str) -> None:
    path = settings_path(cfg)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"login": target}) + "\n", encoding="utf-8")


def run_in_console(target: str, server: dict) -> None:
    """A new terminal window for the password and the result. It stays open until Enter is pressed."""
    ssh = shutil.which("ssh")
    if not ssh:
        raise OSError("ssh was not found. Install the OpenSSH client.")
    wrapper = "import subprocess,sys; subprocess.run(sys.argv[1:]); input('\\nPress Enter to close. ')"
    if sys.platform != "win32":
        run = [sys.executable, "-I", "-c", wrapper, ssh, "-t", check_target(target), remote_command(server)]
        for terminal, flag in (("x-terminal-emulator", "-e"), ("gnome-terminal", "--"), ("konsole", "-e"),
                               ("xfce4-terminal", "-x"), ("lxterminal", "-e"), ("xterm", "-e")):
            found = shutil.which(terminal)
            if found:
                # lxterminal and xfce4 differ in how they take words, so hand them one quoted line where needed
                words = [shlex.join(run)] if terminal == "lxterminal" else run
                subprocess.Popen([found, flag, *words], start_new_session=True)
                return
        raise OSError("No terminal program was found.")
    python = Path(sys.executable).with_name("python.exe")
    subprocess.Popen([str(python if python.exists() else sys.executable), "-I", "-c", wrapper,
                      ssh, "-t", check_target(target), remote_command(server)],
                     creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0), cwd=os.environ.get("USERPROFILE"))


def open_window(app) -> None:
    try:
        found = servers(routing.load(routing.setup_path(app.cfg)))
    except (OSError, ValueError, KeyError, TypeError):
        found = []
    if not found:
        app.footer.configure(text="Import a Mullvad WireGuard server on the Route tab first.")
        return
    try:
        hop_data = json.loads((Path(app.cfg.data_dir) / "profiles.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        hop_data = None

    window = tk.Toplevel(app)
    window.title("Route exit")
    window.configure(bg=BG, padx=16, pady=14)
    window.transient(app)
    label(window, "Pick where your full chain comes out.", FG, BOLD, bg=BG).pack(anchor="w")
    label(window, "This changes the Mullvad server on your relay. The chain drops for a few seconds.\n"
                  "A window opens for your relay password. If the new server fails, the old one is put back.",
          MUTED, SMALL, bg=BG).pack(anchor="w", pady=(4, 8))
    row = tk.Frame(window, bg=BG)
    row.pack(fill="x", pady=(0, 8))
    label(row, "Relay login", FG, SMALL, bg=BG).pack(side="left")
    login = tk.Entry(row, width=34, bg=CARD, fg=FG, insertbackground=FG, relief="flat")
    login.insert(0, load_target(app.cfg, hop_data))
    login.pack(side="left", padx=10, ipady=3)

    label(window, "Sites see this Mullvad server's address, not yours or exit relay's. In separate chain mode exit relay\n"
                  "still sees your sites before they enter Mullvad: use Chain mode > Nested to stop that.",
          WARN, SMALL, bg=BG).pack(anchor="w", pady=(0, 8))
    picked = tk.StringVar(window, value="none")   # "" would draw every dot as half chosen
    for server in found:
        tk.Radiobutton(window, text=server["name"], value=server["name"], variable=picked, bg=BG, fg=FG,
                       selectcolor=HOVER, activebackground=BG, activeforeground=ACCENT, anchor="w").pack(fill="x")
    message = label(window, "", WARN, SMALL, bg=BG)
    message.pack(anchor="w", pady=(8, 0))

    def switch():
        server = next((s for s in found if s["name"] == picked.get()), None)
        if not server:
            message.configure(text="Pick a server first.")
            return
        try:
            target = check_target(login.get())
            save_target(app.cfg, target)
            run_in_console(target, server)
        except (OSError, ValueError) as exc:
            message.configure(text=str(exc))
            return
        window.destroy()
        app.footer.configure(text=f"Switching the exit to {server['name']}: finish in the window that opened.")

    foot = tk.Frame(window, bg=BG)
    foot.pack(fill="x", pady=(8, 0))
    button(foot, "Switch exit", switch, primary=True).pack(side="right")
    button(foot, "Cancel", window.destroy).pack(side="right", padx=8)
