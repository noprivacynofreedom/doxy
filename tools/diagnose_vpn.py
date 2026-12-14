"""Run this WHILE the internet is broken. It changes nothing and prints no IP addresses.

    python tools\\diagnose_vpn.py

It tests each step of the path and saves the result to data\\vpn-check.txt.
The web tests fetch one tiny public page (gstatic generate_204).
"""
import socket
import subprocess
import sys
import time
import urllib.request
import winreg
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOST, PATH = "www.gstatic.com", "/generate_204"
def _homerelay_host() -> str:
    """The home relay's address from config.json (homerelay_host), so no address is written in this file."""
    try:
        import json
        return json.loads((ROOT / "config.json").read_text(encoding="utf-8")).get("homerelay_host") or "192.168.1.10"
    except (OSError, ValueError):
        return "192.168.1.10"


HOME = (_homerelay_host(), 22)
lines = []


def say(name, ok, detail=""):
    lines.append(f"{'OK  ' if ok else 'FAIL'}  {name:48s} {detail}")
    print(lines[-1], flush=True)
    return ok


def attempt(name, action):
    start = time.perf_counter()
    try:
        action()
    except Exception as exc:  # the kind of failure is the useful part
        reason = getattr(exc, "reason", exc)
        return say(name, False, type(reason).__name__)
    return say(name, True, f"{(time.perf_counter() - start) * 1000:.0f} ms")


def connect(address):
    socket.create_connection(address, timeout=5).close()


def web(proxy=None):
    handler = urllib.request.ProxyHandler({"http": proxy} if proxy else {})
    with urllib.request.build_opener(handler).open(f"http://{HOST}{PATH}", timeout=8) as reply:
        if reply.status != 204:
            raise OSError(f"HTTP {reply.status}")


def through_socks(port):
    sys.path.insert(0, str(ROOT / "src"))
    from proxy_gui.checks import socks5_http_get
    if b" 204 " not in socks5_http_get("127.0.0.1", port, HOST, PATH, timeout=8)[:64]:
        raise OSError("unexpected reply")


def vpn(*args):
    try:
        result = subprocess.run(["mullvad", *args], capture_output=True, text=True, timeout=20)
        return (result.stdout.strip().splitlines() or ["?"])[0]
    except (OSError, subprocess.SubprocessError) as exc:
        return type(exc).__name__


lines.append(time.strftime("%Y-%m-%d %H:%M:%S"))
print(lines[0])
for label, args in (("VPN", ("status",)), ("", ("lan", "get")), ("", ("lockdown-mode", "get"))):
    lines.append(f"      {label or '   '} {vpn(*args)}")
    print(lines[-1])
with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as key:
    enabled = bool(winreg.QueryValueEx(key, "ProxyEnable")[0])
    try:
        server = winreg.QueryValueEx(key, "ProxyServer")[0]
    except FileNotFoundError:
        server = ""
lines.append(f"      Windows proxy: {'ON' if enabled else 'off'}  {server if server.startswith('127.') else ''}")
print(lines[-1])

droxy = attempt("1. Doxy's core is listening (7897)", lambda: connect(("127.0.0.1", 7897)))
attempt("2. SSH tunnel ports are open (1080)", lambda: connect(("127.0.0.1", 1080)))
homerelay = attempt("3. The home relay answers on the home network", lambda: connect(HOME))
names = attempt("4. This PC can look up a website name", lambda: socket.getaddrinfo(HOST, 80))
plain = attempt("5. Internet with no proxy", web)
direct_homerelay = attempt("6. Internet through HOME-DIRECT (tunnel only)", lambda: through_socks(1080))
warp = attempt("7. Internet through HOME-WARP (tunnel only)", lambda: through_socks(1082))
through = attempt("8. Internet through Doxy", lambda: web("http://127.0.0.1:7897"))

if enabled and server.endswith(":7897") and not droxy:
    verdict = "Windows points at Doxy but nothing is listening. Turn the Windows proxy off, or start the core."
elif not homerelay:
    verdict = "The home relay cannot be reached. Check the VPN's local network sharing."
elif not (direct_homerelay or warp):
    verdict = "The home relay is reachable but the tunnel carries nothing. The SSH tunnel or the home relay is the problem."
elif (direct_homerelay or warp) and not through:
    verdict = "The tunnel works but Doxy does not. Send this result and the Logs tab."
elif not plain and through:
    verdict = "Doxy works. Only traffic WITHOUT the proxy fails: the VPN connection itself is the problem."
elif not names:
    verdict = "Name lookups fail. The VPN's DNS is the problem."
elif plain and through:
    verdict = "Every path works right now. If a browser still fails, send this result and say which browser."
else:
    verdict = "Mixed result. Send this whole result."
lines.append("\nVERDICT: " + verdict)
print(lines[-1])
report = ROOT / "data" / "vpn-check.txt"
report.parent.mkdir(exist_ok=True)
report.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"\nSaved to {report}")
