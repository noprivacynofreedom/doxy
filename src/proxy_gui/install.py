"""`Doxy.pyzw --install`: put the icon next to the app and make the shortcut (Windows) or menu entry (Linux)."""
from __future__ import annotations

import hashlib
import os
import pkgutil
import subprocess
import sys
from pathlib import Path

from . import linux
from .config import APP_DIR
from .system import CREATE_NO_WINDOW

# Fixed script. Paths arrive as environment variables, never as part of the command text.
_SCRIPT = (
    "$d = [Environment]::GetFolderPath('Desktop');"
    "$s = (New-Object -ComObject WScript.Shell).CreateShortcut((Join-Path $d 'Doxy.lnk'));"
    "$s.TargetPath = $env:DOXY_PYTHON;"
    "$s.Arguments = '\"' + $env:DOXY_APP + '\"';"
    "$s.WorkingDirectory = $env:DOXY_DIR;"
    "$s.Description = 'Doxy';"
    "if ($env:DOXY_ICON) { $s.IconLocation = $env:DOXY_ICON + ',0' };"
    "$s.Save()"
)


ICON_CHOICES = {"green": "Green on black", "white": "White on black", "light": "Black on white",
                "orange": "Orange on black", "lime": "Lime on black"}


def chosen_icon(data_dir: str) -> str:
    try:
        name = (Path(data_dir) / "icon.txt").read_text(encoding="utf-8").strip()
    except OSError:
        return "green"
    return name if name in ICON_CHOICES else "green"


def choose_icon(data_dir: str, name: str) -> None:
    if name not in ICON_CHOICES:
        raise ValueError("unknown icon colour")
    Path(data_dir).mkdir(parents=True, exist_ok=True)
    (Path(data_dir) / "icon.txt").write_text(name, encoding="utf-8")


ICON_DIR = APP_DIR / "data" / "icons"   # generated files stay out of the app folder's top level


def icon_file(folder: Path = ICON_DIR, data: bytes | None = None, choice: str = "white") -> Path | None:
    """Write the packaged icon next to the app and return its path.

    The name includes a fingerprint of the picture, because Windows keeps showing
    an old cached icon when a changed one has the same name.
    """
    if data is None:
        try:
            data = pkgutil.get_data("proxy_gui", f"doxy-{choice}.ico")
        except OSError:
            return None
    if not data:
        return None
    target = folder / f"doxy-{hashlib.sha256(data).hexdigest()[:8]}.ico"
    try:
        if not target.is_file():
            folder.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
    except OSError:
        return None
    return target


def install(choice: str | None = None) -> str:
    app_file = Path(__file__).resolve().parent.parent
    if not app_file.is_file():
        return "Run this from Doxy.pyzw."
    if sys.platform != "win32":
        icon = icon_file(choice=choice or chosen_icon(str(APP_DIR / "data")))
        try:
            linux.install_entry(sys.executable, str(app_file), str(APP_DIR), str(icon or ""))
        except OSError:
            return "Could not create the shortcut."
        return "Added to your applications menu."
    env = dict(os.environ, DOXY_APP=str(app_file), DOXY_DIR=str(APP_DIR), DOXY_ICON="")
    windowless = Path(sys.executable).with_name("pythonw.exe")
    env["DOXY_PYTHON"] = str(windowless if windowless.is_file() else sys.executable)
    icon = icon_file(choice=choice or chosen_icon(str(APP_DIR / "data")))
    if icon:
        env["DOXY_ICON"] = str(icon)
    result = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", _SCRIPT], env=env,
                            capture_output=True, text=True, timeout=60, shell=False,
                            creationflags=CREATE_NO_WINDOW)
    return "Desktop shortcut created." if result.returncode == 0 else "Could not create the shortcut."
