"""Programs allowed to skip the TUN tunnel. The owner's list lives in Doxy's data folder; it only becomes real when
the TUN service's own apply step runs (Windows administrator prompt, a shown difference and a typed confirmation).

Rules, the same ones the service enforces again:
- A full path to a .exe file. No relative paths, no `..`, no characters that could be read as rule syntax.
- A program in a folder that ordinary programs can write to is a bigger risk (whatever replaces it also skips the
  tunnel), so it is flagged. Program Files and Windows are the normal homes.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

FILE = "exceptions.json"
BAD_CHARS = re.compile(r'[,#&"<>|*?\x00-\x1f]')
SAFE_ROOTS = (r"c:\program files", r"c:\program files (x86)", r"c:\windows")
LIMIT = 32


def check(path: str) -> str:
    """"" if the path is acceptable, otherwise the reason in plain words."""
    if not isinstance(path, str) or not path.strip():
        return "Choose a program."
    if BAD_CHARS.search(path):
        return "The path has a character that is not allowed."
    if not re.match(r"^[A-Za-z]:\\", path):
        return "Use the full path, starting with the drive letter."
    if ".." in path.split("\\"):
        return "The path must not contain '..'."
    if not path.lower().endswith(".exe"):
        return "Only .exe programs can be listed."
    return ""


def risky(path: str) -> bool:
    """True when the program sits somewhere ordinary programs can write."""
    low = path.lower()
    return not any(low.startswith(root + "\\") for root in SAFE_ROOTS)


def load(folder: str | Path) -> list[str]:
    try:
        data = json.loads((Path(folder) / FILE).read_text(encoding="utf-8"))
        items = data["programs"]
    except (OSError, ValueError, KeyError, TypeError):
        return []
    return [p for p in items if isinstance(p, str) and not check(p)][:LIMIT]


def save(folder: str | Path, programs: list[str]) -> None:
    Path(folder).mkdir(parents=True, exist_ok=True)
    (Path(folder) / FILE).write_text(json.dumps({"version": 1, "programs": programs[:LIMIT]}, indent=2), encoding="utf-8")


def add(programs: list[str], path: str) -> tuple[list[str], str]:
    """The list with the program added, and "" or the reason it was refused."""
    path = path.strip().replace("/", "\\")
    problem = check(path)
    if problem:
        return programs, problem
    if any(p.lower() == path.lower() for p in programs):
        return programs, "That program is already listed."
    if len(programs) >= LIMIT:
        return programs, f"At most {LIMIT} programs."
    return [*programs, path], ""


def remove(programs: list[str], path: str) -> list[str]:
    return [p for p in programs if p.lower() != path.lower()]


def proposal(base: dict, programs: list[str]) -> dict:
    """The service's settings with only the direct-program list replaced. Everything else is the owner's approved base."""
    return {**base, "direct_programs": [p for p in programs if not check(p)]}


def short(path: str) -> str:
    return path.rsplit("\\", 1)[-1]


def words(programs: list[str]) -> str:
    """One line for the map: how many skip the tunnel, and which."""
    if not programs:
        return ""
    names = short(programs[0]) + (f" +{len(programs) - 1}" if len(programs) > 1 else "")
    return f"{len(programs)} SKIP TUNNEL: {names}"
