"""Make the two downloads to share:  python tools/make_release.py

    dist/release/Doxy-<date>-windows.zip   and   Doxy-<date>-linux.tar.gz

Each holds the app, an installer and README.txt. Nothing from config.json or data/ goes in, and the result is
scanned for this PC's own addresses and names: a hit stops the release. Run the tests first.
"""
from __future__ import annotations

import hashlib
import io
import json
import sys
import tarfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from build import build  # noqa: E402

PACKAGING = ROOT / "packaging"
OUT = ROOT / "dist" / "release"
GENERIC = {"192.168.1.1", "127.0.0.1", "", "DIRECT", "HOME-WARP", "HOME-DIRECT"}   # app-wide words, not personal


def private_words(root: Path = ROOT) -> set[str]:
    """What must not appear in a download: values from this PC's own settings, plus names in private/words.txt."""
    words: set[str] = {str(root), str(root).replace("\\", "/"), Path.home().name}

    def collect(value):
        if isinstance(value, str):
            words.add(value)
        elif isinstance(value, dict):
            for item in value.values():
                collect(item)
        elif isinstance(value, list):
            for item in value:
                collect(item)

    config = root / "config.json"
    if config.is_file():
        collect(json.loads(config.read_text(encoding="utf-8")))
    for hop_file, key in ((root / "data" / "profiles.json", "hops"), (root / "data" / "routing.json", "servers")):
        if hop_file.is_file():
            for entry in json.loads(hop_file.read_text(encoding="utf-8")).get(key, []):
                words.add(str(entry.get("server", "")))
    extra = root / "data" / "release-private-words.txt"   # git-ignored
    if extra.is_file():
        words.update(line.strip() for line in extra.read_text(encoding="utf-8").splitlines())
    shared = ("c:" + chr(92) + "program files", "/usr/")   # standard install places are the same on every PC
    return {w for w in words if len(w) >= 3 and w not in GENERIC and not w.lower().startswith(shared)}


def leaks(name: str, data: bytes, words: set[str]) -> list[str]:
    """Looks inside zip files too (the app is one)."""
    if data[:2] == b"PK" or data[:2] == b"#!" and b"PK\x03\x04" in data[:200]:
        with zipfile.ZipFile(io.BytesIO(data)) as inner:
            return [hit for n in inner.namelist() for hit in leaks(f"{name}/{n}", inner.read(n), words)]
    low = data.lower()
    return [f"{name}: {w}" for w in sorted(words) if w.lower().encode() in low]


def files(app: bytes) -> dict[str, dict[str, bytes]]:
    def text(name: str, newline: str) -> bytes:
        body = (PACKAGING / name).read_text(encoding="utf-8")
        return body.replace("\n", newline).encode("utf-8")
    return {
        "windows": {"Doxy.pyzw": app, "Install.cmd": text("Install.cmd", "\r\n"),
                    "README.txt": text("README.txt", "\r\n")},
        "linux": {"Doxy.pyzw": app, "install.sh": text("install.sh", "\n"), "README.txt": text("README.txt", "\n")},
    }


def main() -> int:
    stamp = time.strftime("%Y.%m.%d")
    app = build().read_bytes()
    contents = files(app)
    words = private_words()
    found = sorted({hit for group in contents.values() for n, d in group.items() for hit in leaks(n, d, words)})
    if found:
        print("NOT released. Private details found:\n  " + "\n  ".join(found))
        return 1
    OUT.mkdir(parents=True, exist_ok=True)
    made = []
    for system, group in contents.items():
        group["SHA256SUMS.txt"] = "".join(f"{hashlib.sha256(d).hexdigest()}  {n}\n" for n, d in group.items()).encode()
        folder = f"Doxy-{stamp}-{system}"
        if system == "windows":
            path = OUT / f"{folder}.zip"
            with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
                for name, data in group.items():
                    archive.writestr(f"{folder}/{name}", data)
        else:
            path = OUT / f"{folder}.tar.gz"
            with tarfile.open(path, "w:gz") as archive:
                for name, data in group.items():
                    info = tarfile.TarInfo(f"{folder}/{name}")   # owner stays empty: no user name in the file
                    info.size, info.mtime = len(data), int(time.time())
                    info.mode = 0o755 if name.endswith(".sh") else 0o644
                    archive.addfile(info, io.BytesIO(data))
        made.append(path)
    for path in made:
        print(f"{path}\n  SHA-256 {hashlib.sha256(path.read_bytes()).hexdigest()}")
    print(f"Scanned for {len(words)} private words: none found.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
