"""Pack Doxy into one file: python build.py  ->  dist/Doxy.pyzw (needs Python to run)."""
import shutil
import tempfile
import time
import zipapp
from pathlib import Path

HERE = Path(__file__).resolve().parent
# in the project folder the sources live in src/, and the packed app goes to dist/ beside it
OUT = (HERE.parent if HERE.name == "src" else HERE) / "dist" / "Doxy.pyzw"
LAUNCHER = """import sys

if "--install" in sys.argv:
    from proxy_gui.install import install
    print(install()) if sys.stdout else install()
else:
    from proxy_gui.app import main
    sys.exit(main())
"""


def build(out: Path = OUT, icons: Path = HERE / "icons") -> Path:
    with tempfile.TemporaryDirectory() as stage:
        package = Path(stage) / "proxy_gui"
        package.mkdir()
        for source in (HERE / "proxy_gui").glob("*.py"):
            if source.name != "server.py":   # empty leftover from the old web version
                shutil.copy(source, package / source.name)
        for icon in icons.glob("doxy-*.ico"):
            shutil.copy(icon, package / icon.name)
        (Path(stage) / "__main__.py").write_text(LAUNCHER, encoding="utf-8")
        (package / "build_info.py").write_text(f"BUILD = '{time.strftime('%d %b %H:%M')}'\n", encoding="utf-8")
        out.parent.mkdir(parents=True, exist_ok=True)
        zipapp.create_archive(stage, out)
    return out


if __name__ == "__main__":
    print("Built", build())
