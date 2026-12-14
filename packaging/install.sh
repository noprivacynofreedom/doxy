#!/bin/sh
# Installs Doxy for the current user. No root needed.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
dest="${XDG_DATA_HOME:-$HOME/.local/share}/doxy"

if ! python3 -c 'import sys, tkinter; sys.exit(sys.version_info < (3, 12))' 2>/dev/null; then
    echo "Python 3.12 or newer with tkinter was not found. See README.txt." >&2
    exit 1
fi
mkdir -p "$dest"
chmod 700 "$dest"
cp "$here/Doxy.pyzw" "$dest/"
python3 "$dest/Doxy.pyzw" --install
echo "Doxy is in $dest"
echo "It also needs the mihomo core: see README.txt."
