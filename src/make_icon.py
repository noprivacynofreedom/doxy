"""Draw the Doxy icon: one circle at the top with a line down from it, in each of the colour choices.

    python make_icon.py icons        (writes one .ico per colour into that folder)

Standard library only. Edges are smoothed by distance, so no image library is needed.
"""
import math
import struct
import sys
import zlib
from pathlib import Path

SIZES = [16, 20, 24, 32, 40, 48, 64, 256]
COLOURS = {                      # name: (tile, mark)
    "green": ((14, 14, 14), (46, 204, 113)),
    "white": ((14, 14, 14), (245, 245, 245)),
    "light": ((242, 241, 237), (17, 17, 17)),
    "orange": ((14, 14, 14), (255, 106, 19)),
    "lime": ((14, 14, 14), (190, 242, 52)),
}

def segment_distance(px, py, a, b):
    dx, dy = b[0] - a[0], b[1] - a[1]
    t = max(0.0, min(1.0, ((px - a[0]) * dx + (py - a[1]) * dy) / (dx * dx + dy * dy)))
    return math.hypot(px - a[0] - t * dx, py - a[1] - t * dy)


def cover(distance):
    """Share of a pixel that is covered, from its signed distance to an edge (positive inside)."""
    return max(0.0, min(1.0, distance + 0.5))


def render(n, colour_name="white"):
    """Rows of (r, g, b, a), top first."""
    tile, ink = COLOURS[colour_name]
    corner = n * 0.23
    first, second = (n * 0.50, n * 0.30), (n * 0.50, n * 0.76)      # the ball, and the foot of the line
    radius, half_line = n * 0.155, n * 0.052
    rows = []
    for y in range(n):
        row = []
        for x in range(n):
            px, py = x + 0.5, y + 0.5
            qx, qy = abs(px - n / 2) - (n / 2 - corner), abs(py - n / 2) - (n / 2 - corner)
            alpha = cover(corner - (math.hypot(max(qx, 0), max(qy, 0)) + min(max(qx, qy), 0)))
            if alpha <= 0:
                row.append((0, 0, 0, 0))
                continue
            mark = max(cover(radius - math.hypot(px - first[0], py - first[1])),
                       cover(half_line - segment_distance(px, py, first, second)))
            colour = [int(tile[i] + (ink[i] - tile[i]) * mark) for i in range(3)]
            row.append((*colour, int(255 * alpha)))
        rows.append(row)
    return rows


def png(rows):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    raw = b"".join(b"\x00" + bytes(v for pixel in row for v in pixel) for row in rows)
    header = struct.pack(">IIBBBBB", len(rows[0]), len(rows), 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


def dib(rows):
    """Old-style bitmap entry: some Windows parts (and Tk) want this for small sizes."""
    n = len(rows)
    header = struct.pack("<IiiHHIIiiII", 40, n, n * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    body = bytes(v for row in reversed(rows) for r, g, b, a in row for v in (b, g, r, a))
    return header + body + b"\x00" * (((n + 31) // 32) * 4) * n


def ico(colour_name: str) -> bytes:
    images = {n: render(n, colour_name) for n in SIZES}
    blobs = [(n, png(images[n]) if n >= 256 else dib(images[n])) for n in SIZES]
    offset = 6 + 16 * len(blobs)
    entries, data = b"", b""
    for n, blob in blobs:
        side = 0 if n >= 256 else n
        entries += struct.pack("<BBBBHHII", side, side, 0, 0, 1, 32, len(blob), offset)
        offset += len(blob)
        data += blob
    return struct.pack("<HHH", 0, 1, len(blobs)) + entries + data


def main():
    folder = Path(sys.argv[1])
    folder.mkdir(parents=True, exist_ok=True)
    for name in COLOURS:
        (folder / f"doxy-{name}.ico").write_bytes(ico(name))
        print("wrote", name)


if __name__ == "__main__":
    main()
