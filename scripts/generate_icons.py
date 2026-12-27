#!/usr/bin/env python3
"""Generate clean monochrome minimalist PNG icons using pure Python standard library."""

from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def render_icon(size: int) -> bytes:
    """Render a minimal dark charcoal squircle with a crisp off-white ring and dot."""
    rows: list[bytes] = []
    cx = (size - 1) / 2.0
    cy = (size - 1) / 2.0
    radius = size * 0.42
    inner_r = size * 0.14

    for y in range(size):
        row = bytearray([0])
        for x in range(size):
            dx = x - cx
            dy = y - cy
            dist = math.hypot(dx, dy)

            corner = size * 0.26
            bx = max(abs(dx) - (size / 2.0 - corner), 0.0)
            by = max(abs(dy) - (size / 2.0 - corner), 0.0)
            bdist = math.hypot(bx, by)

            if bdist > corner + 0.5:
                row.extend((0, 0, 0, 0))
                continue

            alpha = 255
            if bdist > corner - 0.5:
                alpha = int(max(0.0, min(1.0, corner + 0.5 - bdist)) * 255)

            # Matte neutral charcoal (#18181b)
            r, g, b = 24, 24, 27

            # Crisp hairline outer border
            if bdist > corner - max(1.0, size * 0.04):
                r, g, b = 52, 52, 58

            # Minimalist off-white ring (#f4f4f5)
            ring_dist = abs(dist - radius * 0.72)
            ring_w = max(1.0, size * 0.085)
            if ring_dist < ring_w:
                blend = 1.0 - (ring_dist / ring_w)
                r = int(r * (1 - blend) + 244 * blend)
                g = int(g * (1 - blend) + 244 * blend)
                b = int(b * (1 - blend) + 245 * blend)

            # Minimalist center dot
            if dist < inner_r:
                cblend = max(0.0, min(1.0, (inner_r - dist) / max(0.8, size * 0.05)))
                r = int(r * (1 - cblend) + 244 * cblend)
                g = int(g * (1 - cblend) + 244 * cblend)
                b = int(b * (1 - cblend) + 245 * cblend)

            row.extend((r, g, b, alpha))
        rows.append(bytes(row))

    raw = b"".join(rows)
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", zlib.compress(raw, level=9))
        + _png_chunk(b"IEND", b"")
    )


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    icons_dir = root / "extension" / "icons"
    icons_dir.mkdir(parents=True, exist_ok=True)
    for size in (16, 32, 48, 128):
        out = icons_dir / f"icon{size}.png"
        out.write_bytes(render_icon(size))
        print(f"Wrote {out}")
    logo_path = root / ".agents" / "plugins" / "antigravity-chrome" / "assets" / "logo.png"
    logo_path.parent.mkdir(parents=True, exist_ok=True)
    logo_path.write_bytes((icons_dir / "icon128.png").read_bytes())
    print(f"Updated {logo_path}")


if __name__ == "__main__":
    main()
