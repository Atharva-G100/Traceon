#!/usr/bin/env python3
"""Generate small, harmless, deterministic fixtures for steganography triage.

Only the four documented filenames in this project's examples directory are
written. No third-party libraries, external tools, or network access are needed.
"""

from __future__ import annotations

import io
from pathlib import Path
import struct
import zipfile
import zlib


def png_chunk(kind: bytes, payload: bytes) -> bytes:
    """Build a PNG chunk with a valid length and CRC."""
    checksum = zlib.crc32(kind + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", checksum)


def make_png(*, comment: str | None = None) -> bytes:
    """Build an actual 8-by-8 RGB PNG; this fixture uses no LSB encoding."""
    width = height = 8
    rows = bytearray()
    for y in range(height):
        rows.append(0)  # PNG scanline filter: none.
        for x in range(width):
            rows.extend((x * 32, y * 32, 128))

    parts = [
        b"\x89PNG\r\n\x1a\n",
        png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)),
    ]
    if comment is not None:
        parts.append(png_chunk(b"tEXt", b"Comment\0" + comment.encode("latin-1")))
    parts.extend((png_chunk(b"IDAT", zlib.compress(bytes(rows), level=9)), png_chunk(b"IEND", b"")))
    return b"".join(parts)


def make_zip() -> bytes:
    """Create a safe single-file ZIP with fixed metadata for repeatable output."""
    buffer = io.BytesIO()
    entry = zipfile.ZipInfo("flag.txt", date_time=(2026, 1, 1, 0, 0, 0))
    entry.compress_type = zipfile.ZIP_STORED
    entry.create_system = 3
    entry.external_attr = 0o100644 << 16
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(entry, b"flag{check_after_the_image_ends}\n")
    return buffer.getvalue()


def main() -> None:
    project = Path(__file__).resolve().parents[1]
    examples = project / "examples"
    examples.mkdir(parents=True, exist_ok=True)
    clean = make_png()
    demo = make_png(comment="flag{metadata_is_a_good_first_stop}") + make_zip()
    whitespace = (
        "This is an intentionally plain ASCII text sample.\n"
        "Look closely at the ends of the following lines.\n"
        "first clue     \t \t\n"
        "second clue \t    \t\n"
        "third clue   \t \t \n"
        "fourth clue \t\t    \n"
        "These trailing spaces and tabs are a clue, not a stegsnow payload.\n"
    ).encode("ascii")
    fixtures = {
        "clean.png": clean,
        "demo.png": demo,
        "misleading.jpg": demo,
        "trailing-whitespace.txt": whitespace,
    }
    for name, content in fixtures.items():
        target = examples / name
        target.write_bytes(content)
        print(f"Wrote examples/{name} ({len(content)} bytes)")


if __name__ == "__main__":
    main()
