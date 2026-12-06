#!/usr/bin/env python3
"""Generate the local console glyph subset from GNU Unifont 16.0.04 hex data."""

import argparse
import gzip
from pathlib import Path


def stretch_ascii(row):
    return sum(3 << (2 * bit) for bit in range(8) if row & (1 << bit))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unifont", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    paths = ("files/etc/profile.d/99-bios-network.sh", "files/usr/sbin/network-setup")
    characters = set(range(32, 127)) | {0x2019, 0xFFFD}
    for path in paths:
        characters.update(ord(c) for c in (root / path).read_text(encoding="utf-8") if ord(c) >= 128)
    if len(characters) + 32 > 256 or max(characters) > 0xFFFF:
        raise ValueError("The console subset and reserved control slots must fit in 256 BMP glyphs")

    glyphs = {}
    with gzip.open(args.unifont, "rt", encoding="ascii") as stream:
        for line in stream:
            codepoint, pixels = line.strip().split(":")
            codepoint = int(codepoint, 16)
            if codepoint in characters:
                bitmap = bytes.fromhex(pixels)
                if len(bitmap) == 16:
                    rows = [stretch_ascii(row) for row in bitmap]
                elif len(bitmap) == 32:
                    rows = [int.from_bytes(bitmap[i:i + 2], "big") for i in range(0, 32, 2)]
                else:
                    raise ValueError(f"Unexpected bitmap size for U+{codepoint:04X}")
                glyphs[codepoint] = rows
    if missing := characters - glyphs.keys():
        raise ValueError(f"Missing glyphs: {sorted(missing)}")
    with args.output.open("w", encoding="ascii", newline="\n") as stream:
        stream.write("/* Console Setup Subset, derived from GNU Unifont 16.0.04 (OFL-1.1). */\n")
        stream.write("static const struct { unsigned short codepoint, rows[16]; } glyphs[] = {\n")
        for codepoint, rows in sorted(glyphs.items()):
            stream.write(f"    {{0x{codepoint:04x}, {{{', '.join(f'0x{row:04x}' for row in rows)}}}}},\n")
        stream.write("};\n")


if __name__ == "__main__":
    main()
