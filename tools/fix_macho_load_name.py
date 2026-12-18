#!/usr/bin/env python3
"""Safely rewrite one Mach-O LC_LOAD_DYLIB path without changing load-command sizes."""
from __future__ import annotations

import argparse
import struct
from pathlib import Path

MACHO64_MAGIC_LE = 0xFEEDFACF
LC_LOAD_DYLIB = 0x0000000C
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_LOAD_UPWARD_DYLIB = 0x80000023

OLD = b"/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate"
NEW = b"@rpath/CydiaSubstrate.framework/CydiaSubstrate"
DYLIB_COMMANDS = {LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB}


def rewrite_bytes(data: bytes, old: bytes = OLD, new: bytes = NEW) -> tuple[bytes, int]:
    if len(data) < 32 or struct.unpack_from("<I", data, 0)[0] != MACHO64_MAGIC_LE:
        raise ValueError("Expected a little-endian 64-bit Mach-O binary")

    mutable = bytearray(data)
    ncmds, sizeofcmds = struct.unpack_from("<II", mutable, 16)
    commands_start = 32
    commands_end = commands_start + sizeofcmds
    if commands_end > len(mutable):
        raise ValueError("Mach-O load-command region extends beyond file size")

    cursor = commands_start
    replacements = 0
    for _ in range(ncmds):
        if cursor + 8 > commands_end:
            raise ValueError("Truncated Mach-O load command")
        cmd, cmdsize = struct.unpack_from("<II", mutable, cursor)
        if cmdsize < 8 or cursor + cmdsize > commands_end:
            raise ValueError("Invalid Mach-O load-command size")

        if cmd in DYLIB_COMMANDS:
            if cmdsize < 24:
                raise ValueError("Invalid dylib load-command header")
            name_offset = struct.unpack_from("<I", mutable, cursor + 8)[0]
            if name_offset < 24 or name_offset >= cmdsize:
                raise ValueError("Invalid dylib name offset")
            name_start = cursor + name_offset
            command_end = cursor + cmdsize
            nul = mutable.find(b"\0", name_start, command_end)
            if nul < 0:
                raise ValueError("Unterminated dylib name")
            current = bytes(mutable[name_start:nul])
            if current == old:
                replacement = new + b"\0"
                capacity = command_end - name_start
                if len(replacement) > capacity:
                    raise ValueError("Replacement path does not fit existing load command")
                mutable[name_start:command_end] = replacement + b"\0" * (capacity - len(replacement))
                replacements += 1
        cursor += cmdsize

    if cursor != commands_end:
        raise ValueError("Load-command count and size do not agree")
    if replacements == 0:
        if new in data and old not in data:
            return data, 0
        raise ValueError("Expected CydiaSubstrate load path was not found")
    return bytes(mutable), replacements


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    original = args.binary.read_bytes()
    rewritten, count = rewrite_bytes(original)
    if count:
        args.binary.write_bytes(rewritten)
    print(f"Verified @rpath CydiaSubstrate dependency (replacements: {count})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
