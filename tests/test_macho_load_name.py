import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from fix_macho_load_name import OLD, NEW, rewrite_bytes

MAGIC = 0xFEEDFACF
LC_LOAD_DYLIB = 0x0000000C


def macho_fixture(name: bytes) -> bytes:
    name_offset = 24
    command_size = (name_offset + len(name) + 1 + 7) & ~7
    command = struct.pack("<IIIIII", LC_LOAD_DYLIB, command_size, name_offset, 0, 0, 0)
    command += name + b"\0"
    command += b"\0" * (command_size - len(command))
    header = struct.pack("<IiiIIIII", MAGIC, 0x0100000C, 0, 6, 1, command_size, 0, 0)
    return header + command


class MachOInstallNameTests(unittest.TestCase):
    def test_rewrites_dependency_without_changing_file_size(self):
        source = macho_fixture(OLD)
        rewritten, count = rewrite_bytes(source)
        self.assertEqual(count, 1)
        self.assertEqual(len(rewritten), len(source))
        self.assertIn(NEW + b"\0", rewritten)
        self.assertNotIn(OLD, rewritten)

    def test_parses_a_real_nul_terminated_dylib_name(self):
        source = macho_fixture(OLD)
        name_offset = struct.unpack_from("<I", source, 32 + 8)[0]
        name_start = 32 + name_offset
        self.assertEqual(source[name_start + len(OLD)], 0)

        rewritten, count = rewrite_bytes(source)
        self.assertEqual(count, 1)
        self.assertEqual(rewritten[name_start:name_start + len(NEW)], NEW)
        self.assertEqual(rewritten[name_start + len(NEW)], 0)

    def test_is_idempotent_when_already_patched(self):
        source = macho_fixture(NEW)
        rewritten, count = rewrite_bytes(source)
        self.assertEqual(count, 0)
        self.assertEqual(rewritten, source)

    def test_rejects_non_macho_input(self):
        with self.assertRaisesRegex(ValueError, "Mach-O"):
            rewrite_bytes(b"not a binary")

    def test_rejects_missing_dependency(self):
        with self.assertRaisesRegex(ValueError, "was not found"):
            rewrite_bytes(macho_fixture(b"/usr/lib/libSomething.dylib"))


if __name__ == "__main__":
    unittest.main()
