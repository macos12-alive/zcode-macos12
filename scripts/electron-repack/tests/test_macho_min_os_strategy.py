#!/usr/bin/env python3
"""Mach-O minOS parser and deterministic compatibility matrix tests."""

import importlib.util
import struct
import tempfile
import unittest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("electron_repack", SCRIPT_DIR / "electron_repack.py")
er = importlib.util.module_from_spec(spec)
spec.loader.exec_module(er)


def thin_macho_with_build_version(minos=(12, 3)):
    value = (minos[0] << 16) | (minos[1] << 8) | (minos[2] if len(minos) > 2 else 0)
    header = b"\xcf\xfa\xed\xfe" + struct.pack("<I", 0x01000007) + struct.pack("<I", 3)
    header += struct.pack("<I", 2) + struct.pack("<I", 6) + struct.pack("<I", 24) + struct.pack("<I", 0) + struct.pack("<I", 0)
    load = struct.pack("<II", 0x32, 24) + struct.pack("<I", 1) + struct.pack("<I", value) + struct.pack("<I", value) + struct.pack("<I", 0)
    return header + load


class MachoMinOsTests(unittest.TestCase):
    def test_parses_lc_build_version(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "bin"
            path.write_bytes(thin_macho_with_build_version((12, 3, 1)))
            self.assertEqual(er.macho_min_os(path), (12, 3, 1))


class CompatibilityMatrixTests(unittest.TestCase):
    def strategy(self, **kwargs):
        defaults = dict(arch="x86_64-only", electron_version="44.7.0", minimum_macos="13.0",
                        host_macos="12.7", runtime_available=True)
        defaults.update(kwargs)
        return er.compatibility_strategy(**defaults)["strategy"]

    def test_arm64_only_uses_maclator_when_supported(self):
        self.assertEqual(self.strategy(arch="arm64-only"), "maclator")
        self.assertEqual(self.strategy(arch="arm64-only", host_macos="10.11"), "refuse")

    def test_universal_is_native(self):
        self.assertEqual(self.strategy(arch="universal"), "native")

    def test_x64_same_or_older_os_is_not_installed(self):
        self.assertEqual(self.strategy(minimum_macos="12.0", host_macos="12.7"), "refuse")

    def test_newer_os_electron_is_repacked(self):
        self.assertEqual(self.strategy(), "repack")

    def test_non_electron_and_missing_runtime_are_refused(self):
        self.assertEqual(self.strategy(electron_version=None), "refuse")
        self.assertEqual(self.strategy(runtime_available=False), "refuse")

    def test_unknown_architecture_is_refused(self):
        self.assertEqual(self.strategy(arch="weird"), "refuse")


if __name__ == "__main__":
    unittest.main()
