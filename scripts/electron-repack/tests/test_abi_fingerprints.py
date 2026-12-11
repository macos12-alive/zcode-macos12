#!/usr/bin/env python3
"""ABI and Electron fingerprint corrections (Electron 43.9.1 vs 44.7.0).

Measured with process.versions.modules on the official darwin-x64 builds:
  Electron 43.9.1 -> 148, Electron 44.7.0 -> 149.
"""

import importlib.util
import unittest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "electron_repack", SCRIPT_DIR / "electron_repack.py"
)
electron_repack = importlib.util.module_from_spec(spec)
spec.loader.exec_module(electron_repack)


class AbiFingerprintTests(unittest.TestCase):
    def test_measured_electron_abi_table(self) -> None:
        self.assertEqual(electron_repack.node_abi_for_electron_version("43.9.1"), 148)
        self.assertEqual(electron_repack.node_abi_for_electron_version("44.7.0"), 149)
        # Major fallbacks
        self.assertEqual(electron_repack.node_abi_for_electron_version("43.0.0"), 148)
        self.assertEqual(electron_repack.node_abi_for_electron_version("44.1.0"), 149)
        self.assertIsNone(electron_repack.node_abi_for_electron_version("99.0.0"))

    def test_chromium_150_fingerprints_to_electron_43(self) -> None:
        exact = electron_repack.fingerprint_electron_version("150.0.7871.250")
        self.assertEqual(exact["electron_version"], "43.9.1")
        major = electron_repack.fingerprint_electron_version("150.2")
        self.assertEqual(major["electron_version"], "43.9.1")


if __name__ == "__main__":
    unittest.main()
