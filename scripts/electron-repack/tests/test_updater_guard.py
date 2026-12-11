#!/usr/bin/env python3
"""Downgrade update-feed guard tests (task 5.3)."""

import importlib.util
import unittest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("electron_repack", SCRIPT_DIR / "electron_repack.py")
er = importlib.util.module_from_spec(spec)
spec.loader.exec_module(er)


class UpdaterTargetGuardTests(unittest.TestCase):
    def test_local_feed_is_allowed(self):
        self.assertEqual(er.updater_target_blockers({"active_feed_url": "http://localhost:8081"}, "12"), [])
        self.assertEqual(er.updater_target_blockers({"active_feed_url": "http://127.0.0.1:9"}, "12"), [])

    def test_remote_feed_is_blocked_for_downgrade(self):
        self.assertEqual(
            er.updater_target_blockers({"active_feed_url": "https://updates.example.com/feed"}, "12"),
            ["updater_feed_target_unverified"],
        )

    def test_no_target_or_no_feed_is_allowed(self):
        self.assertEqual(er.updater_target_blockers({"active_feed_url": "https://example.com"}, None), [])
        self.assertEqual(er.updater_target_blockers(None, "12"), [])


if __name__ == "__main__":
    unittest.main()
