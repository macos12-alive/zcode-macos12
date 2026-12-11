#!/usr/bin/env python3
"""Run-outcome exit codes and runtime-cache discovery tests (task 11.4)."""

import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("electron_repack", SCRIPT_DIR / "electron_repack.py")
er = importlib.util.module_from_spec(spec)
spec.loader.exec_module(er)


class RunOutcomeTests(unittest.TestCase):
    def test_hard_blocker_is_failed_exit3(self):
        result = {"gate": {"accepted": False, "hard_blockers": ["x"]}}
        status, code = er.compute_run_outcome(result, smoke_stage=None, generic_validation=False, readiness_proven=False)
        self.assertEqual((status, code), (er.FINAL_STATUS_FAILED, er.RUN_EXIT_FAILED))

    def test_soft_blocker_is_blocked_exit2(self):
        result = {"gate": {"accepted": True, "soft_blockers": ["x"]}}
        status, code = er.compute_run_outcome(result, smoke_stage=None, generic_validation=False, readiness_proven=True)
        self.assertEqual((status, code), (er.FINAL_STATUS_BLOCKED, er.RUN_EXIT_BLOCKED))

    def test_generic_probe_is_blocked_exit2(self):
        result = {"gate": {"accepted": True, "soft_blockers": []}}
        status, code = er.compute_run_outcome(result, smoke_stage=None, generic_validation=True, readiness_proven=True)
        self.assertEqual((status, code), (er.FINAL_STATUS_BLOCKED, er.RUN_EXIT_BLOCKED))

    def test_full_readiness_is_complete_exit0(self):
        result = {"gate": {"accepted": True, "soft_blockers": []}}
        status, code = er.compute_run_outcome(result, smoke_stage=None, generic_validation=False, readiness_proven=True)
        self.assertEqual((status, code), (er.FINAL_STATUS_COMPLETE, er.RUN_EXIT_COMPLETE))


class RuntimeCacheTests(unittest.TestCase):
    def test_cache_discovers_runtime_app(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            app = root / "43.9.1" / "Electron.app"
            app.mkdir(parents=True)
            with mock.patch.dict(os.environ, {"MACLATOR_REPACK_RUNTIME_DIR": str(root)}, clear=False):
                paths = er.repack_runtime_cache_paths()
            self.assertTrue(any(str(p).endswith("Electron.app") for p in paths))

    def test_missing_cache_is_empty(self):
        with tempfile.TemporaryDirectory() as temporary:
            with mock.patch.dict(os.environ, {"MACLATOR_REPACK_RUNTIME_DIR": temporary}, clear=False):
                self.assertEqual(er.repack_runtime_cache_paths(), [])


if __name__ == "__main__":
    unittest.main()
