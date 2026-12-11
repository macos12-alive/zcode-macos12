#!/usr/bin/env python3
"""Minimal input-contract tests for the electron-repack CLI."""

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[3]
CLI = REPO_ROOT / "scripts" / "electron-repack" / "electron-repack"
SAMPLE_APP = REPO_ROOT / "bench" / "apps" / "dsh" / "arm64" / "DeepSeek Harness.app"


def invoke(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(CLI), *args],
        cwd=REPO_ROOT,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        text=True,
        capture_output=True,
        check=False,
    )


class CliContractTests(unittest.TestCase):
    def test_supplying_only_dsh_arm64_app_is_accepted(self) -> None:
        plan = invoke("plan", str(SAMPLE_APP))
        self.assertEqual(plan.returncode, 0, plan.stderr)
        payload = json.loads(plan.stdout)
        self.assertTrue(payload["accepted"])
        self.assertEqual(payload["source_app"], str(SAMPLE_APP.resolve()))
        self.assertFalse(payload["repack_work_performed"])

        run = invoke("run", str(SAMPLE_APP))
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertTrue(json.loads(run.stdout)["accepted"])

    def test_invalid_signing_value_is_rejected(self) -> None:
        result = invoke("run", str(SAMPLE_APP), "--signing", "not-a-mode")
        self.assertEqual(result.returncode, 2)
        self.assertIn("--signing", result.stderr)

    def test_invalid_readiness_value_is_rejected(self) -> None:
        result = invoke("run", str(SAMPLE_APP), "--readiness", "other")
        self.assertEqual(result.returncode, 2)
        self.assertIn("--readiness", result.stderr)


if __name__ == "__main__":
    unittest.main()
