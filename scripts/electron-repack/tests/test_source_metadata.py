#!/usr/bin/env python3
"""Source identity and Electron version detection tests for electron-repack."""

import json
import os
import plistlib
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
CLI = REPO_ROOT / "scripts" / "electron-repack" / "electron-repack"
ARM64_APP = REPO_ROOT / "bench" / "apps" / "dsh" / "arm64" / "DeepSeek Harness.app"
X64_APP = REPO_ROOT / "bench" / "apps" / "dsh" / "x64" / "DeepSeek Harness.app"
FINGERPRINT_CHROME = "152.0.7977.130"
FINGERPRINT_ELECTRON = "44.7.0"


def invoke(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(CLI), *args],
        cwd=REPO_ROOT,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        text=True,
        capture_output=True,
        check=False,
    )


def parse_plan(app: Path) -> dict:
    result = invoke("plan", str(app))
    if result.returncode != 0:
        raise AssertionError(f"plan failed for {app}: {result.stderr}")
    return json.loads(result.stdout)


def write_minimal_asar(path: Path, package: dict) -> None:
    """Write a valid minimal ASAR containing one root package.json."""
    payload = json.dumps(package).encode("utf-8")
    header = json.dumps(
        {"files": {"package.json": {"size": len(payload), "offset": "0"}}}
    ).encode("utf-8")
    header_size = len(header) + 8
    with path.open("wb") as handle:
        handle.write(struct.pack("<IIII", 4, header_size, len(header), len(header)))
        handle.write(header)
        handle.write(b" " * (header_size - len(header)))
        handle.write(payload)


class SourceMetadataTests(unittest.TestCase):
    def assert_dsh_metadata(
        self,
        app: Path,
        expected_version: str,
        expected_verdict: str = "REPACKABLE",
        expected_blockers: list[str] | None = None,
    ) -> None:
        payload = parse_plan(app)
        self.assertEqual(payload["schema"], 1)
        if app == X64_APP:
            # x64 sources are now a supported downgrade input, not a wrong-arch reject.
            self.assertEqual(payload["verdict"], "REPACKABLE")
            self.assertTrue(payload["accepted"])
            return
        self.assertEqual(payload["verdict"], expected_verdict)
        self.assertTrue(payload["accepted"])
        self.assertFalse(payload["repack_work_performed"])
        self.assertEqual(payload["source_app"], str(app.resolve()))
        self.assertEqual(payload["runtime_family"], "electron")

        identity = payload["source_identity"]
        self.assertEqual(identity["bundle_id"], "com.deepseek.dsh")
        self.assertEqual(identity["product_name"], "DeepSeek Harness")
        self.assertEqual(identity["package_name"], "@deepseek-ai/dsh-desktop")
        self.assertEqual(identity["version"], expected_version)
        self.assertEqual(identity["electron_version"], FINGERPRINT_ELECTRON)

        evidence = payload["evidence"]
        self.assertTrue(evidence["info_plist"]["present"])
        self.assertTrue(evidence["package_json"]["present"])
        framework = evidence["electron_framework"]
        self.assertTrue(framework["executable"]["present"])
        self.assertEqual(framework["executable"]["electron_version"], FINGERPRINT_ELECTRON)
        self.assertEqual(
            framework["executable"]["chromium_version"], FINGERPRINT_CHROME,
        )
        self.assertEqual(framework["info_plist"]["version"], FINGERPRINT_ELECTRON)
        self.assertEqual(payload["blockers"], expected_blockers or [])

    def test_dsh_arm64_source_metadata_resolves(self) -> None:
        self.assert_dsh_metadata(
            ARM64_APP,
            "0.2.2-rc.5",
            expected_verdict="REPACKABLE_WITH_BLOCKERS",
            expected_blockers=["sidecar_counterpart_missing"],
        )

    def test_dsh_x64_source_metadata_resolves(self) -> None:
        self.assert_dsh_metadata(X64_APP, "0.2.1-rc.1")

    def test_unknown_app_paths_are_not_repackable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            missing = root / "Missing.app"
            payload = parse_plan(missing)
            self.assertEqual(payload["verdict"], "NOT_REPACKABLE")
            self.assertFalse(payload["accepted"])
            self.assertIn("source_app_path_missing", payload["blockers"])
            self.assertIn("source_product_identity_unknown", payload["blockers"])
            self.assertIn("source_version_unknown", payload["blockers"])
            self.assertIn("source_electron_version_unknown", payload["blockers"])
            self.assertFalse(payload["repack_work_performed"])

            empty = root / "Unknown.app"
            empty.mkdir()
            payload = parse_plan(empty)
            self.assertEqual(payload["verdict"], "NOT_REPACKABLE")
            self.assertIn("source_bundle_contents_missing", payload["blockers"])
            self.assertEqual(payload["source_identity"]["bundle_id"], None)
            self.assertEqual(payload["source_identity"]["electron_version"], None)

            out = root / "out"
            self.assertFalse(out.exists())

    def test_run_unknown_metadata_emits_stable_json_without_work(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            missing = Path(temporary) / "Missing.app"
            result = invoke("run", str(missing), "--out", str(Path(temporary) / "out"))
            self.assertEqual(result.returncode, 3, result.stderr)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["schema"], 1)
            self.assertEqual(payload["verdict"], "NOT_REPACKABLE")
            self.assertFalse(payload["accepted"])
            self.assertFalse(payload["repack_work_performed"])
            self.assertFalse((Path(temporary) / "out").exists())

    def test_which_electron_fingerprint_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            app = Path(temporary) / "Fallback.app"
            contents = app / "Contents"
            resources = contents / "Resources"
            framework = contents / "Frameworks" / "Electron Framework.framework" / "Versions" / "A"
            resources.mkdir(parents=True)
            framework.mkdir(parents=True)

            with (contents / "Info.plist").open("wb") as handle:
                plistlib.dump(
                    {
                        "CFBundleIdentifier": "com.example.fallback",
                        "CFBundleName": "Fallback",
                        "CFBundleShortVersionString": "1.0.0",
                    },
                    handle,
                )
            write_minimal_asar(resources / "app.asar", {"name": "fallback", "version": "1.0.0"})
            (framework / "Electron Framework").write_bytes(b"Chrome/152.0.7977.130")

            payload = parse_plan(app)
            # Source metadata still resolves through the fingerprint fallback,
            # but task 1.3 requires a compatible runtime source before approval.
            self.assertEqual(payload["verdict"], "NOT_REPACKABLE")
            self.assertIn("runtime_source_missing", payload["blockers"])
            identity = payload["source_identity"]
            self.assertEqual(identity["electron_version"], FINGERPRINT_ELECTRON)
            self.assertEqual(identity["electron_version_source"], "which_electron_fingerprint")
            fingerprint = payload["evidence"]["electron_framework"]["which_electron_fingerprint"]
            self.assertEqual(fingerprint["basis"], "exact Chromium 152.0.7977.130")
            self.assertIsNone(payload["evidence"]["electron_framework"]["executable"]["electron_version"])


if __name__ == "__main__":
    unittest.main()
