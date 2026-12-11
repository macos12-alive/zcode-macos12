#!/usr/bin/env python3
"""Runtime-source resolution tests for the electron-repack CLI."""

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
ORACLE_ENV = "MACLATOR_REPACK_ORACLE_DIR"


def invoke(*args: str, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.pop(ORACLE_ENV, None)
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, str(CLI), *args],
        cwd=REPO_ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


def plan(*args: str, extra_env: dict[str, str] | None = None) -> dict:
    result = invoke("plan", *args, extra_env=extra_env)
    if result.returncode != 0:
        raise AssertionError(f"plan failed: {result.stderr}")
    return json.loads(result.stdout)


def write_minimal_asar(path: Path, package: dict) -> None:
    payload = json.dumps(package).encode("utf-8")
    header = json.dumps(
        {"files": {"package.json": {"size": len(payload), "offset": "0"}}}
    ).encode("utf-8")
    header_size = len(header) + 8
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        handle.write(struct.pack("<IIII", 4, header_size, len(header), len(header)))
        handle.write(header)
        handle.write(b" " * (header_size - len(header)))
        handle.write(payload)


def write_app(
    path: Path,
    bundle_id: str,
    version: str,
    electron_version: str = "44.7.0",
    chromium_version: str = "152.0.7977.130",
) -> Path:
    """Create a minimal bundle whose metadata is resolvable by the CLI."""
    contents = path / "Contents"
    resources = contents / "Resources"
    framework = contents / "Frameworks" / "Electron Framework.framework" / "Versions" / "A"
    resources.mkdir(parents=True)
    framework.mkdir(parents=True)

    with (contents / "Info.plist").open("wb") as handle:
        plistlib.dump(
            {
                "CFBundleIdentifier": bundle_id,
                "CFBundleName": path.stem,
                "CFBundleShortVersionString": version,
            },
            handle,
        )
    write_minimal_asar(resources / "app.asar", {"name": bundle_id, "version": version})
    (framework / "Electron Framework").write_bytes(
        f"Electron/{electron_version} Chrome/{chromium_version}".encode("ascii")
    )
    return path


class RuntimeResolutionTests(unittest.TestCase):
    def test_dsh_arm64_resolves_sibling_x64_oracle(self) -> None:
        payload = plan(str(ARM64_APP))

        self.assertEqual(payload["verdict"], "REPACKABLE_WITH_BLOCKERS")
        self.assertTrue(payload["accepted"])
        self.assertEqual(payload["blockers"], ["sidecar_counterpart_missing"])
        self.assertEqual(payload["runtime_source"], str(X64_APP.resolve()))

        candidates = [item for item in payload["candidates"] if item["source"] == "sibling"]
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0]["path"], str(X64_APP.resolve()))
        self.assertTrue(candidates[0]["compatible"])
        self.assertEqual(candidates[0]["node_abi"], 149)

        skew = payload["version_skew"]
        self.assertTrue(skew["skewed"])
        self.assertEqual(skew["product_version"]["source"], "0.2.2-rc.5")
        self.assertEqual(skew["product_version"]["runtime"], "0.2.1-rc.1")

    def test_oracle_directory_resolves_single_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_app(root / "source" / "Source.app", "com.example.dsh", "1.0.0")
            oracle = root / "oracle"
            runtime = write_app(oracle / "Runtime.app", "com.example.dsh", "2.0.0")

            payload = plan(str(source), extra_env={ORACLE_ENV: str(oracle)})

            self.assertEqual(payload["verdict"], "REPACKABLE")
            self.assertEqual(payload["runtime_source"], str(runtime.resolve()))
            self.assertEqual(payload["blockers"], [])
            self.assertTrue(payload["version_skew"]["skewed"])
            present_sources = [
                item["source"] for item in payload["candidates"] if item["present"]
            ]
            self.assertEqual(present_sources, ["oracle"])

    def test_ambiguous_oracle_candidates_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_app(root / "source" / "Source.app", "com.example.dsh", "1.0.0")
            oracle = root / "oracle"
            write_app(oracle / "One.app", "com.example.dsh", "1.0.0")
            write_app(oracle / "Two.app", "com.example.dsh", "1.0.0")

            payload = plan(str(source), extra_env={ORACLE_ENV: str(oracle)})

            self.assertEqual(payload["verdict"], "NOT_REPACKABLE")
            self.assertFalse(payload["accepted"])
            self.assertIsNone(payload["runtime_source"])
            self.assertIn("runtime_source_ambiguous", payload["blockers"])
            compatible = [item for item in payload["candidates"] if item["compatible"]]
            self.assertEqual(len(compatible), 2)
            self.assertEqual(
                {Path(item["path"]).name for item in compatible}, {"One.app", "Two.app"}
            )

    def test_bundle_id_mismatch_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_app(root / "source" / "Source.app", "com.example.source", "1.0.0")
            runtime = write_app(root / "runtime" / "Runtime.app", "com.example.other", "1.0.0")

            payload = plan(str(source), "--runtime", str(runtime))

            self.assertEqual(payload["verdict"], "NOT_REPACKABLE")
            self.assertIsNone(payload["runtime_source"])
            self.assertIn("runtime_bundle_id_mismatch", payload["blockers"])
            self.assertEqual(len(payload["candidates"]), 1)
            self.assertFalse(payload["candidates"][0]["compatible"])

    def test_electron_version_mismatch_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_app(root / "source" / "Source.app", "com.example.dsh", "1.0.0")
            runtime = write_app(
                root / "runtime" / "Runtime.app",
                "com.example.dsh",
                "1.0.0",
                electron_version="43.0.0",
                chromium_version="130.0.0.0",
            )

            payload = plan(str(source), "--runtime", str(runtime))

            self.assertEqual(payload["verdict"], "NOT_REPACKABLE")
            self.assertIn("runtime_electron_version_mismatch", payload["blockers"])

    def test_node_abi_mismatch_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_app(root / "source" / "Source.app", "com.example.dsh", "1.0.0")
            runtime = write_app(
                root / "runtime" / "Runtime.app",
                "com.example.dsh",
                "1.0.0",
                electron_version="43.0.0",
                chromium_version="130.0.0.0",
            )

            payload = plan(str(source), "--runtime", str(runtime))

            self.assertEqual(payload["verdict"], "NOT_REPACKABLE")
            self.assertIn("runtime_node_abi_mismatch", payload["blockers"])
            self.assertEqual(payload["source_identity"]["node_abi"], 149)
            self.assertEqual(payload["candidates"][0]["node_abi"], 148)

    def test_product_version_skew_is_recorded_without_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_app(root / "source" / "Source.app", "com.example.dsh", "1.2.3")
            runtime = write_app(root / "runtime" / "Runtime.app", "com.example.dsh", "1.2.4")

            payload = plan(str(source), "--runtime", str(runtime))

            self.assertEqual(payload["verdict"], "REPACKABLE")
            self.assertEqual(payload["blockers"], [])
            self.assertEqual(payload["runtime_source"], str(runtime.resolve()))
            self.assertTrue(payload["version_skew"]["skewed"])
            self.assertEqual(payload["version_skew"]["product_version"]["source"], "1.2.3")
            self.assertEqual(payload["version_skew"]["product_version"]["runtime"], "1.2.4")

    def test_explicit_runtime_is_not_replaced_by_sibling(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_app(root / "source" / "Source.app", "com.example.dsh", "1.0.0")
            write_app(root / "source" / "x64" / "Source.app", "com.example.dsh", "1.0.0")
            explicit = write_app(root / "runtime" / "Other.app", "com.example.other", "1.0.0")

            payload = plan(str(source), "--runtime", str(explicit))

            self.assertEqual(payload["verdict"], "NOT_REPACKABLE")
            self.assertIn("runtime_bundle_id_mismatch", payload["blockers"])
            self.assertEqual(len(payload["candidates"]), 1)
            self.assertEqual(payload["candidates"][0]["path"], str(explicit.resolve()))

    def test_missing_runtime_source_is_not_repackable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_app(root / "source" / "Source.app", "com.example.dsh", "1.0.0")

            payload = plan(str(source))

            self.assertEqual(payload["verdict"], "NOT_REPACKABLE")
            self.assertIsNone(payload["runtime_source"])
            self.assertIn("runtime_source_missing", payload["blockers"])


if __name__ == "__main__":
    unittest.main()
