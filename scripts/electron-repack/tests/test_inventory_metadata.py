#!/usr/bin/env python3
"""Inventory metadata tests for the electron-repack CLI."""

import json
import os
import platform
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
EXPECTED_HELPERS = {
    "DeepSeek Harness Helper (GPU).app",
    "DeepSeek Harness Helper (Plugin).app",
    "DeepSeek Harness Helper (Renderer).app",
    "DeepSeek Harness Helper.app",
}


def invoke(*args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.pop(ORACLE_ENV, None)
    return subprocess.run(
        [sys.executable, str(CLI), *args],
        cwd=REPO_ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


def plan(*args: str) -> dict:
    result = invoke("plan", *args)
    if result.returncode != 0:
        raise AssertionError(f"plan failed: {result.stderr}")
    return json.loads(result.stdout)


def read_info_plist(app: Path) -> dict:
    with (app / "Contents" / "Info.plist").open("rb") as handle:
        return plistlib.load(handle)


def write_minimal_asar(path: Path, package: dict) -> None:
    """Write a valid minimal ASAR containing one root package.json."""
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
    minimum_macos_version: str | None = None,
) -> Path:
    """Create a minimal bundle whose metadata is resolvable by the CLI."""
    contents = path / "Contents"
    resources = contents / "Resources"
    framework = contents / "Frameworks" / "Electron Framework.framework" / "Versions" / "A"
    resources.mkdir(parents=True)
    framework.mkdir(parents=True)

    plist = {
        "CFBundleIdentifier": bundle_id,
        "CFBundleName": path.stem,
        "CFBundleShortVersionString": version,
    }
    if minimum_macos_version is not None:
        plist["LSMinimumSystemVersion"] = minimum_macos_version
    with (contents / "Info.plist").open("wb") as handle:
        plistlib.dump(plist, handle)
    write_minimal_asar(resources / "app.asar", {"name": bundle_id, "version": version})
    (framework / "Electron Framework").write_bytes(
        b"Electron/44.7.0 Chrome/152.0.7977.130"
    )
    return path


class InventoryMetadataTests(unittest.TestCase):
    def test_dsh_source_and_runtime_inventory_metadata(self) -> None:
        payload = plan(str(ARM64_APP))
        self.assertEqual(payload["verdict"], "REPACKABLE_WITH_BLOCKERS")
        self.assertEqual(payload["blockers"], ["sidecar_counterpart_missing"])
        self.assertTrue(payload["accepted"])
        self.assertFalse(payload["gate"]["launch_ready"])
        self.assertEqual(payload["runtime_source"], str(X64_APP.resolve()))

        source = payload["source_metadata"]
        runtime = payload["runtime_metadata"]
        self.assertEqual(source["app"], str(ARM64_APP.resolve()))
        self.assertEqual(runtime["app"], str(X64_APP.resolve()))
        self.assertEqual(source["bundle_id"], "com.deepseek.dsh")
        self.assertEqual(runtime["bundle_id"], "com.deepseek.dsh")
        self.assertEqual(source["product_version"], "0.2.2-rc.5")
        self.assertEqual(runtime["product_version"], "0.2.1-rc.1")
        self.assertEqual(source["electron_version"], "44.7.0")
        self.assertEqual(runtime["electron_version"], "44.7.0")
        self.assertEqual(source["node_abi"], 149)
        self.assertEqual(runtime["node_abi"], 149)
        self.assertEqual(source["runtime_family"], "electron")
        self.assertEqual(runtime["runtime_family"], "electron")

        for metadata, app in ((source, ARM64_APP), (runtime, X64_APP)):
            expected_integrity = read_info_plist(app)["ElectronAsarIntegrity"]
            integrity = metadata["electron_asar_integrity"]
            self.assertTrue(integrity["present"])
            self.assertEqual(integrity["value"], expected_integrity)
            self.assertEqual(
                integrity["app_asar"], expected_integrity["Resources/app.asar"]
            )
            minimum = metadata["minimum_macos_version"]
            self.assertEqual(minimum["value"], "13.0")
            self.assertEqual(minimum["parsed"], [13, 0, 0])
            self.assertIn(minimum["status"], {"supported", "host_unavailable"})
            self.assertEqual(minimum["blockers"], [])
            self.assertEqual(
                {helper["name"] for helper in metadata["helper_apps"]}, EXPECTED_HELPERS
            )
            self.assertTrue(
                all(helper["info_plist_present"] for helper in metadata["helper_apps"])
            )

        source_addons = source["native_addons"]
        runtime_addons = runtime["native_addons"]
        self.assertEqual(
            sorted(entry["name"] for entry in source_addons),
            sorted([
                "frame-forwarding.node",
                "frame-forwarding.node",
                "frame-forwarding.node",
                "frame-forwarding.node",
                "system.node",
                "sharp-darwin-arm64-0.35.5.node",
                "koffi.node",
                "darwin-arm64-napi-v9.node",
                "pty.node",
                "sherpa-onnx.node",
            ]),
        )
        self.assertEqual(
            {entry["name"] for entry in runtime_addons},
            {
                "system.node",
                "sharp-darwin-x64-0.35.5.node",
                "koffi.node",
                "darwin-x64-napi-v9.node",
                "pty.node",
                "sherpa-onnx.node",
            },
        )
        self.assertTrue(
            any(entry["architectures"] == ["arm64"] for entry in source_addons)
        )
        self.assertTrue(
            any(entry["architectures"] == ["x86_64"] for entry in runtime_addons)
        )
        self.assertTrue(
            all("frame-forwarding/prebuilds/" in entry["relative_path"]
                for entry in source_addons if entry["name"] == "frame-forwarding.node")
        )

        source_sidecars = source["sidecars"]
        runtime_sidecars = runtime["sidecars"]
        source_sidecar_names = {entry["name"] for entry in source_sidecars}
        runtime_sidecar_names = {entry["name"] for entry in runtime_sidecars}
        self.assertEqual(len(source_sidecars), 9)
        self.assertEqual(len(runtime_sidecars), 7)
        self.assertTrue(
            {
                "dsh-cua-native",
                "dsoffice",
                "libvips-cpp.8.18.7.dylib",
                "rg",
                "spawn-helper",
                "libonnxruntime.dylib",
            }.issubset(source_sidecar_names)
        )
        self.assertTrue(
            {
                "libreoffice-kit",
                "libvips-cpp.8.18.7.dylib",
                "rg",
                "spawn-helper",
                "libonnxruntime.dylib",
            }.issubset(runtime_sidecar_names)
        )
        self.assertTrue(
            all(entry["format"] in {"macho", "macho-fat"} for entry in source_sidecars)
        )
        self.assertTrue(
            all(entry["format"] in {"macho", "macho-fat"} for entry in runtime_sidecars)
        )
        self.assertTrue(
            any("arm64" in entry["architectures"] for entry in source_sidecars)
        )
        self.assertTrue(
            any("x86_64" in entry["architectures"] for entry in runtime_sidecars)
        )

    def test_absent_minimum_macos_version_is_noted(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_app(root / "source" / "Source.app", "com.example.dsh", "1.0.0")
            runtime = write_app(root / "runtime" / "Runtime.app", "com.example.dsh", "1.0.0")
            payload = plan(str(source), "--runtime", str(runtime))

            self.assertEqual(payload["verdict"], "REPACKABLE")
            self.assertEqual(payload["notes"], [
                "source_minimum_macos_version_absent",
                "runtime_minimum_macos_version_absent",
                "source_fuse_wire_absent",
            ])
            for label in ("source", "runtime"):
                check = payload[f"{label}_metadata"]["minimum_macos_version"]
                self.assertEqual(check["status"], "absent")
                self.assertIsNone(check["value"])
                self.assertTrue(check["supported"])
                self.assertIn(f"{label}_minimum_macos_version_absent", check["notes"])
                self.assertEqual(check["blockers"], [])

    def test_unparseable_minimum_macos_version_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_app(
                root / "source" / "Source.app",
                "com.example.dsh",
                "1.0.0",
                "thirteen",
            )
            runtime = write_app(root / "runtime" / "Runtime.app", "com.example.dsh", "1.0.0")
            payload = plan(str(source), "--runtime", str(runtime))

            self.assertEqual(payload["verdict"], "NOT_REPACKABLE")
            self.assertFalse(payload["accepted"])
            self.assertIn("source_minimum_macos_version_unparseable", payload["blockers"])
            check = payload["source_metadata"]["minimum_macos_version"]
            self.assertEqual(check["status"], "unparseable")
            self.assertFalse(check["supported"])

    def test_runtime_minimum_macos_version_unparseable_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_app(root / "source" / "Source.app", "com.example.dsh", "1.0.0")
            runtime = write_app(
                root / "runtime" / "Runtime.app",
                "com.example.dsh",
                "1.0.0",
                "not-a-version",
            )
            payload = plan(str(source), "--runtime", str(runtime))

            self.assertEqual(payload["verdict"], "NOT_REPACKABLE")
            self.assertIn("runtime_minimum_macos_version_unparseable", payload["blockers"])

    @unittest.skipUnless(platform.mac_ver()[0], "requires a macOS host version")
    def test_minimum_macos_version_newer_than_host_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_app(
                root / "source" / "Source.app",
                "com.example.dsh",
                "1.0.0",
                "999.0.0",
            )
            runtime = write_app(root / "runtime" / "Runtime.app", "com.example.dsh", "1.0.0")
            payload = plan(str(source), "--runtime", str(runtime))

            self.assertEqual(payload["verdict"], "NOT_REPACKABLE")
            self.assertIn("source_minimum_macos_version_unsupported", payload["blockers"])
            check = payload["source_metadata"]["minimum_macos_version"]
            self.assertEqual(check["status"], "unsupported")
            self.assertFalse(check["supported"])


if __name__ == "__main__":
    unittest.main()
