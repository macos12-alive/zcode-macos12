#!/usr/bin/env python3
"""D3 unpacked-entry classification tests for the electron-repack CLI."""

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


def write_macho_arm64(path: Path) -> None:
    """Write a minimal Mach-O arm64 thin header."""
    path.write_bytes(b"\xcf\xfa\xed\xfe" + struct.pack("<I", 0x0100000C))


def write_app(path: Path) -> Path:
    """Create a minimal bundle whose metadata is resolvable by the CLI."""
    contents = path / "Contents"
    resources = contents / "Resources"
    framework = contents / "Frameworks" / "Electron Framework.framework" / "Versions" / "A"
    resources.mkdir(parents=True)
    framework.mkdir(parents=True)
    plist = {
        "CFBundleIdentifier": "com.example.dsh",
        "CFBundleName": path.stem,
        "CFBundleShortVersionString": "1.0.0",
    }
    with (contents / "Info.plist").open("wb") as handle:
        plistlib.dump(plist, handle)
    payload = json.dumps({"name": "com.example.dsh", "version": "1.0.0"}).encode("utf-8")
    header = json.dumps(
        {"files": {"package.json": {"size": len(payload), "offset": "0"}}}
    ).encode("utf-8")
    header_size = len(header) + 8
    with (resources / "app.asar").open("wb") as handle:
        handle.write(struct.pack("<IIII", 4, header_size, len(header), len(header)))
        handle.write(header)
        handle.write(b" " * (header_size - len(header)))
        handle.write(payload)
    (framework / "Electron Framework").write_bytes(
        b"Electron/44.7.0 Chrome/152.0.7977.130"
    )
    return path


def unpacked_classification(payload: dict, label: str = "source") -> dict:
    return payload[f"{label}_metadata"]["unpacked_classification"]


class DshUnpackedClassificationTests(unittest.TestCase):
    def test_arm64_addons_are_architecture_specific_with_evidence(self) -> None:
        payload = plan(str(ARM64_APP))
        self.assertEqual(payload["verdict"], "REPACKABLE_WITH_BLOCKERS")
        classification = unpacked_classification(payload)
        self.assertTrue(classification["present"])
        addons = classification["native_addons"]
        self.assertEqual(len(addons), 10)
        self.assertEqual(
            sorted(entry["name"] for entry in addons),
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
        frame_entries = [e for e in addons if e["name"] == "frame-forwarding.node"]
        self.assertEqual(len(frame_entries), 4)
        evidence = sorted(e["architecture_evidence"] for e in frame_entries)
        self.assertEqual(
            evidence,
            ["macho arm64", "macho x86_64", "pe arm64", "pe x86_64"],
        )
        darwin_arm64 = [
            e for e in frame_entries if e["architecture_evidence"] == "macho arm64"
        ]
        self.assertEqual(len(darwin_arm64), 1)
        self.assertIn("prebuilds/darwin-arm64/", darwin_arm64[0]["relative_path"])
        for entry in addons:
            self.assertEqual(entry["class"], "architecture_specific")
            self.assertEqual(entry["kind"], "native_addon")
            self.assertEqual(entry["disposition"], "replace_with_verified_x64_counterpart")
            self.assertTrue(entry["architectures"], entry["relative_path"])
            self.assertTrue(entry["architecture_evidence"])

    def test_arm64_sidecars_are_architecture_specific_and_no_blocked_entries(self) -> None:
        payload = plan(str(ARM64_APP))
        classification = unpacked_classification(payload)
        sidecars = classification["sidecars"]
        self.assertGreaterEqual(len(sidecars), 9)
        names = {entry["name"] for entry in sidecars}
        self.assertTrue(
            {"dsh-cua-native", "dsoffice", "rg", "spawn-helper", "libvips-cpp.8.18.7.dylib"}.issubset(names)
        )
        for entry in sidecars:
            self.assertEqual(entry["class"], "architecture_specific")
            self.assertEqual(entry["kind"], "sidecar")
            self.assertEqual(entry["disposition"], "replace_with_verified_x64_counterpart")
            self.assertIn(entry["format"], {"macho", "macho-fat", "elf", "pe"})
            self.assertTrue(entry["architecture_evidence"], entry["relative_path"])
        self.assertEqual(classification["blocked"], [])
        self.assertEqual(classification["blockers"], [])
        totals = classification["totals"]
        self.assertEqual(totals["entries"], 1675)
        self.assertEqual(totals["architecture_specific"], totals["native_addons"] + totals["sidecars"])
        self.assertEqual(
            totals["entries"],
            totals["architecture_specific"]
            + totals["neutral"]
            + totals["blocked"],
        )
        self.assertGreater(totals["neutral"], 1400)
        self.assertEqual(totals["symlinks"], 0)
        self.assertGreater(classification["neutral"]["kinds"].get("text", 0), 1000)

    def test_x64_runtime_classification_lists_its_own_addons(self) -> None:
        payload = plan(str(ARM64_APP))
        classification = unpacked_classification(payload, "runtime")
        self.assertEqual(payload["runtime_source"], str(X64_APP.resolve()))
        addons = classification["native_addons"]
        self.assertEqual({entry["name"] for entry in addons}, {
            "system.node",
            "sharp-darwin-x64-0.35.5.node",
            "koffi.node",
            "darwin-x64-napi-v9.node",
            "pty.node",
            "sherpa-onnx.node",
        })
        for entry in addons:
            self.assertEqual(entry["class"], "architecture_specific")
            self.assertEqual(entry["kind"], "native_addon")
            self.assertEqual(entry["architecture_evidence"], "macho x86_64")
        self.assertEqual(classification["blocked"], [])
        sidecars = classification["sidecars"]
        self.assertTrue(
            all(entry["architecture_evidence"] == "macho x86_64" for entry in sidecars)
        )


class SyntheticUnpackedClassificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        root = Path(self._temporary.name)
        self.source = write_app(root / "source" / "Source.app")
        unpacked = self.source / "Contents" / "Resources" / "app.asar.unpacked"
        self.escape_target = self.source.parent / "outside.bin"
        self.escape_target.write_bytes(b"outside")
        self.unpacked = unpacked
        (unpacked / "nested").mkdir(parents=True)
        (unpacked / "script.js").write_text("console.log(1)\n")
        (unpacked / "data.json").write_text("{}\n")
        (unpacked / "image.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16)
        (unpacked / "font.ttf").write_bytes(b"\x00\x01\x00\x00" + b"\x00" * 16)
        (unpacked / "module.wasm").write_bytes(b"\x00asm" + b"\x00" * 16)
        (unpacked / "bundle.zip").write_bytes(b"PK\x03\x04" + b"\x00" * 16)
        (unpacked / "opaque.blob").write_bytes(bytes(range(256)) * 4)
        write_macho_arm64(unpacked / "native.node")
        write_macho_arm64(unpacked / "nested" / "helper.dylib")
        unknown = unpacked / "unknown-tool"
        unknown.write_bytes(b"\x13\x37\xbe\xef" + b"\xff" * 64)
        unknown.chmod(0o755)
        os.symlink("native.node", unpacked / "alias.node")
        os.symlink("script.js", unpacked / "link.js")
        os.symlink("nested", unpacked / "dir-link")
        os.symlink("missing.bin", unpacked / "dangling.bin")
        os.symlink("../../../../outside.bin", unpacked / "escape.bin")

    def classify(self) -> dict:
        payload = plan(str(self.source), "--runtime", str(self.source))
        self.assertEqual(payload["verdict"], "REPACKABLE_WITH_BLOCKERS")
        return unpacked_classification(payload)

    def entry(self, classification: dict, name: str) -> dict:
        for entry in (
            classification["native_addons"]
            + classification["sidecars"]
            + classification["blocked"]
        ):
            if entry["name"] == name:
                return entry
        raise AssertionError(f"entry not found: {name}")

    def test_neutral_kinds_are_copied_unchanged(self) -> None:
        classification = self.classify()
        self.assertEqual(
            classification["neutral"]["kinds"],
            {"text": 3, "media": 1, "font": 1, "wasm": 1, "archive": 1,
             "data": 1, "directory": 1},
        )
        self.assertEqual(classification["neutral"]["count"], 9)

    def test_native_addon_and_macho_sidecar_are_architecture_specific(self) -> None:
        classification = self.classify()
        addon = self.entry(classification, "native.node")
        self.assertEqual(addon["class"], "architecture_specific")
        self.assertEqual(addon["kind"], "native_addon")
        self.assertEqual(addon["architecture_evidence"], "macho arm64")
        self.assertEqual(addon["architectures"], ["arm64"])
        self.assertEqual(addon["disposition"], "replace_with_verified_x64_counterpart")
        dylib = self.entry(classification, "helper.dylib")
        self.assertEqual(dylib["class"], "architecture_specific")
        self.assertEqual(dylib["kind"], "sidecar")
        self.assertEqual(dylib["architecture_evidence"], "macho arm64")

    def test_unknown_executable_binary_is_blocked(self) -> None:
        classification = self.classify()
        self.assertIn("unknown_binary_format", classification["blockers"])
        entry = self.entry(classification, "unknown-tool")
        self.assertEqual(entry["class"], "blocked")
        self.assertEqual(entry["kind"], "unknown_binary")
        self.assertEqual(entry["blocker"], "unknown_binary_format")
        self.assertEqual(entry["disposition"], "resolve_before_repack")
        self.assertTrue(entry["executable"])
        self.assertIsNone(entry["format"])

    def test_symlinks_are_classified_after_target_resolution(self) -> None:
        classification = self.classify()
        alias = self.entry(classification, "alias.node")
        self.assertTrue(alias["is_symlink"])
        self.assertEqual(alias["class"], "architecture_specific")
        self.assertEqual(alias["kind"], "native_addon")
        self.assertEqual(alias["architecture_evidence"], "macho arm64")
        self.assertEqual(alias["disposition"], "replace_with_verified_x64_counterpart")
        self.assertEqual(alias["symlink_target"], "native.node")
        self.assertTrue(alias["symlink_resolved_target"].endswith("native.node"))

    def test_dangling_symlink_is_blocked(self) -> None:
        classification = self.classify()
        self.assertIn("symlink_target_missing", classification["blockers"])
        entry = self.entry(classification, "dangling.bin")
        self.assertEqual(entry["class"], "blocked")
        self.assertEqual(entry["blocker"], "symlink_target_missing")
        self.assertEqual(entry["disposition"], "resolve_before_repack")

    def test_escaping_symlink_is_blocked(self) -> None:
        classification = self.classify()
        self.assertIn("symlink_escapes_bundle", classification["blockers"])
        entry = self.entry(classification, "escape.bin")
        self.assertEqual(entry["class"], "blocked")
        self.assertEqual(entry["blocker"], "symlink_escapes_bundle")
        self.assertEqual(entry["disposition"], "resolve_before_repack")
        self.assertEqual(
            entry["symlink_resolved_target"], str(self.escape_target.resolve())
        )

    def test_totals_reconcile_across_classes(self) -> None:
        classification = self.classify()
        totals = classification["totals"]
        self.assertEqual(
            totals["entries"],
            totals["architecture_specific"]
            + totals["neutral"]
            + totals["blocked"],
        )
        self.assertEqual(totals["symlinks"], 5)
        self.assertEqual(totals["blocked"], 3)
        self.assertEqual(totals["native_addons"], 2)
        self.assertEqual(totals["sidecars"], 1)


if __name__ == "__main__":
    unittest.main()
