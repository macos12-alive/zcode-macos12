#!/usr/bin/env python3
"""Task 3.2 bundle identity tests.

Coverage: the real DSH arm64/x64 pair, synthetic helper bundles whose names and
identifiers differ between source and runtime, and the stdlib plistlib
round-trip lint used instead of shelling out to plutil.
"""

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
SCRIPT_DIR = REPO_ROOT / "scripts" / "electron-repack"
ARM64_APP = REPO_ROOT / "bench" / "apps" / "dsh" / "arm64" / "DeepSeek Harness.app"
X64_APP = REPO_ROOT / "bench" / "apps" / "dsh" / "x64" / "DeepSeek Harness.app"
ORACLE_ENV = "MACLATOR_REPACK_ORACLE_DIR"

MACHO_MAGIC = b"\xcf\xfa\xed\xfe"
MACHO_ARM64 = MACHO_MAGIC + struct.pack("<I", 0x0100000C)
MACHO_X86_64 = MACHO_MAGIC + struct.pack("<I", 0x01000007)
FRAMEWORK = "Electron Framework.framework"

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import electron_repack  # noqa: E402  (path set above)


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


def build(*args: str) -> tuple[int, dict]:
    result = invoke("build", *args)
    if not result.stdout.strip():
        raise AssertionError(f"build produced no JSON: {result.stderr}")
    return result.returncode, json.loads(result.stdout)


def read_plist(path: Path) -> dict:
    return plistlib.loads(path.read_bytes())


def assert_plist_roundtrip(test: unittest.TestCase, path: Path, fmt: str) -> None:
    """Verify a written plist with plistlib, the plutil -lint equivalent."""
    parsed = plistlib.loads(path.read_bytes())
    dump_format = (
        plistlib.FMT_BINARY if fmt == "binary" else plistlib.FMT_XML
    )
    reparsed = plistlib.loads(plistlib.dumps(parsed, fmt=dump_format, sort_keys=False))
    test.assertEqual(reparsed, parsed)


def assert_x86_64_macho(test: unittest.TestCase, path: Path) -> None:
    """Check the Mach-O magic and CPU type without depending on file(1)."""
    header = path.read_bytes()[:8]
    test.assertTrue(header.startswith(MACHO_MAGIC), header)
    test.assertEqual(struct.unpack("<I", header[4:8])[0], 0x01000007)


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


def write_helpers(
    app: Path,
    specs: tuple[tuple[str, str, str, int], ...],
    arch: bytes,
) -> None:
    frameworks = app / "Contents" / "Frameworks"
    for name, executable, bundle_id, fmt in specs:
        helper = frameworks / f"{name}.app"
        macos = helper / "Contents" / "MacOS"
        macos.mkdir(parents=True)
        binary = macos / executable
        binary.write_bytes(arch)
        binary.chmod(0o755)
        with (helper / "Contents" / "Info.plist").open("wb") as handle:
            plistlib.dump(
                {
                    "CFBundleIdentifier": bundle_id,
                    "CFBundleName": name,
                    "CFBundleDisplayName": name,
                    "CFBundleExecutable": executable,
                    "CFBundleVersion": "9.9.9",
                },
                handle,
                fmt=fmt,
            )


def write_bundle(
    path: Path,
    bundle_id: str,
    version: str,
    arch: bytes,
    helpers: tuple[tuple[str, str, str, int], ...],
) -> Path:
    contents = path / "Contents"
    resources = contents / "Resources"
    framework_root = contents / "Frameworks" / FRAMEWORK
    framework = framework_root / "Versions" / "A"
    macos = contents / "MacOS"
    resources.mkdir(parents=True)
    framework.mkdir(parents=True)
    macos.mkdir(parents=True)

    name = path.stem
    with (contents / "Info.plist").open("wb") as handle:
        plistlib.dump(
            {
                "CFBundleIdentifier": bundle_id,
                "CFBundleName": name,
                "CFBundleDisplayName": name,
                "CFBundleExecutable": name,
                "CFBundleShortVersionString": version,
                "CFBundleVersion": version,
                "LSMinimumSystemVersion": "13.0",
            },
            handle,
        )
    executable = macos / name
    executable.write_bytes(arch)
    executable.chmod(0o755)
    write_minimal_asar(resources / "app.asar", {"name": bundle_id, "version": version})
    framework_binary = framework / FRAMEWORK[: -len(".framework")]
    framework_binary.write_bytes(
        arch + b"Electron/44.7.0 Chrome/152.0.7977.130"
    )
    (framework_root / "Versions" / "Current").symlink_to("A")
    (framework_root / "Resources").symlink_to("Versions/Current/Resources")
    (framework / "Resources").mkdir()
    write_helpers(path, helpers, arch)
    return path


class RealDshIdentityTests(unittest.TestCase):
    """Task 3.2 against the real DSH arm64 source and x64 runtime."""

    def test_real_build_aligns_main_and_helper_identity(self) -> None:
        source_main = read_plist(ARM64_APP / "Contents" / "Info.plist")
        runtime_main = read_plist(X64_APP / "Contents" / "Info.plist")
        source_helpers = {
            path.name: read_plist(path / "Contents" / "Info.plist")
            for path in sorted((ARM64_APP / "Contents" / "Frameworks").glob("*.app"))
        }
        self.assertTrue(source_helpers)

        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / "repack" / "DeepSeek Harness-x64.app"
            code, payload = build(str(ARM64_APP), "--out", str(out))
            self.assertEqual(code, 0, payload["blockers"])
            identity = payload["identity"]
            self.assertTrue(identity["performed"], identity)
            self.assertEqual(identity["blockers"], [])
            self.assertTrue(identity["plists_lint_verified"])

            main = read_plist(out / "Contents" / "Info.plist")
            for key in (
                "CFBundleIdentifier",
                "CFBundleName",
                "CFBundleDisplayName",
                "CFBundleShortVersionString",
                "CFBundleVersion",
                "LSMinimumSystemVersion",
            ):
                self.assertEqual(main[key], source_main[key], key)
            self.assertNotEqual(
                main["CFBundleShortVersionString"],
                runtime_main["CFBundleShortVersionString"],
            )
            self.assertEqual(main["CFBundleExecutable"], runtime_main["CFBundleExecutable"])
            main_executable = (
                out / "Contents" / "MacOS" / runtime_main["CFBundleExecutable"]
            )
            self.assertTrue(main_executable.is_file())
            assert_x86_64_macho(self, main_executable)

            for name, source_plist in source_helpers.items():
                helper = out / "Contents" / "Frameworks" / name
                self.assertTrue(helper.is_dir(), helper)
                written = read_plist(helper / "Contents" / "Info.plist")
                for key in (
                    "CFBundleIdentifier",
                    "CFBundleName",
                    "CFBundleDisplayName",
                    "CFBundleExecutable",
                    "CFBundleVersion",
                ):
                    if key in source_plist:
                        self.assertEqual(written[key], source_plist[key], (name, key))
                self.assertEqual(
                    written["CFBundleShortVersionString"],
                    source_main["CFBundleShortVersionString"],
                )
                executable = helper / "Contents" / "MacOS" / written["CFBundleExecutable"]
                self.assertTrue(executable.is_file(), executable)
                assert_x86_64_macho(self, executable)

            for evidence in identity["plists"]:
                self.assertTrue(evidence["verified"], evidence)
                assert_plist_roundtrip(
                    self, Path(evidence["path"]), evidence["format"]
                )


class SyntheticIdentityTests(unittest.TestCase):
    """Synthetic helpers with different names and identifiers than runtime."""

    def test_helpers_are_renamed_and_reidentified_from_source(self) -> None:
        source_helpers = (
            ("Source Helper", "Source Helper", "com.example.identity.helper", plistlib.FMT_XML),
            (
                "Source Helper (GPU)",
                "Source Helper GPU",
                "com.example.identity.helper.GPU",
                plistlib.FMT_BINARY,
            ),
        )
        runtime_helpers = (
            ("Runtime Helper", "Runtime Helper", "com.legacy.runtime.helper", plistlib.FMT_XML),
            (
                "Runtime Helper (GPU)",
                "Runtime Helper GPU",
                "com.legacy.runtime.helper.GPU",
                plistlib.FMT_BINARY,
            ),
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = write_bundle(
                root / "source" / "Source.app",
                "com.example.identity",
                "1.2.3",
                MACHO_ARM64,
                source_helpers,
            )
            runtime = write_bundle(
                root / "runtime" / "Runtime.app",
                "com.example.identity",
                "9.9.9",
                MACHO_X86_64,
                runtime_helpers,
            )
            out = root / "out" / "Output.app"
            code, payload = build(
                str(source), "--runtime", str(runtime), "--out", str(out)
            )
            self.assertEqual(code, 0, payload["blockers"])
            identity = payload["identity"]
            self.assertTrue(identity["performed"], identity)
            self.assertEqual(identity["blockers"], [])
            self.assertTrue(identity["plists_lint_verified"])

            main = read_plist(out / "Contents" / "Info.plist")
            self.assertEqual(main["CFBundleIdentifier"], "com.example.identity")
            self.assertEqual(main["CFBundleShortVersionString"], "1.2.3")
            self.assertEqual(main["CFBundleVersion"], "1.2.3")
            self.assertEqual(main["CFBundleExecutable"], "Runtime")
            self.assertTrue((out / "Contents" / "MacOS" / "Runtime").is_file())

            frameworks = out / "Contents" / "Frameworks"
            output_names = {path.name for path in frameworks.glob("*.app")}
            self.assertEqual(
                output_names,
                {
                    "Source Helper.app",
                    "Source Helper (GPU).app",
                },
            )
            for name, executable, bundle_id, _fmt in source_helpers:
                helper = frameworks / f"{name}.app"
                written = read_plist(helper / "Contents" / "Info.plist")
                self.assertEqual(written["CFBundleIdentifier"], bundle_id)
                self.assertEqual(written["CFBundleExecutable"], executable)
                self.assertEqual(written["CFBundleVersion"], "9.9.9")
                self.assertTrue(
                    (helper / "Contents" / "MacOS" / executable).is_file()
                )
                assert_x86_64_macho(
                    self, helper / "Contents" / "MacOS" / executable
                )

            gpu_plist = (
                frameworks
                / "Source Helper (GPU).app"
                / "Contents"
                / "Info.plist"
            )
            self.assertTrue(gpu_plist.read_bytes().startswith(b"bplist00"))
            by_role = {entry["role"]: entry for entry in identity["helpers"]}
            self.assertTrue(by_role["helper"]["renamed"])
            self.assertTrue(by_role["helper"]["executable_renamed"])
            self.assertTrue(by_role["gpu"]["renamed"])
            self.assertTrue(by_role["gpu"]["executable_renamed"])
            for evidence in identity["plists"]:
                self.assertTrue(evidence["verified"], evidence)
                assert_plist_roundtrip(
                    self, Path(evidence["path"]), evidence["format"]
                )

    def test_plist_roundtrip_lint_rejects_invalid_plist(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "broken.plist"
            path.write_bytes(b"this is not a plist")
            evidence = electron_repack.plist_roundtrip_lint(path, {})
            self.assertFalse(evidence["verified"])
            self.assertIn("error", evidence)


if __name__ == "__main__":
    unittest.main()
